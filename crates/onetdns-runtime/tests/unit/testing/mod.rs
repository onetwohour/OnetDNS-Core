use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_proto::{Message, Name, RData, Record, RecordType, Writer};

use crate::{Handler, Lane, LaneDisposition, Now, RequestCtx, Tag, UdpConfig, UdpServer};

mod commands;
mod letters;
mod script;

pub(crate) use commands::Commands;
pub(crate) use letters::{Correspondent, Letters, CLOSING, KEPT};
pub(crate) use script::{seen, Finish, Script};

pub(crate) const LOOPBACK: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));

/// A server whose `workers` workers all read one loopback socket, and a client for it.
pub(crate) fn server<H: Handler>(
    handler: Arc<H>,
    workers: usize,
    reactor: bool,
) -> (UdpServer, UdpSocket, SocketAddr) {
    let socket = onetdns_core::udp::bind(LOOPBACK).unwrap();
    let server = UdpServer::serve(vec![socket], &handler, &config(workers, reactor)).unwrap();
    let addr = server.addr();
    (server, loopback_client(), addr)
}

pub(crate) fn config(workers: usize, reactor: bool) -> UdpConfig {
    UdpConfig {
        workers,
        pin_cores: false,
        poll_interval: Duration::from_millis(100),
        reactor,
    }
}

pub(crate) fn loopback_client() -> UdpSocket {
    let client = onetdns_core::udp::bind(LOOPBACK).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
}

pub(crate) fn wait_until(failure: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "{failure}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

pub(crate) fn error_count(transport: &str, stage: &str) -> u64 {
    let counts = crate::observe::snapshot();
    let found = counts
        .iter()
        .find(|count| (count.0, count.1) == (transport, stage));
    found.map_or(0, |count| count.2)
}

pub(crate) fn query_wire(id: u16, name: &str) -> Vec<u8> {
    let query = Message::query(id, Name::from_str(name).unwrap(), RecordType::A);
    query.try_encode().unwrap()
}

/// A header that announces two questions, in front of one.
pub(crate) fn unparsable(id: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 12];
    packet[0..2].copy_from_slice(&id.to_be_bytes());
    packet[4..6].copy_from_slice(&2u16.to_be_bytes());
    packet.extend_from_slice(&[2, b'n', b's', 0, 0, 1, 0, 1]);
    assert!(Message::parse(&packet).is_err());
    packet
}

pub(crate) fn framed(packet: &[u8]) -> Vec<u8> {
    let mut frame = (packet.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(packet);
    frame
}

/// The PROXY header of a client at 192.0.2.7:5300, with `tlvs` bytes after the addresses.
pub(crate) fn v2_ipv4(tlvs: usize) -> Vec<u8> {
    let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    header.extend_from_slice(&[0x21, 0x11]);
    header.extend_from_slice(&u16::try_from(12 + tlvs).unwrap().to_be_bytes());
    header.extend_from_slice(&[192, 0, 2, 7, 198, 51, 100, 1]);
    header.extend_from_slice(&5300u16.to_be_bytes());
    header.extend_from_slice(&53u16.to_be_bytes());
    header.resize(header.len() + tlvs, 0x04);
    header
}

pub(crate) fn id(packet: &[u8]) -> u16 {
    u16::from_be_bytes([packet[0], packet[1]])
}

pub(crate) fn asks(packet: &[u8], label: &[u8]) -> bool {
    packet.windows(label.len()).any(|window| window == label)
}

pub(crate) fn response_to(request: &Message) -> Message {
    let mut response = request.clone();
    response.header.response = true;
    response
}

pub(crate) fn echo(packet: &[u8], out: &mut Writer) -> LaneDisposition {
    out.clear();
    out.push_bytes(packet);
    out.buf[2] |= 0x80;
    LaneDisposition::Respond
}

#[derive(Default)]
pub(crate) struct EchoA {
    pub(crate) asked: AtomicUsize,
}

impl Handler for EchoA {
    fn handle(&self, request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let mut response = response_to(request);
        let name = request.questions.first()?.name.clone();
        let address = RData::A(Ipv4Addr::new(1, 2, 3, 4));
        response.answers.push(Record::new(name, 300, address));
        Some(response)
    }
}

/// FORMERR for what cannot be parsed, NOERROR for the rest.
pub(crate) struct FormErr;

impl Handler for FormErr {
    fn handle(&self, request: &Message, _ctx: &RequestCtx<'_>) -> Option<Message> {
        Some(response_to(request))
    }

    fn handle_unparsable(&self, packet: &[u8], _ctx: &RequestCtx<'_>) -> Option<Message> {
        let mut response = Message::default();
        response.header.id = id(packet);
        response.header.response = true;
        response.header.rcode = 1;
        Some(response)
    }
}

/// Waits on `slow.example` until `open` is called, as on an upstream, and answers the rest at
/// once. Its lane leaves `slow.example` to the synchronous path and answers the rest.
#[derive(Default)]
pub(crate) struct SlowFallback {
    open: Mutex<bool>,
    opened: Condvar,
    pub(crate) entered: AtomicUsize,
}

impl SlowFallback {
    const SLOW: &'static [u8] = b"\x04slow";

    pub(crate) fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
}

impl Handler for SlowFallback {
    fn handle(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Message> {
        if ctx.raw.is_some_and(|packet| asks(packet, Self::SLOW)) {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let open = self.open.lock().unwrap();
            let wait = Duration::from_secs(5);
            drop(self.opened.wait_timeout_while(open, wait, |open| !*open));
        }
        Some(response_to(request))
    }

    fn reactor_active(&self) -> bool {
        true
    }

    fn lane<'a>(&'a self, _: &'a Poller) -> Box<dyn Lane + 'a> {
        Box::new(self)
    }
}

impl Lane for &SlowFallback {
    fn submit(
        &mut self,
        packet: &[u8],
        _ctx: &RequestCtx<'_>,
        _tag: Tag,
        _received: Instant,
        _now: Now,
        out: &mut Writer,
    ) -> LaneDisposition {
        if asks(packet, SlowFallback::SLOW) {
            return LaneDisposition::Fallback;
        }
        echo(packet, out)
    }
}
