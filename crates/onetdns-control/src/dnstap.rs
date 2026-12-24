//! dnstap query log: protobuf messages in a Frame Streams file, encoding only the fields
//! this server writes. Queries hand frames to one writer thread through a queue that a share of
//! the query log's budget pays for, so a slow or stalled file never holds them up; a frame the
//! share cannot pay for is dropped and counted.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, Weak};
use std::time::SystemTime;

use onetdns_core::memory::{Budget, Share};
use onetdns_core::MutexExt;

const CONTENT_TYPE: &[u8] = b"protobuf:dnstap.Dnstap";
/// A one-way file stream opens with START; 0x01 is ACCEPT, which only bidirectional
/// connections use.
const CONTROL_START: u32 = 0x02;
const CONTROL_STOP: u32 = 0x03;
const FIELD_CONTENT_TYPE: u32 = 0x01;
/// Frames written between flushes at most.
const BATCH_FRAMES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnstapProtocol {
    Udp,
    Tcp,
    Dot,
    /// Over HTTP/1.1 or HTTP/2; the handler does not know which.
    Doh,
    Doh3,
    DnscryptUdp,
    DnscryptTcp,
    Doq,
}

impl DnstapProtocol {
    /// Socket protocol number in the dnstap schema.
    fn code(self) -> u64 {
        match self {
            DnstapProtocol::Udp => 1,
            DnstapProtocol::Tcp => 2,
            DnstapProtocol::Dot => 3,
            DnstapProtocol::Doh | DnstapProtocol::Doh3 => 4,
            DnstapProtocol::DnscryptUdp => 5,
            DnstapProtocol::DnscryptTcp => 6,
            DnstapProtocol::Doq => 7,
        }
    }

    /// HTTP protocol number in the dnstap schema, where it is known.
    fn http(self) -> Option<u64> {
        (self == DnstapProtocol::Doh3).then_some(3)
    }
}

/// One Frame Streams file, written only by its writer thread. Only one stream may write a file: a
/// second stream's stop frame would land in the middle of the first, and the collector drops what
/// follows.
struct Stream {
    frames: Sender<Vec<u8>>,
    backlog: Arc<Backlog>,
    path: PathBuf,
}

struct Backlog {
    /// Pays for the frames waiting for the writer.
    share: Share,
    /// Frames that did not reach the file: dropped at a full queue or lost to a failed write.
    lost: AtomicU64,
}

impl Backlog {
    /// True when the count crosses a power of two, so a lasting failure logs rarely.
    fn lose(&self, frames: u64) -> bool {
        let before = self.lost.fetch_add(frames, Ordering::Relaxed);
        before == 0 || (before + frames).ilog2() != before.ilog2()
    }
}

/// What a frame holds while it waits: its bytes and its place in the queue.
fn held(frame: &Vec<u8>) -> usize {
    size_of::<Vec<u8>>() + frame.capacity()
}

/// Files whose writer thread is still running.
static OPEN: Mutex<Vec<(PathBuf, Weak<Stream>)>> = Mutex::new(Vec::new());

impl Stream {
    fn start(path: &Path, budget: &Arc<Budget>) -> io::Result<Self> {
        let file = onetdns_core::fs::open_private(path, onetdns_core::fs::PrivateOpen::Append)?;
        let mut out = BufWriter::new(file);
        write_control_start(&mut out)?;
        out.flush()?;
        let (frames, queue) = std::sync::mpsc::channel();
        let backlog = Arc::new(Backlog {
            share: Share::new(budget.clone()),
            lost: AtomicU64::new(0),
        });
        let (writer_backlog, writer_path) = (backlog.clone(), path.to_path_buf());
        std::thread::Builder::new()
            .name("dnstap-writer".into())
            .spawn(move || write_frames(out, &queue, &writer_backlog, &writer_path))?;
        Ok(Stream {
            frames,
            backlog,
            path: path.to_path_buf(),
        })
    }
}

/// Runs until every writer of the stream is gone and the queue is empty, then ends the stream and
/// frees its file for the next one.
fn write_frames(
    mut out: BufWriter<File>,
    queue: &Receiver<Vec<u8>>,
    backlog: &Backlog,
    path: &Path,
) {
    while let Ok(first) = queue.recv() {
        let mut result = Ok(());
        let mut frames = 0u64;
        let batch = std::iter::once(first).chain(std::iter::from_fn(|| queue.try_recv().ok()));
        for frame in batch.take(BATCH_FRAMES) {
            frames += 1;
            if result.is_ok() {
                result = write_data_frame(&mut out, &frame);
            }
            backlog.share.resize(held(&frame), 0);
        }
        if let Err(error) = result.and_then(|()| out.flush()) {
            if backlog.lose(frames) {
                onetdns_core::warn!(event = "dnstap.write_failed", %error, lost = backlog.lost.load(Ordering::Relaxed), "Could not write dnstap frames; they are dropped and counted");
            }
        }
    }
    if let Err(error) = write_control_stop(&mut out).and_then(|()| out.flush()) {
        onetdns_core::warn!(event = "dnstap.stop_frame_failed", %error, "Could not write the dnstap stop frame; the collector will see this stream as ending abnormally");
    }
    drop(out);
    OPEN.lock_recover().retain(|(open, _)| open != path);
}

pub struct DnstapWriter {
    /// Shared by writers that differ only in identity.
    stream: Arc<Stream>,
    identity: Vec<u8>,
    version: Vec<u8>,
}

impl DnstapWriter {
    /// Opens the file and writes the start frame, or joins the stream already writing it. A new
    /// file is readable only by the owner, since it records client addresses and every query.
    pub fn create(path: &Path, identity: &str) -> io::Result<Self> {
        Self::create_with_budget(path, identity, &crate::querylog::writer::waiting())
    }

    /// `create`, with the frames of a new stream paid for by a share of `budget`.
    fn create_with_budget(path: &Path, identity: &str, budget: &Arc<Budget>) -> io::Result<Self> {
        let mut open = OPEN.lock_recover();
        let stream = match open.iter().find(|(open, _)| open == path) {
            Some((_, stream)) => stream.upgrade().ok_or_else(|| {
                io::Error::other("the previous dnstap stream to this file is still being written")
            })?,
            None => {
                let stream = Arc::new(Stream::start(path, budget)?);
                open.push((path.to_path_buf(), Arc::downgrade(&stream)));
                stream
            }
        };
        Ok(DnstapWriter {
            stream,
            identity: identity.as_bytes().to_vec(),
            version: b"OnetDNS".to_vec(),
        })
    }

    /// A writer with another server identity on the same stream. The identity is stored per
    /// message, so there is no reason to open a new stream.
    pub fn with_identity(&self, identity: &str) -> Self {
        DnstapWriter {
            stream: self.stream.clone(),
            identity: identity.as_bytes().to_vec(),
            version: self.version.clone(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.stream.path
    }

    /// Frames that did not reach the file.
    pub fn failures(&self) -> u64 {
        self.stream.backlog.lost.load(Ordering::Relaxed)
    }

    /// Records a response sent to a client just now, for a query that arrived at `received`.
    /// Never waits: a frame the stream's share cannot pay for is dropped and counted.
    pub fn log_client_response(
        &self,
        client: SocketAddr,
        proto: DnstapProtocol,
        received: SystemTime,
        response_wire: &[u8],
    ) {
        let msg = encode_message(client, proto, received, SystemTime::now(), response_wire);
        let frame = encode_dnstap(&self.identity, &self.version, &msg);
        let backlog = &self.stream.backlog;
        let bytes = held(&frame);
        if backlog.share.resize(0, bytes) {
            if self.stream.frames.send(frame).is_ok() {
                return;
            }
            backlog.share.resize(bytes, 0);
        }
        if backlog.lose(1) {
            onetdns_core::warn!(
                event = "dnstap.queue_full",
                lost = backlog.lost.load(Ordering::Relaxed),
                "The dnstap writer is behind; dropping frames and counting them"
            );
        }
    }
}

fn write_control_start<W: Write>(w: &mut W) -> io::Result<()> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&CONTROL_START.to_be_bytes());
    payload.extend_from_slice(&FIELD_CONTENT_TYPE.to_be_bytes());
    payload.extend_from_slice(&(CONTENT_TYPE.len() as u32).to_be_bytes());
    payload.extend_from_slice(CONTENT_TYPE);
    write_control_frame(w, &payload)
}

fn write_control_stop<W: Write>(w: &mut W) -> io::Result<()> {
    write_control_frame(w, &CONTROL_STOP.to_be_bytes())
}

/// A zero length in front tells control frames apart from data frames.
fn write_control_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    w.write_all(&0u32.to_be_bytes())?;
    w.write_all(&(payload.len() as u32).to_be_bytes())?;
    w.write_all(payload)
}

fn write_data_frame<W: Write>(w: &mut W, data: &[u8]) -> io::Result<()> {
    w.write_all(&(data.len() as u32).to_be_bytes())?;
    w.write_all(data)
}

fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            out.push(b | 0x80);
        } else {
            out.push(b);
            break;
        }
    }
}

fn pb_key(out: &mut Vec<u8>, field: u32, wire: u32) {
    pb_varint(out, ((field << 3) | wire) as u64);
}

fn pb_uint(out: &mut Vec<u8>, field: u32, v: u64) {
    pb_key(out, field, 0);
    pb_varint(out, v);
}

fn pb_bytes(out: &mut Vec<u8>, field: u32, d: &[u8]) {
    pb_key(out, field, 2);
    pb_varint(out, d.len() as u64);
    out.extend_from_slice(d);
}

fn pb_fixed32(out: &mut Vec<u8>, field: u32, v: u32) {
    pb_key(out, field, 5);
    out.extend_from_slice(&v.to_le_bytes());
}

fn encode_message(
    client: SocketAddr,
    proto: DnstapProtocol,
    received: SystemTime,
    sent: SystemTime,
    response_wire: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(64 + response_wire.len());
    pb_uint(&mut m, 1, 6);
    let (v4, v6);
    let (family, addr): (u64, &[u8]) = match client.ip() {
        IpAddr::V4(a) => {
            v4 = a.octets();
            (1, &v4)
        }
        IpAddr::V6(a) => {
            v6 = a.octets();
            (2, &v6)
        }
    };
    pb_uint(&mut m, 2, family);
    pb_uint(&mut m, 3, proto.code());
    pb_bytes(&mut m, 4, addr);
    pb_uint(&mut m, 6, client.port() as u64);
    pb_time(&mut m, 8, received);
    pb_time(&mut m, 12, sent);
    pb_bytes(&mut m, 14, response_wire);
    if let Some(http) = proto.http() {
        pb_uint(&mut m, 16, http);
    }
    m
}

/// A time as the schema stores it: seconds since the epoch in `field`, nanoseconds in the next.
fn pb_time(out: &mut Vec<u8>, field: u32, time: SystemTime) {
    let since = time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    pb_uint(out, field, since.as_secs());
    pb_fixed32(out, field + 1, since.subsec_nanos());
}

fn encode_dnstap(identity: &[u8], version: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + identity.len() + version.len() + message.len());
    if !identity.is_empty() {
        pb_bytes(&mut out, 1, identity);
    }
    if !version.is_empty() {
        pb_bytes(&mut out, 2, version);
    }
    pb_bytes(&mut out, 14, message);
    pb_uint(&mut out, 15, 1);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;
    use std::io::Read;
    use std::time::{Duration, Instant};

    /// Waits for the writer thread to end the stream and close the file.
    fn finished(path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while OPEN.lock_recover().iter().any(|(open, _)| open == path) {
            assert!(
                Instant::now() < deadline,
                "dnstap 기록 스레드가 끝나지 않았습니다"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[cfg(unix)]
    #[test]
    /// While the collector does not read, frames wait as far as the stream's share pays and the
    /// rest are dropped rather than waited for. Once it reads, the frames written give the share
    /// back.
    fn a_stalled_reader_does_not_hold_up_queries() {
        let dir = ScratchDir::new();
        let path = dir.join("dnstap_fifo");
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        assert!(
            made.is_ok_and(|status| status.success()),
            "FIFO를 만들지 못했습니다"
        );
        let reader_path = path.clone();
        let reader = std::thread::spawn(move || File::open(reader_path).unwrap());
        let budget = Arc::new(Budget::new(1 << 16));
        let writer = DnstapWriter::create_with_budget(&path, "a", &budget).unwrap();
        let mut reader = reader.join().unwrap();
        let kept = writer.with_identity("a");

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while writer.failures() == 0 {
                writer.log_client_response(
                    "192.0.2.1:1234".parse().unwrap(),
                    DnstapProtocol::Udp,
                    SystemTime::UNIX_EPOCH,
                    &[0u8; 512],
                );
            }
            let _ = done_tx.send(());
        });
        let stalled = done_rx.recv_timeout(Duration::from_secs(5));
        let drained = std::thread::spawn(move || io::copy(&mut reader, &mut io::sink()));
        let deadline = Instant::now() + Duration::from_secs(5);
        while budget.used() > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let used = budget.used();
        drop(kept);
        finished(&path);
        drained.join().unwrap().unwrap();
        stalled.expect("읽지 않는 수집기가 질의를 붙잡았습니다");
        assert_eq!(used, 0, "파일에 쓴 프레임이 몫을 돌려주지 않았습니다");
    }

    #[test]
    fn a_second_writer_for_a_file_joins_its_stream() {
        let dir = ScratchDir::new();
        let path = dir.join("dnstap_join.fstrm");
        {
            let first = DnstapWriter::create(&path, "a").unwrap();
            let second = DnstapWriter::create(&path, "b").unwrap();
            for writer in [&first, &second] {
                writer.log_client_response(
                    "192.0.2.1:1234".parse().unwrap(),
                    DnstapProtocol::Udp,
                    SystemTime::UNIX_EPOCH,
                    b"\x00\x01response",
                );
            }
        }
        finished(&path);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            frame_kinds(&bytes),
            vec![CONTROL_START, 0, 0, CONTROL_STOP],
            "같은 파일에 스트림을 하나 더 열었습니다"
        );
    }

    #[derive(Debug, PartialEq)]
    enum Pb {
        Varint(u64),
        Fixed32(u32),
        Bytes(Vec<u8>),
    }

    fn pb_find(buf: &[u8], field: u32) -> Option<Pb> {
        let mut p = 0;
        while p < buf.len() {
            let (key, n) = read_varint(&buf[p..])?;
            p += n;
            let value = match key & 7 {
                0 => {
                    let (v, n) = read_varint(&buf[p..])?;
                    p += n;
                    Pb::Varint(v)
                }
                5 => {
                    let v = u32::from_le_bytes(buf.get(p..p + 4)?.try_into().ok()?);
                    p += 4;
                    Pb::Fixed32(v)
                }
                2 => {
                    let (len, n) = read_varint(&buf[p..])?;
                    p += n;
                    let end = p + len as usize;
                    let v = buf.get(p..end)?.to_vec();
                    p = end;
                    Pb::Bytes(v)
                }
                _ => return None,
            };
            if key >> 3 == u64::from(field) {
                return Some(value);
            }
        }
        None
    }

    fn pb_find_bytes(buf: &[u8], field: u32) -> Option<Vec<u8>> {
        match pb_find(buf, field)? {
            Pb::Bytes(v) => Some(v),
            _ => None,
        }
    }

    fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
        let mut v = 0u64;
        let mut shift = 0;
        for (i, &b) in buf.iter().enumerate() {
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some((v, i + 1));
            }
            shift += 7;
        }
        None
    }

    #[test]
    fn protobuf_message_roundtrips_response_wire() {
        let resp = b"\xAB\xCD fake dns response wire";
        // Windows keeps time in 100 ns steps.
        let received = SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 500);
        let sent = received + Duration::from_millis(3);
        let m = encode_message(
            "203.0.113.9:5353".parse().unwrap(),
            DnstapProtocol::Udp,
            received,
            sent,
            resp,
        );

        assert_eq!(pb_find_bytes(&m, 14).as_deref(), Some(resp.as_slice()));
        assert_eq!(
            (pb_find(&m, 3), pb_find(&m, 16)),
            (Some(Pb::Varint(1)), None)
        );
        assert_eq!(
            (pb_find(&m, 8), pb_find(&m, 9)),
            (Some(Pb::Varint(1_700_000_000)), Some(Pb::Fixed32(500))),
            "query_time 이 질의가 도착한 시각이 아닙니다"
        );
        assert_eq!(
            (pb_find(&m, 12), pb_find(&m, 13)),
            (
                Some(Pb::Varint(1_700_000_000)),
                Some(Pb::Fixed32(3_000_500))
            ),
            "response_time 이 응답을 보낸 시각이 아닙니다"
        );

        assert_eq!(pb_find_bytes(&m, 4), Some(vec![203, 0, 113, 9]));

        let dt = encode_dnstap(b"id", b"onetdns", &m);

        let inner = pb_find_bytes(&dt, 14).unwrap();
        assert_eq!(pb_find_bytes(&inner, 14).as_deref(), Some(resp.as_slice()));
    }

    #[test]
    fn each_transport_keeps_its_dnstap_protocol() {
        let ip: std::net::Ipv6Addr = "2001:db8::9".parse().unwrap();
        let client = SocketAddr::from((ip, 443));
        let fields = |proto| {
            let m = encode_message(client, proto, SystemTime::now(), SystemTime::now(), b"");
            (pb_find(&m, 3), pb_find(&m, 16))
        };
        assert_eq!(
            fields(DnstapProtocol::Doh3),
            (Some(Pb::Varint(4)), Some(Pb::Varint(3))),
            "DoH3 가 HTTP/3 위의 DoH 로 남지 않았습니다"
        );
        assert_eq!(fields(DnstapProtocol::Doh), (Some(Pb::Varint(4)), None));
        assert_eq!(
            fields(DnstapProtocol::DnscryptTcp),
            (Some(Pb::Varint(6)), None),
            "TCP 로 온 DNSCrypt 가 DNSCryptTCP 로 남지 않았습니다"
        );

        let m = encode_message(
            client,
            DnstapProtocol::Tcp,
            SystemTime::now(),
            SystemTime::now(),
            b"",
        );
        assert_eq!(
            (pb_find(&m, 2), pb_find_bytes(&m, 4)),
            (Some(Pb::Varint(2)), Some(ip.octets().to_vec()))
        );
    }

    #[test]
    fn file_has_framestreams_start_and_data() {
        let dir = ScratchDir::new();
        let path = dir.join("dnstap_test.fstrm");
        {
            let w = DnstapWriter::create(&path, "test-id").unwrap();
            w.log_client_response(
                "192.0.2.1:1234".parse().unwrap(),
                DnstapProtocol::Udp,
                SystemTime::UNIX_EPOCH,
                b"\x00\x01response",
            );
        }
        finished(&path);

        let mut bytes = Vec::new();
        File::open(&path).unwrap().read_to_end(&mut bytes).unwrap();

        assert_eq!(&bytes[0..4], &[0, 0, 0, 0], "escape");
        let ctrl_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        let ctrl = &bytes[8..8 + ctrl_len];
        assert_eq!(&ctrl[0..4], &[0, 0, 0, 2], "단방향 스트림은 START 로 연다");

        assert!(
            ctrl.windows(CONTENT_TYPE.len()).any(|w| w == CONTENT_TYPE),
            "content-type in START frame"
        );

        let mut p = 8 + ctrl_len;
        let dlen =
            u32::from_be_bytes([bytes[p], bytes[p + 1], bytes[p + 2], bytes[p + 3]]) as usize;
        assert!(dlen > 0, "data frame 길이 > 0");
        p += 4;
        let dnstap = &bytes[p..p + dlen];
        let inner = pb_find_bytes(dnstap, 14).expect("Dnstap.message");
        assert_eq!(
            pb_find_bytes(&inner, 14).as_deref(),
            Some(b"\x00\x01response".as_slice())
        );
    }

    /// Splits a file into frames: control frames as their type, data frames as 0.
    fn frame_kinds(bytes: &[u8]) -> Vec<u32> {
        let word = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
        let mut kinds = Vec::new();
        let mut p = 0;
        while p < bytes.len() {
            let len = word(p) as usize;
            if len == 0 {
                let ctrl_len = word(p + 4) as usize;
                kinds.push(word(p + 8));
                p += 8 + ctrl_len;
            } else {
                kinds.push(0);
                p += 4 + len;
            }
        }
        kinds
    }

    #[test]
    // Opening a second stream on the same file would put the first one's stop frame in the
    // middle of the second, and the collector drops what follows.
    fn identity_change_keeps_one_stream() {
        let dir = ScratchDir::new();
        let path = dir.join("dnstap_identity.fstrm");
        {
            let first = DnstapWriter::create(&path, "a").unwrap();
            let second = first.with_identity("b");
            drop(first);
            second.log_client_response(
                "192.0.2.1:1234".parse().unwrap(),
                DnstapProtocol::Udp,
                SystemTime::UNIX_EPOCH,
                b"\x00\x01response",
            );
        }
        finished(&path);
        let mut bytes = Vec::new();
        File::open(&path).unwrap().read_to_end(&mut bytes).unwrap();
        assert_eq!(frame_kinds(&bytes), vec![CONTROL_START, 0, CONTROL_STOP]);
    }

    #[cfg(windows)]
    #[test]
    fn a_new_dnstap_file_is_readable_only_by_the_owner_on_windows() {
        let dir = ScratchDir::new();
        let path = dir.join("dnstap_acl.fstrm");
        drop(DnstapWriter::create(&path, "a").unwrap());
        finished(&path);
        let rules = onetdns_core::fs::access_rules(&path).unwrap();
        let expected = onetdns_core::fs::private_rules(&path).unwrap();
        assert_eq!(rules, expected);
    }
}
