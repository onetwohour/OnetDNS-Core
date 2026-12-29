//! dnstap query log: protobuf messages in a Frame Streams file, encoding only the fields
//! this server writes. Each thread encodes its frames straight into its own slot of the stream,
//! and one writer thread takes the slots' frames to the file, so a slow or stalled file never
//! holds up a query and no lock or counter is shared by every core. A share of the query log's
//! budget pays for the slots; a frame it cannot pay for is dropped and counted.

use std::fs::File;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::Thread;
use std::time::SystemTime;

use onetdns_core::memory::{Budget, Share};
use onetdns_core::MutexExt;

const CONTENT_TYPE: &[u8] = b"protobuf:dnstap.Dnstap";
/// A one-way file stream opens with START; 0x01 is ACCEPT, which only bidirectional
/// connections use.
const CONTROL_START: u32 = 0x02;
const CONTROL_STOP: u32 = 0x03;
const FIELD_CONTENT_TYPE: u32 = 0x01;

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
    queue: Arc<Queue>,
    path: PathBuf,
}

/// The frames waiting for the writer thread, one slot per thread.
struct Queue {
    slots: Box<[Slot]>,
    /// Pays for what the slots' buffers can hold. Only a buffer that grows or is freed touches it.
    share: Share,
    /// Frames lost to a failed write.
    failed: AtomicU64,
    /// Set while the writer sleeps, so the frame that makes a slot non-empty wakes it.
    idle: AtomicBool,
    writer: OnceLock<Thread>,
    /// Set once every writer of the stream is gone.
    closed: AtomicBool,
}

/// Aligned so that two slots never share a cache line.
#[repr(align(128))]
#[derive(Default)]
struct Slot(Mutex<Frames>);

#[derive(Default)]
struct Frames {
    /// Data frames back to back.
    bytes: Vec<u8>,
    count: u64,
    /// The buffer the writer emptied last, kept while frames keep coming so neither side
    /// allocates again.
    spare: Vec<u8>,
    /// What the share pays for this slot, the buffer the writer has out included.
    held: usize,
    /// Frames dropped for want of memory.
    dropped: u64,
}

impl Frames {
    /// Ok says whether the slot was empty before; Err, when the frame did not fit, gives how many
    /// this slot has dropped.
    fn push(&mut self, frame: &Frame, share: &Share) -> Result<bool, u64> {
        let need = self.bytes.len() + frame.len();
        let capacity = self.bytes.capacity();
        if need > capacity {
            // As `Vec` itself grows, but paid for before it allocates.
            let grown = need.max(2 * capacity);
            let held = self.held - capacity + grown;
            if !share.resize(self.held, held) {
                self.dropped += 1;
                return Err(self.dropped);
            }
            self.bytes.reserve_exact(grown - self.bytes.len());
            self.held = held;
        }
        let was_empty = self.bytes.is_empty();
        frame.write(&mut self.bytes);
        debug_assert_eq!(
            self.bytes.len(),
            need,
            "a frame wrote other than it counted"
        );
        self.count += 1;
        Ok(was_empty)
    }
}

impl Slot {
    /// The slot's frames and how many they are, leaving the spare buffer in their place.
    fn take(&self) -> Option<(Vec<u8>, u64)> {
        let mut frames = self.0.lock_recover();
        if frames.bytes.is_empty() {
            return None;
        }
        let Frames { bytes, spare, .. } = &mut *frames;
        std::mem::swap(bytes, spare);
        let taken = std::mem::take(spare);
        Some((taken, std::mem::take(&mut frames.count)))
    }

    /// Takes back a buffer the writer emptied. It stays as the spare while queries keep coming and
    /// it is at most twice what they filled, as large as [`Frames::push`] would have grown it; a
    /// larger one is left over from a burst. A slot that stayed empty meanwhile has no queries
    /// coming, so both its buffers are freed.
    fn give_back(&self, mut buffer: Vec<u8>, share: &Share) {
        let mut frames = self.0.lock_recover();
        if frames.bytes.is_empty() {
            let unused = std::mem::take(&mut frames.bytes);
            share.resize(std::mem::take(&mut frames.held), 0);
            drop(frames);
            drop((unused, buffer));
        } else if buffer.len() * 2 >= buffer.capacity() {
            buffer.clear();
            frames.spare = buffer;
        } else {
            let held = frames.held - buffer.capacity();
            share.resize(frames.held, held);
            frames.held = held;
            drop(frames);
            drop(buffer);
        }
    }

    fn waiting(&self) -> bool {
        !self.0.lock_recover().bytes.is_empty()
    }
}

impl Queue {
    /// Wakes the writer if it sleeps.
    fn wake(&self) {
        if self.idle.swap(false, Ordering::SeqCst) {
            if let Some(writer) = self.writer.get() {
                writer.unpark();
            }
        }
    }

    /// Counts frames a write lost. Logs when the count crosses a power of two, so a lasting
    /// failure logs rarely.
    fn fail(&self, frames: u64, error: &io::Error) {
        let before = self.failed.fetch_add(frames, Ordering::Relaxed);
        if before == 0 || (before + frames).ilog2() != before.ilog2() {
            onetdns_core::warn!(event = "dnstap.write_failed", %error, lost = before + frames, "Could not write dnstap frames; they are dropped and counted");
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.queue.closed.store(true, Ordering::SeqCst);
        if let Some(writer) = self.queue.writer.get() {
            writer.unpark();
        }
    }
}

/// Files whose writer thread is still running.
static OPEN: Mutex<Vec<(PathBuf, Weak<Stream>)>> = Mutex::new(Vec::new());

impl Stream {
    fn start(path: &Path, budget: &Arc<Budget>) -> io::Result<Self> {
        let mut file = onetdns_core::fs::open_private(path, onetdns_core::fs::PrivateOpen::Append)?;
        write_control_start(&mut file)?;
        let queue = Arc::new(Queue {
            slots: (0..onetdns_core::slot_count())
                .map(|_| Slot::default())
                .collect(),
            share: Share::new(budget.clone()),
            failed: AtomicU64::new(0),
            idle: AtomicBool::new(false),
            writer: OnceLock::new(),
            closed: AtomicBool::new(false),
        });
        let (writer_queue, writer_path) = (queue.clone(), path.to_path_buf());
        let writer = std::thread::Builder::new()
            .name("dnstap-writer".into())
            .spawn(move || write_frames(file, &writer_queue, &writer_path))?;
        let _ = queue.writer.set(writer.thread().clone());
        Ok(Stream {
            queue,
            path: path.to_path_buf(),
        })
    }
}

/// Runs until every writer of the stream is gone and the slots are empty, then ends the stream and
/// frees its file for the next one. Sleeps while the slots are empty.
fn write_frames(mut file: File, queue: &Queue, path: &Path) {
    loop {
        let closed = queue.closed.load(Ordering::SeqCst);
        let mut wrote = false;
        for slot in &queue.slots {
            if let Some((frames, count)) = slot.take() {
                if let Err(error) = file.write_all(&frames) {
                    queue.fail(count, &error);
                }
                slot.give_back(frames, &queue.share);
                wrote = true;
            }
        }
        if wrote {
            continue;
        }
        if closed {
            break;
        }
        queue.idle.store(true, Ordering::SeqCst);
        if queue.closed.load(Ordering::SeqCst) || queue.slots.iter().any(Slot::waiting) {
            queue.idle.store(false, Ordering::SeqCst);
            continue;
        }
        std::thread::park();
        queue.idle.store(false, Ordering::SeqCst);
    }
    if let Err(error) = write_control_stop(&mut file) {
        onetdns_core::warn!(event = "dnstap.stop_frame_failed", %error, "Could not write the dnstap stop frame; the collector will see this stream as ending abnormally");
    }
    drop(file);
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
        let queue = &self.stream.queue;
        queue
            .slots
            .iter()
            .fold(queue.failed.load(Ordering::Relaxed), |total, slot| {
                total.saturating_add(slot.0.lock_recover().dropped)
            })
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
        let message = Message {
            client,
            proto,
            received,
            sent: SystemTime::now(),
            response: response_wire,
        };
        let frame = Frame::new(&self.identity, &self.version, &message);
        let queue = &self.stream.queue;
        let slot = &queue.slots[onetdns_core::thread_slot(queue.slots.len())];
        let pushed = slot.0.lock_recover().push(&frame, &queue.share);
        match pushed {
            Ok(true) => queue.wake(),
            Ok(false) => {}
            // `dropped` counts one slot, so each slot logs on its own powers of two.
            Err(dropped) if dropped.is_power_of_two() => onetdns_core::warn!(
                event = "dnstap.queue_full",
                dropped,
                "The dnstap writer is behind; dropping frames and counting them"
            ),
            Err(_) => {}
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

/// Where the encoders put bytes: a buffer, or a count of them. Counting first lets a frame state
/// its lengths before its bytes without being built anywhere else.
trait Out {
    fn put(&mut self, bytes: &[u8]);
}

impl Out for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

impl Out for usize {
    fn put(&mut self, bytes: &[u8]) {
        *self += bytes.len();
    }
}

fn pb_varint(out: &mut impl Out, mut v: u64) {
    let mut bytes = [0u8; 10];
    let mut len = 0;
    loop {
        let low = (v & 0x7f) as u8;
        v >>= 7;
        bytes[len] = if v == 0 { low } else { low | 0x80 };
        len += 1;
        if v == 0 {
            break;
        }
    }
    out.put(&bytes[..len]);
}

fn pb_key(out: &mut impl Out, field: u32, wire: u32) {
    pb_varint(out, u64::from((field << 3) | wire));
}

fn pb_uint(out: &mut impl Out, field: u32, v: u64) {
    pb_key(out, field, 0);
    pb_varint(out, v);
}

fn pb_bytes(out: &mut impl Out, field: u32, d: &[u8]) {
    pb_key(out, field, 2);
    pb_varint(out, d.len() as u64);
    out.put(d);
}

fn pb_fixed32(out: &mut impl Out, field: u32, v: u32) {
    pb_key(out, field, 5);
    out.put(&v.to_le_bytes());
}

/// A time as the schema stores it: seconds since the epoch in `field`, nanoseconds in the next.
fn pb_time(out: &mut impl Out, field: u32, time: SystemTime) {
    let since = time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    pb_uint(out, field, since.as_secs());
    pb_fixed32(out, field + 1, since.subsec_nanos());
}

/// A CLIENT_RESPONSE message.
struct Message<'a> {
    client: SocketAddr,
    proto: DnstapProtocol,
    received: SystemTime,
    sent: SystemTime,
    response: &'a [u8],
}

impl Message<'_> {
    fn encode(&self, out: &mut impl Out) {
        pb_uint(out, 1, 6);
        let (v4, v6);
        let (family, addr): (u64, &[u8]) = match self.client.ip() {
            IpAddr::V4(a) => {
                v4 = a.octets();
                (1, &v4)
            }
            IpAddr::V6(a) => {
                v6 = a.octets();
                (2, &v6)
            }
        };
        pb_uint(out, 2, family);
        pb_uint(out, 3, self.proto.code());
        pb_bytes(out, 4, addr);
        pb_uint(out, 6, u64::from(self.client.port()));
        pb_time(out, 8, self.received);
        pb_time(out, 12, self.sent);
        pb_bytes(out, 14, self.response);
        if let Some(http) = self.proto.http() {
            pb_uint(out, 16, http);
        }
    }
}

/// A Frame Streams data frame holding one Dnstap of `message`.
struct Frame<'a> {
    identity: &'a [u8],
    version: &'a [u8],
    message: &'a Message<'a>,
    message_len: usize,
    /// The Dnstap's length, which the frame states first.
    data_len: usize,
}

impl<'a> Frame<'a> {
    fn new(identity: &'a [u8], version: &'a [u8], message: &'a Message<'a>) -> Self {
        let mut message_len = 0;
        message.encode(&mut message_len);
        let mut frame = Frame {
            identity,
            version,
            message,
            message_len,
            data_len: 0,
        };
        let mut data_len = message_len;
        frame.head(&mut data_len);
        Self::tail(&mut data_len);
        frame.data_len = data_len;
        frame
    }

    /// The Dnstap fields before the message's bytes.
    fn head(&self, out: &mut impl Out) {
        if !self.identity.is_empty() {
            pb_bytes(out, 1, self.identity);
        }
        if !self.version.is_empty() {
            pb_bytes(out, 2, self.version);
        }
        pb_key(out, 14, 2);
        pb_varint(out, self.message_len as u64);
    }

    /// The Dnstap fields after the message.
    fn tail(out: &mut impl Out) {
        pb_uint(out, 15, 1);
    }

    fn len(&self) -> usize {
        4 + self.data_len
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.put(&(self.data_len as u32).to_be_bytes());
        self.head(out);
        self.message.encode(out);
        Self::tail(out);
    }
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

    fn encode_message(
        client: SocketAddr,
        proto: DnstapProtocol,
        received: SystemTime,
        sent: SystemTime,
        response: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        Message {
            client,
            proto,
            received,
            sent,
            response,
        }
        .encode(&mut out);
        out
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

        let message = Message {
            client: "203.0.113.9:5353".parse().unwrap(),
            proto: DnstapProtocol::Udp,
            received,
            sent,
            response: resp,
        };
        let dt = &framed(b"id", &message)[4..];
        let inner = pb_find_bytes(dt, 14).unwrap();
        assert_eq!(inner, m);
        assert_eq!(
            (pb_find_bytes(dt, 1), pb_find_bytes(dt, 2), pb_find(dt, 15)),
            (
                Some(b"id".to_vec()),
                Some(b"OnetDNS".to_vec()),
                Some(Pb::Varint(1))
            )
        );
        let anonymous = &framed(b"", &message)[4..];
        assert_eq!(
            pb_find(anonymous, 1),
            None,
            "빈 identity 를 필드로 남겼습니다"
        );
    }

    /// `message` in a frame, checked against the length the frame counted for itself.
    fn framed(identity: &[u8], message: &Message) -> Vec<u8> {
        let frame = Frame::new(identity, b"OnetDNS", message);
        let mut bytes = Vec::new();
        frame.write(&mut bytes);
        assert_eq!(bytes.len(), frame.len(), "센 길이와 쓴 길이가 다릅니다");
        let stated = u32::from_be_bytes(bytes[..4].try_into().unwrap());
        assert_eq!(stated as usize, bytes.len() - 4);
        bytes
    }

    #[test]
    /// The lengths a frame states come from counting the bytes it writes, so they agree whatever
    /// width the lengths take.
    fn a_frame_states_the_lengths_it_writes() {
        let client = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        for size in [0, 1, 127, 128, 16_383, 16_384, u16::MAX as usize] {
            let response = vec![0xA5; size];
            let message = Message {
                client,
                proto: DnstapProtocol::Doh3,
                received: SystemTime::now(),
                sent: SystemTime::now(),
                response: &response,
            };
            let bytes = framed(b"id", &message);
            let inner = pb_find_bytes(&bytes[4..], 14).unwrap();
            assert_eq!(pb_find_bytes(&inner, 14), Some(response), "{size}");
        }
    }

    #[test]
    /// Once its slot has room, a query's frame is encoded straight into it: nothing is allocated.
    fn a_frame_takes_no_allocation_once_its_slot_has_room() {
        let message = Message {
            client: "192.0.2.1:1234".parse().unwrap(),
            proto: DnstapProtocol::Udp,
            received: SystemTime::UNIX_EPOCH,
            sent: SystemTime::UNIX_EPOCH,
            response: &[0; 512],
        };
        let frame = Frame::new(b"id", b"OnetDNS", &message);
        let share = Share::new(Arc::new(Budget::new(1 << 20)));
        let mut frames = Frames::default();
        assert_eq!(frames.push(&frame, &share), Ok(true));
        for _ in 0..2 {
            assert_eq!(frames.push(&frame, &share), Ok(false));
        }
        assert_eq!(frames.bytes.capacity(), 4 * frame.len());
        assert_eq!(share.held(), frames.held);
        let peak = onetdns_core::test_alloc::peak(|| {
            frames.push(&Frame::new(b"id", b"OnetDNS", &message), &share)
        });
        assert_eq!(peak, 0, "자리가 있는 슬롯에 프레임을 넣으며 할당했습니다");
        assert_eq!(frames.count, 4);
    }

    #[test]
    /// A slot whose queries keep coming keeps the buffer the writer emptied, so neither side
    /// allocates again; one that stays empty frees both buffers and gives their memory back.
    fn a_slot_keeps_its_buffers_only_while_queries_come() {
        let message = Message {
            client: "192.0.2.1:1234".parse().unwrap(),
            proto: DnstapProtocol::Udp,
            received: SystemTime::UNIX_EPOCH,
            sent: SystemTime::UNIX_EPOCH,
            response: &[0; 512],
        };
        let frame = Frame::new(b"id", b"OnetDNS", &message);
        let budget = Arc::new(Budget::new(1 << 20));
        let share = Share::new(budget.clone());
        let slot = Slot::default();
        let push = |frames: usize| {
            for _ in 0..frames {
                slot.0.lock_recover().push(&frame, &share).unwrap();
            }
        };
        let capacity = |slot: &Slot| {
            let frames = slot.0.lock_recover();
            (frames.bytes.capacity(), frames.spare.capacity())
        };
        push(1);
        let (taken, count) = slot.take().unwrap();
        assert_eq!((taken.len(), count), (frame.len(), 1));
        push(1);
        assert_eq!(
            share.held(),
            taken.capacity() + capacity(&slot).0,
            "기록 스레드가 쓰는 버퍼를 몫이 치르지 않습니다"
        );
        let held = share.held();
        slot.give_back(taken, &share);
        assert_eq!(share.held(), held, "비운 버퍼를 슬롯이 돌려받지 않았습니다");
        assert_eq!(capacity(&slot).1, frame.len());

        // A burst grows a buffer to four frames; once the queries fill one a cycle, it goes.
        push(3);
        let (burst, _) = slot.take().unwrap();
        assert_eq!(burst.capacity(), 4 * frame.len());
        push(1);
        slot.give_back(burst, &share);
        for _ in 0..2 {
            let (taken, _) = slot.take().unwrap();
            push(1);
            slot.give_back(taken, &share);
        }
        let (bytes, spare) = capacity(&slot);
        assert!(
            bytes.max(spare) < 4 * frame.len(),
            "몰릴 때 키운 버퍼를 계속 쥡니다"
        );
        assert_eq!(share.held(), bytes + spare);

        let (taken, _) = slot.take().unwrap();
        slot.give_back(taken, &share);
        assert_eq!(budget.used(), 0, "쉬는 슬롯이 버퍼를 놓지 않았습니다");
        assert!(slot.take().is_none());
    }

    #[test]
    /// A frame the stream's share cannot pay for is dropped and counted, never waited for.
    fn a_frame_the_share_cannot_pay_for_is_dropped_and_counted() {
        let dir = ScratchDir::new();
        let path = dir.join("dnstap_poor.fstrm");
        let budget = Arc::new(Budget::new(64));
        let writer = DnstapWriter::create_with_budget(&path, "a", &budget).unwrap();
        for _ in 0..3 {
            writer.log_client_response(
                "192.0.2.1:1234".parse().unwrap(),
                DnstapProtocol::Udp,
                SystemTime::UNIX_EPOCH,
                &[0; 512],
            );
        }
        assert_eq!((writer.failures(), budget.used()), (3, 0));
        drop(writer);
        finished(&path);
    }

    #[test]
    /// A frame put into an empty slot wakes the writer, which takes it to the file while the
    /// stream goes on.
    fn a_frame_wakes_the_sleeping_writer() {
        let dir = ScratchDir::new();
        let path = dir.join("dnstap_wake.fstrm");
        let writer = DnstapWriter::create(&path, "a").unwrap();
        let started = std::fs::metadata(&path).unwrap().len();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !writer.stream.queue.idle.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "기록 스레드가 잠들지 않았습니다");
            std::thread::sleep(Duration::from_millis(1));
        }
        writer.log_client_response(
            "192.0.2.1:1234".parse().unwrap(),
            DnstapProtocol::Udp,
            SystemTime::UNIX_EPOCH,
            b"\x00\x01response",
        );
        while std::fs::metadata(&path).unwrap().len() == started {
            assert!(
                Instant::now() < deadline,
                "잠든 기록 스레드가 깨지 않았습니다"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(writer);
        finished(&path);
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
