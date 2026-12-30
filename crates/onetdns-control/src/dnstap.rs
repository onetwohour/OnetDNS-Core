//! dnstap query log: protobuf messages in a Frame Streams file. Each thread encodes frames into
//! its own slot, and one writer thread takes them to the file.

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
/// 0x01 is ACCEPT, which only bidirectional streams use.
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

/// One Frame Streams file. A second stream on it would end the first in the middle.
struct Stream {
    queue: Arc<Queue>,
    path: PathBuf,
}

/// The frames waiting for the writer thread, one slot per thread.
struct Queue {
    slots: Box<[Slot]>,
    /// Pays for the slots' buffers.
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
    /// The buffer the writer emptied last, reused while frames keep coming.
    spare: Vec<u8>,
    /// What the share pays for this slot, the buffer the writer has out included.
    held: usize,
    /// Frames dropped for want of memory.
    dropped: u64,
}

impl Frames {
    /// Ok: whether the slot was empty. Err: how many frames this slot has dropped.
    fn push(&mut self, frame: &Frame, share: &Share) -> Result<bool, u64> {
        let need = self.bytes.len() + frame.len();
        let capacity = self.bytes.capacity();
        if !share.reserve(&mut self.bytes, frame.len(), usize::MAX) {
            self.dropped += 1;
            return Err(self.dropped);
        }
        self.held += self.bytes.capacity() - capacity;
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

    /// Keeps the emptied buffer as the spare, unless the slot went idle or a burst grew it past
    /// twice its use.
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

    /// Counts frames a write lost, logging at each power of two.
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

/// Writes the slots' frames until the stream is gone and they are empty, then stops the stream.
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
    /// Opens the file, readable only by its owner, or joins the stream already writing it.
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

    /// A writer with another identity on the same stream.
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

    /// Records a response sent now to a query that arrived at `received`. Never waits.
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

/// Where encoders put bytes: a buffer, or a count, so a frame can state its lengths first.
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
#[path = "../tests/unit/dnstap.rs"]
mod tests;
