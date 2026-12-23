//! One transfer, driven by the server thread: its own socket, whose port is the transfer ID
//! (RFC 1350), the file it reads or writes, and the last packet it sent, which goes out again until
//! the peer answers. File work goes to the transfer's disk thread, except reading a block the page
//! cache already holds, so the server thread never waits on the disk.

use std::fmt::Display;
use std::fs::File;
use std::io::{self, Write};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::log::sampled;

use super::disk::Disk;
use super::{
    error_packet, Op, RootHandle, TempUpload, BLOCK, MAX_WRITE, OP_ACK, OP_DATA, OP_ERROR,
};

/// A peer that does not answer gets the last packet this many times in all.
const SENDS: u8 = 5;
/// How long a transfer waits for its peer before sending again.
pub(super) const RETRANSMIT: Duration = Duration::from_secs(2);

static READ_REJECTED: AtomicU64 = AtomicU64::new(0);
static READ_ABORTED: AtomicU64 = AtomicU64::new(0);
static RECEIVE_FAILED: AtomicU64 = AtomicU64::new(0);

pub(super) struct Transfer<'s> {
    pub(super) sock: UdpSocket,
    client: SocketAddr,
    name: String,
    op: Op,
    disk: &'s Disk,
    stage: Stage,
    /// The last packet sent, `len` bytes of it: a block, or the ACK of the last block received.
    packet: [u8; 4 + BLOCK],
    len: usize,
    /// Times the last packet went out.
    sends: u8,
    /// When it goes out again, or the transfer ends; none while the transfer waits on its disk.
    pub(super) due: Option<Instant>,
    /// Bytes of the file sent or received.
    bytes: u64,
}

enum Stage {
    /// Waits on a job on the disk thread and sends nothing meanwhile. It keeps its slot until the
    /// job is done, even once the peer gives up, so the transfer limit also bounds the jobs queued.
    Waiting {
        job: Receiver<Done>,
        abandoned: bool,
    },
    Sending(File),
    Receiving(TempUpload),
    /// The upload is in place; a repeated last block gets its ACK again until the peer is quiet.
    Closing,
}

/// What a disk job did, with what the transfer handed it.
enum Done {
    Opened(io::Result<File>),
    /// The next block, as many bytes of it as were read; fewer than `BLOCK` end the file.
    Read {
        file: File,
        block: Box<[u8; BLOCK]>,
        read: io::Result<usize>,
    },
    Created(io::Result<TempUpload>),
    /// An upload whose block could not be written is dropped on the disk thread, which removes its
    /// file.
    Wrote(io::Result<TempUpload>),
    /// The last block, written, and the upload put in place.
    Installed(io::Result<()>),
    Discarded,
}

impl<'s> Transfer<'s> {
    /// Opens `name`, then sends it block by block.
    pub(super) fn send_file(
        sock: UdpSocket,
        client: SocketAddr,
        name: String,
        root: Arc<RootHandle>,
        disk: &'s Disk,
    ) -> Self {
        let file = name.clone();
        let opened = disk.run(move || Done::Opened(root.open_read(&file)));
        Self::new(sock, client, name, Op::Read, disk, opened)
    }

    /// Creates the upload, then acknowledges the request as block 0 and takes the blocks that
    /// follow.
    pub(super) fn receive_file(
        sock: UdpSocket,
        client: SocketAddr,
        name: String,
        root: Arc<RootHandle>,
        allow_overwrite: bool,
        disk: &'s Disk,
    ) -> Self {
        let file = name.clone();
        let created =
            disk.run(move || Done::Created(TempUpload::create(root, &file, allow_overwrite)));
        Self::new(sock, client, name, Op::Write, disk, created)
    }

    fn new(
        sock: UdpSocket,
        client: SocketAddr,
        name: String,
        op: Op,
        disk: &'s Disk,
        job: Receiver<Done>,
    ) -> Self {
        disk.transfers.fetch_add(1, Ordering::Relaxed);
        Transfer {
            sock,
            client,
            name,
            op,
            disk,
            stage: Stage::Waiting {
                job,
                abandoned: false,
            },
            packet: [0; 4 + BLOCK],
            len: 0,
            sends: 0,
            due: None,
            bytes: 0,
        }
    }

    /// Reads a packet if one came, goes on once a disk job is done, then sends again or ends if
    /// the peer is late; false once over.
    pub(super) fn step(&mut self, ready: bool, buf: &mut [u8], now: Instant) -> bool {
        // Packets from anywhere else are not for this transfer, and a failed read brings none.
        let received = if ready {
            self.sock.recv_from(buf).ok()
        } else {
            None
        };
        if let Some((len, from)) = received {
            if from == self.client && !self.answer(&buf[..len], now) {
                return false;
            }
        }
        self.settle(now) && (self.due.is_none_or(|due| now < due) || self.expire(now))
    }

    fn answer(&mut self, packet: &[u8], now: Instant) -> bool {
        let [op0, op1, number0, number1, payload @ ..] = packet else {
            return true;
        };
        let op = u16::from_be_bytes([*op0, *op1]);
        let number = u16::from_be_bytes([*number0, *number1]);
        match &mut self.stage {
            Stage::Waiting { abandoned, .. } => {
                *abandoned |= op == OP_ERROR;
                true
            }
            // The peer gave up, and an ERROR is never answered (RFC 1350).
            _ if op == OP_ERROR => self.end(),
            Stage::Sending(_) => {
                // A repeated ACK gets nothing: answering it would send every later block twice
                // (RFC 1123).
                if op != OP_ACK || number != self.number() || !payload.is_empty() {
                    return true;
                }
                self.acked(now)
            }
            Stage::Receiving(_) => op != OP_DATA || self.take(number, payload, now),
            Stage::Closing => {
                op == OP_DATA && number == self.number() && self.sends < SENDS && self.send(now)
            }
        }
    }

    /// The peer has the last block sent: sends the next, or ends after the last one.
    fn acked(&mut self, now: Instant) -> bool {
        if self.len < 4 + BLOCK {
            onetdns_core::debug!(event = "tftp.sent", client = %self.client, file = %self.name, bytes = self.bytes, "Sent TFTP file");
            return false;
        }
        if self.number() == u16::MAX {
            let limit = error_packet(0, "Classic TFTP block limit exceeded");
            let _ = self.sock.send_to(&limit, self.client);
            return false;
        }
        self.send_block(now)
    }

    /// Sends the next block: read in place if the page cache holds it, or else by the disk thread.
    fn send_block(&mut self, now: Instant) -> bool {
        let offset = u64::from(self.number()) * BLOCK as u64;
        let Stage::Sending(file) = &self.stage else {
            return false;
        };
        let cached = read_full(&mut self.packet[4..], offset, |buf, at| {
            read_cached(file, buf, at)
        });
        if let Ok(len) = cached {
            return self.data(len, now);
        }
        let Stage::Sending(file) = std::mem::replace(&mut self.stage, Stage::Closing) else {
            return false;
        };
        self.wait(move || {
            let mut block = Box::new([0; BLOCK]);
            let read = read_full(&mut *block, offset, |buf, at| file.read_at(buf, at));
            Done::Read { file, block, read }
        })
    }

    /// Writes the next block of an upload, then acknowledges it; the last block is put in place
    /// before its ACK.
    fn take(&mut self, number: u16, payload: &[u8], now: Instant) -> bool {
        // Our ACK was lost, so the peer sent its block again.
        if number != self.next() {
            return self.sends >= SENDS || self.send(now);
        }
        let size = self.bytes + payload.len() as u64;
        if size > MAX_WRITE {
            let error = "the upload exceeds the file size limit";
            return self.refuse(3, "Disk full or allocation exceeded", &error);
        }
        if payload.len() == BLOCK && number == u16::MAX {
            let error = "the upload's block numbers would wrap around";
            return self.refuse(3, "Classic TFTP block limit exceeded", &error);
        }
        let Stage::Receiving(mut upload) = std::mem::replace(&mut self.stage, Stage::Closing)
        else {
            return false;
        };
        self.bytes = size;
        let (mut block, len) = ([0; BLOCK], payload.len());
        block[..len].copy_from_slice(payload);
        self.wait(move || {
            match upload
                .file_mut()
                .and_then(|file| file.write_all(&block[..len]))
            {
                Err(error) => Done::Wrote(Err(error)),
                Ok(()) if len < BLOCK => Done::Installed(upload.commit()),
                Ok(()) => Done::Wrote(Ok(upload)),
            }
        })
    }

    /// Goes on once the disk job is done; false once over.
    fn settle(&mut self, now: Instant) -> bool {
        let Stage::Waiting { job, abandoned } = &self.stage else {
            return true;
        };
        match job.try_recv() {
            Ok(done) => {
                let abandoned = *abandoned;
                self.resume(done, abandoned, now)
            }
            Err(TryRecvError::Empty) => true,
            Err(TryRecvError::Disconnected) => {
                self.refuse(0, "Server error", &"the TFTP disk thread has stopped")
            }
        }
    }

    /// Goes on from what the disk job did, unless the peer gave up meanwhile; false once over.
    fn resume(&mut self, done: Done, abandoned: bool, now: Instant) -> bool {
        match done {
            Done::Created(Ok(upload)) | Done::Wrote(Ok(upload)) if abandoned => {
                self.discard(upload)
            }
            Done::Opened(Ok(_)) | Done::Read { .. } if abandoned => false,
            Done::Opened(Ok(file)) => {
                self.stage = Stage::Sending(file);
                self.send_block(now)
            }
            Done::Opened(Err(error)) => {
                if let Some(count) = sampled(&READ_REJECTED) {
                    onetdns_core::warn!(event = "tftp.read_rejected", client = %self.client, file = %self.name, count = count, %error, "Could not serve the requested boot file; this device will fail to network boot");
                }
                let _ = self
                    .sock
                    .send_to(&error_packet(1, "File not found"), self.client);
                false
            }
            Done::Read {
                file,
                block,
                read: Ok(len),
            } => {
                self.packet[4..4 + len].copy_from_slice(&block[..len]);
                self.stage = Stage::Sending(file);
                self.data(len, now)
            }
            Done::Read {
                read: Err(error), ..
            } => self.refuse(0, "Could not read the file", &error),
            Done::Created(Ok(upload)) => {
                self.stage = Stage::Receiving(upload);
                self.ack(0, now)
            }
            Done::Wrote(Ok(upload)) => {
                self.stage = Stage::Receiving(upload);
                self.ack(self.next(), now)
            }
            Done::Installed(Ok(())) => {
                onetdns_core::debug!(event = "tftp.received", client = %self.client, file = %self.name, bytes = self.bytes, "Received TFTP file");
                self.stage = Stage::Closing;
                !abandoned && self.ack(self.next(), now)
            }
            Done::Created(Err(error)) | Done::Wrote(Err(error)) | Done::Installed(Err(error)) => {
                self.refuse(2, "Access denied", &error)
            }
            Done::Discarded => false,
        }
    }

    /// The peer did not answer in time: sends again, or ends; false once over.
    fn expire(&mut self, now: Instant) -> bool {
        match self.stage {
            Stage::Waiting { .. } => true,
            Stage::Closing => false,
            _ if self.sends < SENDS => self.send(now),
            Stage::Sending(_) => {
                if let Some(count) = sampled(&READ_ABORTED) {
                    onetdns_core::warn!(event = "tftp.read_aborted", client = %self.client, file = %self.name, block = self.number(), count = count, "No answer to the last block; aborted the transfer, so this device cannot finish network boot");
                }
                false
            }
            Stage::Receiving(_) => {
                self.refuse(2, "Access denied", &"the upload did not finish in time")
            }
        }
    }

    /// Sends the next block, whose `len` bytes are in place in the packet.
    fn data(&mut self, len: usize, now: Instant) -> bool {
        self.bytes += len as u64;
        self.send_new(OP_DATA, self.next(), len, now)
    }

    fn ack(&mut self, number: u16, now: Instant) -> bool {
        self.send_new(OP_ACK, number, 0, now)
    }

    /// Makes `op` `number` the last packet, with the `len` bytes in place after it, and sends it.
    fn send_new(&mut self, op: u16, number: u16, len: usize, now: Instant) -> bool {
        self.packet[..2].copy_from_slice(&op.to_be_bytes());
        self.packet[2..4].copy_from_slice(&number.to_be_bytes());
        self.len = 4 + len;
        self.sends = 0;
        self.send(now)
    }

    /// Sends the last packet; false, and the transfer ends, if it could not go out.
    fn send(&mut self, now: Instant) -> bool {
        if let Err(error) = self.sock.send_to(&self.packet[..self.len], self.client) {
            match self.stage {
                Stage::Sending(_) => {
                    if let Some(count) = sampled(&READ_ABORTED) {
                        onetdns_core::warn!(event = "tftp.read_aborted", client = %self.client, file = %self.name, block = self.number(), count = count, %error, "Could not send a boot file block; aborted the transfer");
                    }
                }
                Stage::Receiving(_) => self.failed(&error),
                Stage::Waiting { .. } | Stage::Closing => {}
            }
            return self.end();
        }
        self.sends += 1;
        self.due = Some(now + RETRANSMIT);
        true
    }

    /// Ends the transfer with an ERROR to the peer.
    fn refuse(&mut self, code: u16, message: &str, error: &dyn Display) -> bool {
        let _ = self.sock.send_to(&error_packet(code, message), self.client);
        self.failed(error);
        self.end()
    }

    /// Ends the transfer; one that still holds an upload ends once the disk thread has removed it,
    /// and keeps its slot until then.
    fn end(&mut self) -> bool {
        match std::mem::replace(&mut self.stage, Stage::Closing) {
            Stage::Receiving(upload) => self.discard(upload),
            _ => false,
        }
    }

    fn discard(&mut self, upload: TempUpload) -> bool {
        self.wait(move || {
            drop(upload);
            Done::Discarded
        })
    }

    /// Hands `work` to the disk thread and waits for what it did.
    fn wait(&mut self, work: impl FnOnce() -> Done + Send + 'static) -> bool {
        let job = self.disk.run(work);
        self.stage = Stage::Waiting {
            job,
            abandoned: false,
        };
        self.due = None;
        true
    }

    fn failed(&self, error: &dyn Display) {
        match self.op {
            Op::Read => {
                if let Some(count) = sampled(&READ_ABORTED) {
                    onetdns_core::warn!(event = "tftp.read_aborted", client = %self.client, file = %self.name, block = self.next(), count = count, %error, "Failed to read the boot file; aborted the transfer");
                }
            }
            Op::Write => {
                if let Some(count) = sampled(&RECEIVE_FAILED) {
                    onetdns_core::warn!(event = "tftp.receive_failed", client = %self.client, file = %self.name, count = count, %error, "Failed to receive TFTP file");
                }
            }
        }
    }

    /// The number of the last packet sent.
    fn number(&self) -> u16 {
        u16::from_be_bytes([self.packet[2], self.packet[3]])
    }

    /// The number of the block after it.
    fn next(&self) -> u16 {
        self.number().wrapping_add(1)
    }
}

impl Drop for Transfer<'_> {
    fn drop(&mut self) {
        self.disk.transfers.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Fills `buf` from `offset` of a file, short only at its end.
fn read_full(
    buf: &mut [u8],
    offset: u64,
    mut read_at: impl FnMut(&mut [u8], u64) -> io::Result<usize>,
) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match read_at(&mut buf[filled..], offset + filled as u64) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// Reads only what the page cache holds, and fails rather than wait on the disk.
#[cfg(target_os = "linux")]
pub(super) fn read_cached(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let count: libc::c_long = 1;
    // The offset goes in two halves, and a 64-bit kernel ignores the high one.
    let (low, high) = (offset as libc::c_ulong, (offset >> 32) as libc::c_ulong);
    // A system call, since the musl that release builds link lacks preadv2.
    // SAFETY: the one iovec covers `buf`, which outlives the call.
    let read = unsafe {
        libc::syscall(
            libc::SYS_preadv2,
            libc::c_long::from(file.as_raw_fd()),
            std::ptr::from_ref(&iov),
            count,
            low,
            high,
            libc::c_long::from(libc::RWF_NOWAIT),
        )
    };
    usize::try_from(read).map_err(|_| io::Error::last_os_error())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn read_cached(_: &File, _: &mut [u8], _: u64) -> io::Result<usize> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::poll::Bell;
    use onetdns_core::test_scratch::ScratchDir;
    use std::sync::mpsc;

    #[test]
    /// A transfer whose disk job fails, or whose disk thread is gone, ends with an ERROR, so the
    /// peer does not send again until it gives up (RFC 1350).
    fn a_failed_disk_job_ends_the_transfer_with_an_error() {
        let root = ScratchDir::new();
        std::fs::write(root.join("boot.bin"), [1u8; 10]).unwrap();
        let bell = Bell::new().unwrap();
        let disk = Disk::start("tftp-test", bell.addr()).unwrap();
        let peer = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let unreadable = Done::Read {
            file: File::open(root.join("boot.bin")).unwrap(),
            block: Box::new([0; BLOCK]),
            read: Err(io::ErrorKind::Other.into()),
        };
        for (case, op, done) in [
            ("블록을 읽지 못한 읽기 전송", Op::Read, Some(unreadable)),
            ("디스크 스레드가 멈춘 읽기 전송", Op::Read, None),
            ("디스크 스레드가 멈춘 업로드", Op::Write, None),
        ] {
            let (outcome, job) = mpsc::sync_channel(1);
            if let Some(done) = done {
                outcome.send(done).unwrap();
            }
            drop(outcome);
            let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
            let client = peer.local_addr().unwrap();
            let mut transfer = Transfer::new(sock, client, "boot.bin".into(), op, &disk, job);
            let going = transfer.step(false, &mut [0; 4 + BLOCK], Instant::now());
            assert!(!going, "{case}: 전송이 끝나지 않았다");
            let mut packet = [0u8; 64];
            peer.recv_from(&mut packet)
                .unwrap_or_else(|error| panic!("{case}: 상대에게 ERROR 를 보내지 않았다: {error}"));
            assert_eq!(&packet[..4], &[0, OP_ERROR as u8, 0, 0], "{case}");
        }
    }
}
