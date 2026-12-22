//! One transfer, driven by the server thread: its own socket, whose port is the transfer ID
//! (RFC 1350), the file it reads or writes, and the last packet it sent, which goes out again until
//! the peer answers.

use std::fmt::Display;
use std::fs::File;
use std::io::{self, Write};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::FileExt;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use onetdns_core::log::sampled;

use super::install::Installer;
use super::{error_packet, TempUpload, BLOCK, MAX_WRITE, OP_ACK, OP_DATA, OP_ERROR};

/// A peer that does not answer gets the last packet this many times in all.
const SENDS: u8 = 5;
/// How long a transfer waits for its peer before sending again.
pub(super) const RETRANSMIT: Duration = Duration::from_secs(2);

static READ_ABORTED: AtomicU64 = AtomicU64::new(0);
static RECEIVE_FAILED: AtomicU64 = AtomicU64::new(0);

pub(super) struct Transfer<'s> {
    pub(super) sock: UdpSocket,
    client: SocketAddr,
    name: String,
    stage: Stage<'s>,
    /// Times the last packet went out.
    sends: u8,
    /// When it goes out again, or the transfer ends; none while an upload is being installed.
    pub(super) due: Option<Instant>,
}

enum Stage<'s> {
    /// `block` waits for its ACK and holds `len` bytes; a shorter block than `BLOCK` ends the file.
    Sending { file: File, block: u16, len: usize },
    /// `block` is the last one acknowledged.
    Receiving {
        upload: TempUpload,
        installer: &'s Installer,
        block: u16,
        written: u64,
    },
    /// The last block, `block`, completed an upload of `bytes`, which is being put in place. Its
    /// ACK waits for the outcome.
    Installing {
        outcome: Receiver<io::Result<()>>,
        block: u16,
        bytes: u64,
    },
    /// The upload is in place; a repeated last block gets its ACK again until the peer is quiet.
    Closing { block: u16 },
}

impl<'s> Transfer<'s> {
    /// Starts by sending the first block; `None` if it could not go out.
    pub(super) fn send_file(
        sock: UdpSocket,
        client: SocketAddr,
        name: String,
        file: File,
        now: Instant,
    ) -> Option<Self> {
        let stage = Stage::Sending {
            file,
            block: 1,
            len: 0,
        };
        Self::start(sock, client, name, stage, now)
    }

    /// Starts by acknowledging the request as block 0; `None` if that could not go out.
    pub(super) fn receive_file(
        sock: UdpSocket,
        client: SocketAddr,
        name: String,
        upload: TempUpload,
        installer: &'s Installer,
        now: Instant,
    ) -> Option<Self> {
        let stage = Stage::Receiving {
            upload,
            installer,
            block: 0,
            written: 0,
        };
        Self::start(sock, client, name, stage, now)
    }

    fn start(
        sock: UdpSocket,
        client: SocketAddr,
        name: String,
        stage: Stage<'s>,
        now: Instant,
    ) -> Option<Self> {
        let mut transfer = Transfer {
            sock,
            client,
            name,
            stage,
            sends: 0,
            due: None,
        };
        let sent = transfer.send(now);
        sent.then_some(transfer)
    }

    /// Reads a packet if one came, takes the outcome of an install if it is in, then sends again or
    /// ends if the peer is late; false once over.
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
            // Keeps its slot until the install is done, even once the peer gives up, so the limit
            // on transfers also bounds the installs queued.
            Stage::Installing { .. } => true,
            // The peer gave up, and an ERROR is never answered (RFC 1350).
            _ if op == OP_ERROR => false,
            Stage::Sending { block, len, .. } => {
                // A repeated ACK gets nothing: answering it would send every later block twice
                // (RFC 1123).
                if op != OP_ACK || number != *block || !payload.is_empty() {
                    return true;
                }
                if *len < BLOCK {
                    return false;
                }
                if *block == u16::MAX {
                    let limit = error_packet(0, "Classic TFTP block limit exceeded");
                    let _ = self.sock.send_to(&limit, self.client);
                    return false;
                }
                *block += 1;
                self.sends = 0;
                self.send(now)
            }
            Stage::Receiving { .. } => op != OP_DATA || self.take(number, payload, now),
            Stage::Closing { block } => {
                op == OP_DATA && number == *block && self.sends < SENDS && self.send(now)
            }
        }
    }

    /// Writes the next block of an upload and acknowledges it; the last one goes to the installer.
    fn take(&mut self, number: u16, payload: &[u8], now: Instant) -> bool {
        let Stage::Receiving {
            upload,
            installer,
            block,
            written,
        } = &mut self.stage
        else {
            return false;
        };
        // Our ACK was lost, so the peer sent its block again.
        if number != block.wrapping_add(1) {
            return self.sends >= SENDS || self.send(now);
        }
        let size = *written + payload.len() as u64;
        if size > MAX_WRITE {
            let error = "the upload exceeds the file size limit";
            return self.refuse(3, "Disk full or allocation exceeded", &error);
        }
        if payload.len() == BLOCK && number == u16::MAX {
            let error = "the upload's block numbers would wrap around";
            return self.refuse(3, "Classic TFTP block limit exceeded", &error);
        }
        if let Err(error) = upload.file_mut().and_then(|file| file.write_all(payload)) {
            return self.refuse(2, "Access denied", &error);
        }
        (*block, *written) = (number, size);
        self.sends = 0;
        if payload.len() == BLOCK {
            return self.send(now);
        }
        let installer = *installer;
        let closing = Stage::Closing { block: number };
        let Stage::Receiving { upload, .. } = std::mem::replace(&mut self.stage, closing) else {
            return false;
        };
        match installer.install(upload) {
            Ok(outcome) => {
                self.stage = Stage::Installing {
                    outcome,
                    block: number,
                    bytes: size,
                };
                self.due = None;
                true
            }
            Err(error) => self.refuse(2, "Access denied", &error),
        }
    }

    /// Once the install is done, acknowledges the last block, or refuses the upload; false once
    /// over.
    fn settle(&mut self, now: Instant) -> bool {
        let Stage::Installing {
            outcome,
            block,
            bytes,
        } = &self.stage
        else {
            return true;
        };
        let installed = match outcome.try_recv() {
            Err(TryRecvError::Empty) => return true,
            Ok(installed) => installed,
            Err(TryRecvError::Disconnected) => {
                Err(io::Error::other("the TFTP install thread has stopped"))
            }
        };
        let (block, bytes) = (*block, *bytes);
        if let Err(error) = installed {
            return self.refuse(2, "Access denied", &error);
        }
        onetdns_core::debug!(event = "tftp.received", client = %self.client, file = %self.name, bytes, "Received TFTP file");
        self.stage = Stage::Closing { block };
        self.send(now)
    }

    /// The peer did not answer in time: sends again, or ends; false once over.
    fn expire(&mut self, now: Instant) -> bool {
        match self.stage {
            Stage::Closing { .. } => false,
            Stage::Installing { .. } => true,
            _ if self.sends < SENDS => self.send(now),
            Stage::Sending { block, .. } => {
                if let Some(count) = sampled(&READ_ABORTED) {
                    onetdns_core::warn!(event = "tftp.read_aborted", client = %self.client, block = block, count = count, "No answer to the last block; aborted the transfer, so this device cannot finish network boot");
                }
                false
            }
            Stage::Receiving { .. } => {
                self.refuse(2, "Access denied", &"the upload did not finish in time")
            }
        }
    }

    /// Sends what the stage waits on an answer to: the waiting block, or the ACK of the last one
    /// received. False if it could not go out.
    fn send(&mut self, now: Instant) -> bool {
        let mut packet = [0u8; 4 + BLOCK];
        let (op, block, len) = match &mut self.stage {
            Stage::Sending { file, block, len } => match read_block(file, *block, &mut packet[4..])
            {
                Ok(read) => {
                    *len = read;
                    (OP_DATA, *block, read)
                }
                Err(error) => {
                    if let Some(count) = sampled(&READ_ABORTED) {
                        onetdns_core::warn!(event = "tftp.read_aborted", client = %self.client, block = *block, count = count, %error, "Failed to read the boot file; aborted the transfer");
                    }
                    return false;
                }
            },
            Stage::Receiving { block, .. } | Stage::Closing { block } => (OP_ACK, *block, 0),
            // The last block's ACK waits for the install.
            Stage::Installing { .. } => return true,
        };
        packet[..2].copy_from_slice(&op.to_be_bytes());
        packet[2..4].copy_from_slice(&block.to_be_bytes());
        if let Err(error) = self.sock.send_to(&packet[..4 + len], self.client) {
            match self.stage {
                Stage::Sending { .. } => {
                    if let Some(count) = sampled(&READ_ABORTED) {
                        onetdns_core::warn!(event = "tftp.read_aborted", client = %self.client, block = block, count = count, %error, "Could not send a boot file block; aborted the transfer");
                    }
                }
                Stage::Receiving { .. } => self.failed(&error),
                Stage::Installing { .. } | Stage::Closing { .. } => {}
            }
            return false;
        }
        self.sends += 1;
        self.due = Some(now + RETRANSMIT);
        true
    }

    /// Ends an upload with an ERROR to the peer.
    fn refuse(&self, code: u16, message: &str, error: &dyn Display) -> bool {
        let _ = self.sock.send_to(&error_packet(code, message), self.client);
        self.failed(error);
        false
    }

    fn failed(&self, error: &dyn Display) {
        if let Some(count) = sampled(&RECEIVE_FAILED) {
            onetdns_core::warn!(event = "tftp.receive_failed", client = %self.client, file = %self.name, count = count, %error, "Failed to receive TFTP file");
        }
    }
}

/// Block `block` of `file`, short only at the end of the file.
fn read_block(file: &File, block: u16, buf: &mut [u8]) -> io::Result<usize> {
    let start = u64::from(block - 1) * BLOCK as u64;
    let mut filled = 0;
    while filled < buf.len() {
        match file.read_at(&mut buf[filled..], start + filled as u64) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}
