//! Transfers received without a thread, from connect to the closing SOA, under deadlines and one
//! response buffer budget shared by every transfer.

use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::{AsSocket, Interest, PollSet};

use super::axfr::{build_axfr_query, AxfrSequence};
use super::ixfr::{build_ixfr_query, IxfrSequence};
use super::xfr::{
    encode_xfr_request, PreparedXfrIo, XfrFrame, MAX_AXFR_MESSAGES, MAX_AXFR_WIRE_BYTES,
};
use super::SecondaryRefreshJob;
use crate::zones::tsig::TsigKeys;

/// Without a byte from the peer for this long, the transfer is cut.
const SECONDARY_XFR_IDLE_TIMEOUT: Duration = Duration::from_secs(2);

/// Throughput a transfer must keep to extend its total deadline.
const SECONDARY_XFR_MIN_PROGRESS_BYTES_PER_SEC: u64 = 16 * 1024;

/// Grows only with response bytes actually received, so a peer dripping bytes cannot stretch it.
struct XfrProgressDeadline {
    started: Instant,
    /// Allowed even without progress, for connecting and sending the request.
    base_timeout: Duration,
    response_bytes: u64,
}

impl XfrProgressDeadline {
    fn new(started: Instant, base_timeout: Duration) -> Self {
        Self {
            started,
            base_timeout,
            response_bytes: 0,
        }
    }

    fn record_response_bytes(&mut self, bytes: usize) {
        self.response_bytes = self
            .response_bytes
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
    }

    fn allowed(&self) -> Duration {
        let seconds = self.response_bytes / SECONDARY_XFR_MIN_PROGRESS_BYTES_PER_SEC;
        let remainder = self.response_bytes % SECONDARY_XFR_MIN_PROGRESS_BYTES_PER_SEC;
        let nanos =
            remainder.saturating_mul(1_000_000_000) / SECONDARY_XFR_MIN_PROGRESS_BYTES_PER_SEC;
        self.base_timeout
            .saturating_add(Duration::from_secs(seconds))
            .saturating_add(Duration::from_nanos(nanos))
    }

    /// None past what `Instant` can hold.
    fn deadline(&self) -> Option<Instant> {
        self.started.checked_add(self.allowed())
    }

    fn expired(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|deadline| now >= deadline)
    }
}

/// Connections in progress at once; more than the parsers, since waiting on the network takes no
/// thread.
pub(super) const SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT: usize = 64;

/// Conservative per-frame bookkeeping outside the payload.
pub(super) const SECONDARY_XFR_FRAME_OVERHEAD_BYTES: usize =
    2 + 2 * std::mem::size_of::<Box<[u8]>>();

/// Shared by the response buffers of every transfer in flight.
const SECONDARY_XFR_BUFFER_BUDGET_BYTES: usize =
    MAX_AXFR_WIRE_BYTES + MAX_AXFR_MESSAGES * (SECONDARY_XFR_FRAME_OVERHEAD_BYTES - 2);

const _: () = assert!(SECONDARY_XFR_BUFFER_BUDGET_BYTES < 65 * 1024 * 1024);

/// Frames one connection finishes in a round, so the connections share the task. A frame holds at
/// most 64 KiB, so this also bounds the bytes.
const SECONDARY_XFR_FRAMES_PER_POLL: usize = 4;

/// Exact response buffer count shared by every transfer listener.
pub(super) struct XfrBufferBudget {
    limit: usize,
    used: std::sync::atomic::AtomicUsize,
}

impl XfrBufferBudget {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            used: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(super) fn reservation(self: &Arc<Self>) -> XfrBufferReservation {
        XfrBufferReservation {
            budget: self.clone(),
            bytes: 0,
        }
    }

    #[cfg(test)]
    /// For tests.
    fn used(&self) -> usize {
        self.used.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// One transfer's share of the global response buffer, returned on drop.
pub(super) struct XfrBufferReservation {
    budget: Arc<XfrBufferBudget>,
    bytes: usize,
}

impl XfrBufferReservation {
    /// Only within the global limit.
    pub(super) fn try_grow(&mut self, additional: usize) -> bool {
        let mut used = self.budget.used.load(std::sync::atomic::Ordering::Acquire);
        loop {
            let Some(next) = used.checked_add(additional) else {
                return false;
            };
            if next > self.budget.limit {
                return false;
            }
            match self.budget.used.compare_exchange_weak(
                used,
                next,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.bytes += additional;
                    return true;
                }
                Err(actual) => used = actual,
            }
        }
    }
}

impl Drop for XfrBufferReservation {
    fn drop(&mut self) {
        self.budget
            .used
            .fetch_sub(self.bytes, std::sync::atomic::Ordering::AcqRel);
    }
}

enum SecondaryXfrBoundary {
    Axfr(AxfrSequence),
    Ixfr(IxfrSequence),
}

impl SecondaryXfrBoundary {
    fn accept(&mut self, message: &onetdns_proto::Message) -> Result<bool, String> {
        match self {
            Self::Axfr(sequence) => sequence.accept(message),
            Self::Ixfr(sequence) => sequence.accept(message),
        }
    }
}

enum SecondaryXfrAdmissionState {
    Connecting,
    Writing { offset: usize },
    ReadingLength { bytes: [u8; 2], offset: usize },
    ReadingMessage { bytes: Vec<u8>, offset: usize },
}

/// Transfer received without a thread from connect to the closing SOA. Slow peers holding transfer
/// workers would keep healthy zones from refreshing, so only complete transfers reach the parser.
struct PendingSecondaryXfrAdmission {
    job: SecondaryRefreshJob,
    remote_serial: u32,
    current: Option<onetdns_authority::Zone>,
    stream: std::net::TcpStream,
    query: onetdns_proto::Message,
    framed_wire: Box<[u8]>,
    request_mac: Option<Vec<u8>>,
    messages: Vec<XfrFrame>,
    boundary: SecondaryXfrBoundary,
    reservation: XfrBufferReservation,
    /// Includes the length prefixes.
    wire_bytes: usize,
    progress_deadline: XfrProgressDeadline,
    /// Since the last progress.
    idle_deadline: Instant,
    state: SecondaryXfrAdmissionState,
}

/// Received through the closing SOA, ready for verification and zone building.
pub(super) struct PreparedSecondaryXfr {
    pub(super) job: SecondaryRefreshJob,
    pub(super) remote_serial: u32,
    pub(super) current: Option<onetdns_authority::Zone>,
    pub(super) io: PreparedXfrIo,
    /// Held until the zone is built.
    pub(super) reservation: XfrBufferReservation,
}

pub(super) struct SecondaryXfrAdmission {
    pending: Vec<PendingSecondaryXfrAdmission>,
    budget: Arc<XfrBufferBudget>,
    /// Which connections `poll` advances, so a round costs one call for those with nothing to do.
    ready: PollSet,
}

impl PendingSecondaryXfrAdmission {
    /// The socket, watched for what the next step waits on.
    fn watched(&self) -> (&dyn AsSocket, Interest) {
        let interest = match self.state {
            SecondaryXfrAdmissionState::Connecting | SecondaryXfrAdmissionState::Writing { .. } => {
                Interest::Write
            }
            SecondaryXfrAdmissionState::ReadingLength { .. }
            | SecondaryXfrAdmissionState::ReadingMessage { .. } => Interest::Read,
        };
        (&self.stream, interest)
    }

    /// When the transfer is cut unless bytes come first.
    fn wake_at(&self) -> Instant {
        self.progress_deadline
            .deadline()
            .map_or(self.idle_deadline, |total| total.min(self.idle_deadline))
    }

    /// Advances a bounded amount; true when done. False leaves the next step waiting on the socket,
    /// for the connect to finish, room to write, or bytes to read.
    fn advance(&mut self) -> Result<bool, String> {
        use std::io::{Read, Write};

        let mut frames = 0usize;
        loop {
            match &mut self.state {
                SecondaryXfrAdmissionState::Connecting => {
                    if let Some(error) = self.stream.take_error().map_err(|e| e.to_string())? {
                        return Err(format!("XFR TCP connection failed: {error}"));
                    }
                    match self.stream.peer_addr() {
                        Ok(_) => {
                            self.state = SecondaryXfrAdmissionState::Writing { offset: 0 };
                            self.idle_deadline = Instant::now() + SECONDARY_XFR_IDLE_TIMEOUT;
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::NotConnected
                                    | std::io::ErrorKind::Interrupted
                            ) =>
                        {
                            return Ok(false);
                        }
                        Err(error) => {
                            return Err(format!(
                                "Could not check the XFR TCP connection state: {error}"
                            ));
                        }
                    }
                }
                SecondaryXfrAdmissionState::Writing { offset } => {
                    match self.stream.write(&self.framed_wire[*offset..]) {
                        Ok(0) => {
                            return Err(
                                "The connection closed while sending the XFR query".to_string()
                            )
                        }
                        Ok(written) => {
                            *offset += written;
                            self.idle_deadline = Instant::now() + SECONDARY_XFR_IDLE_TIMEOUT;
                            if *offset == self.framed_wire.len() {
                                self.state = SecondaryXfrAdmissionState::ReadingLength {
                                    bytes: [0; 2],
                                    offset: 0,
                                };
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            return Ok(false);
                        }
                        Err(error) => return Err(format!("Could not send the XFR query: {error}")),
                    }
                }
                SecondaryXfrAdmissionState::ReadingLength { bytes, offset } => {
                    if *offset == bytes.len() {
                        let length = u16::from_be_bytes(*bytes) as usize;
                        if length == 0 {
                            return Err("XFR response frame length is zero".to_string());
                        }
                        if self.messages.len() >= MAX_AXFR_MESSAGES {
                            return Err("Zone transfer response has no closing SOA".to_string());
                        }
                        let wire_bytes =
                            self.wire_bytes.checked_add(2 + length).ok_or_else(|| {
                                "AXFR transfer size calculation overflowed".to_string()
                            })?;
                        if wire_bytes > MAX_AXFR_WIRE_BYTES {
                            return Err("AXFR response exceeds the total size limit".to_string());
                        }
                        let charge = length
                            .checked_add(SECONDARY_XFR_FRAME_OVERHEAD_BYTES)
                            .ok_or_else(|| {
                                "XFR response buffer size calculation overflowed".to_string()
                            })?;
                        if !self.reservation.try_grow(charge) {
                            return Err(
                                "Concurrent XFR response buffers reached the total memory limit"
                                    .to_string(),
                            );
                        }
                        self.wire_bytes = wire_bytes;
                        self.state = SecondaryXfrAdmissionState::ReadingMessage {
                            bytes: vec![0; length],
                            offset: 0,
                        };
                        continue;
                    }
                    match self.stream.read(&mut bytes[*offset..]) {
                        Ok(0) => {
                            return Err(
                                "The connection closed before the closing XFR SOA".to_string()
                            );
                        }
                        Ok(read) => {
                            *offset += read;
                            self.progress_deadline.record_response_bytes(read);
                            self.idle_deadline = Instant::now() + SECONDARY_XFR_IDLE_TIMEOUT;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            return Ok(false);
                        }
                        Err(error) => {
                            return Err(format!("Could not read the XFR response length: {error}"));
                        }
                    }
                }
                SecondaryXfrAdmissionState::ReadingMessage { bytes, offset } => {
                    if *offset == bytes.len() {
                        let wire = std::mem::take(bytes);
                        let message = onetdns_proto::Message::parse(&wire).map_err(|_| {
                            "Could not parse the zone transfer response".to_string()
                        })?;
                        let complete = if message.header.rcode != 0 {
                            true
                        } else {
                            self.boundary.accept(&message)?
                        };
                        self.messages.push(XfrFrame {
                            wire: wire.into_boxed_slice(),
                            received: onetdns_core::unix_now(),
                        });
                        frames += 1;
                        self.state = SecondaryXfrAdmissionState::ReadingLength {
                            bytes: [0; 2],
                            offset: 0,
                        };
                        if complete {
                            return Ok(true);
                        }
                        if frames >= SECONDARY_XFR_FRAMES_PER_POLL {
                            return Ok(false);
                        }
                        continue;
                    }
                    match self.stream.read(&mut bytes[*offset..]) {
                        Ok(0) => {
                            return Err(
                                "The connection closed before the closing XFR SOA".to_string()
                            );
                        }
                        Ok(read) => {
                            *offset += read;
                            self.progress_deadline.record_response_bytes(read);
                            self.idle_deadline = Instant::now() + SECONDARY_XFR_IDLE_TIMEOUT;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            return Ok(false);
                        }
                        Err(error) => {
                            return Err(format!("Could not read the XFR response body: {error}"));
                        }
                    }
                }
            }
        }
    }

    fn into_prepared(self) -> PreparedSecondaryXfr {
        let Self {
            job,
            remote_serial,
            current,
            query,
            request_mac,
            messages,
            reservation,
            ..
        } = self;
        PreparedSecondaryXfr {
            job,
            remote_serial,
            current,
            io: PreparedXfrIo {
                query,
                request_mac,
                messages,
            },
            reservation,
        }
    }
}

impl Default for SecondaryXfrAdmission {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            budget: Arc::new(XfrBufferBudget::new(SECONDARY_XFR_BUFFER_BUDGET_BYTES)),
            ready: PollSet::default(),
        }
    }
}

impl SecondaryXfrAdmission {
    pub(super) fn len(&self) -> usize {
        self.pending.len()
    }

    /// Each connection's socket, watched for what its next step waits on.
    pub(super) fn watched(&self) -> impl Iterator<Item = (&dyn AsSocket, Interest)> {
        self.pending
            .iter()
            .map(PendingSecondaryXfrAdmission::watched)
    }

    /// When the first connection is cut unless bytes come first.
    pub(super) fn wake_at(&self) -> Option<Instant> {
        self.pending
            .iter()
            .map(PendingSecondaryXfrAdmission::wake_at)
            .min()
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&SecondaryRefreshJob) -> bool) {
        self.pending.retain(|pending| keep(&pending.job));
    }

    pub(super) fn start(
        &mut self,
        job: SecondaryRefreshJob,
        remote_serial: u32,
        current: Option<onetdns_authority::Zone>,
        tsig_keys: &TsigKeys,
        timeout: Duration,
    ) -> Result<(), Box<(SecondaryRefreshJob, String)>> {
        if self.pending.len() >= SECONDARY_XFR_ADMISSION_MAX_IN_FLIGHT {
            return Err(Box::new((
                job,
                "XFR admission connection limit reached".to_string(),
            )));
        }
        let origin = job.entry.name.clone();
        let key = tsig_keys
            .find(job.entry.tsig_key.as_deref())
            .map(Arc::as_ref);
        if job.entry.tsig_key.is_some() && key.is_none() {
            return Err(Box::new((
                job,
                "Could not find the TSIG key for the secondary zone".to_string(),
            )));
        }

        let current = if job.force_axfr { None } else { current };
        let boundary = match current.as_ref() {
            Some(current) if !job.entry.is_catalog() => {
                SecondaryXfrBoundary::Ixfr(IxfrSequence::new(current))
            }
            _ => SecondaryXfrBoundary::Axfr(AxfrSequence::new(&origin)),
        };
        let mut query = match current.as_ref() {
            Some(current) if !job.entry.is_catalog() => match build_ixfr_query(current) {
                Ok(query) => query,
                Err(error) => return Err(Box::new((job, error))),
            },
            _ => build_axfr_query(&origin),
        };
        query.header.id = u16::from_ne_bytes(onetdns_core::random_array());
        let encoded = match encode_xfr_request(query, key) {
            Ok(encoded) => encoded,
            Err(error) => return Err(Box::new((job, error))),
        };
        let address = job.entry.primary_addr();
        let any = match address {
            std::net::SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
            std::net::SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let stream = match onetdns_core::tcp::start_connect(address, any) {
            Ok(stream) => stream,
            Err(error) => {
                return Err(Box::new((
                    job,
                    format!("Could not start the XFR TCP connection: {error}"),
                )));
            }
        };
        let _ = stream.set_nodelay(true);
        let now = Instant::now();
        self.pending.push(PendingSecondaryXfrAdmission {
            job,
            remote_serial,
            current,
            stream,
            query: encoded.query,
            framed_wire: encoded.framed_wire,
            request_mac: encoded.request_mac,
            messages: Vec::new(),
            boundary,
            reservation: self.budget.reservation(),
            wire_bytes: 0,
            progress_deadline: XfrProgressDeadline::new(now, timeout),
            // Connecting has no bytes to credit, so the base total time applies; after connecting,
            // each read or write moves a short no-progress deadline.
            idle_deadline: now + timeout,
            state: SecondaryXfrAdmissionState::Connecting,
        });
        Ok(())
    }

    /// Cuts the connections past a deadline and gives each ready one a fair share of work.
    pub(super) fn poll(
        &mut self,
    ) -> (
        Vec<PreparedSecondaryXfr>,
        Vec<(SecondaryRefreshJob, String)>,
    ) {
        let now = Instant::now();
        let mut ready = Vec::new();
        let mut failed = Vec::new();
        // If the check fails, every connection is tried; one with nothing to do costs only a call.
        let checked = !self.pending.is_empty()
            && self
                .ready
                .wait(
                    self.pending
                        .iter()
                        .map(PendingSecondaryXfrAdmission::watched),
                    Duration::ZERO,
                )
                .is_ok();
        let mut index = self.pending.len();
        while index > 0 {
            index -= 1;
            // Removal swaps in only the last connection, which is already done, so the indexes
            // below still match the check.
            let result = if self.pending[index].progress_deadline.expired(now) {
                Err("XFR transfer exceeded its total time limit".to_string())
            } else if now >= self.pending[index].idle_deadline {
                Err("Timed out waiting for the XFR response".to_string())
            } else if checked && !self.ready.ready(index) {
                Ok(false)
            } else {
                self.pending[index].advance()
            };
            match result {
                Ok(false) => {}
                Ok(true) => {
                    let pending = self.pending.swap_remove(index);
                    ready.push(pending.into_prepared());
                }
                Err(error) => {
                    let pending = self.pending.swap_remove(index);
                    failed.push((pending.job, error));
                }
            }
        }
        (ready, failed)
    }
}

#[cfg(test)]
mod tests;
