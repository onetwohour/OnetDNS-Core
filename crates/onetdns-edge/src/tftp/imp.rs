use std::fs::{File, OpenOptions};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::listen::ACCEPT_RETRY;
use onetdns_core::log::sampled;
use onetdns_core::poll::{Interest, Mailbox, Pollable, Poller, Watch, WAITER};
use onetdns_core::signal::Signal;
use onetdns_core::slab::Slab;
use onetdns_core::timers::Timers;
use onetdns_core::{upstream, IpNet};

mod disk;
mod transfer;

use disk::{Disk, Report};
use transfer::{Done, Transfer};

const REQUESTS: u32 = WAITER;
const REPORTS: u32 = WAITER | 1;
const STOPPED: u32 = WAITER | 2;

const OP_RRQ: u16 = 1;
const OP_WRQ: u16 = 2;
const OP_DATA: u16 = 3;
const OP_ACK: u16 = 4;
const OP_ERROR: u16 = 5;
const BLOCK: usize = 512;

/// Block numbers are 16 bits and would become ambiguous once they wrap.
const MAX_CLASSIC_TRANSFER: u64 = (u16::MAX as u64) * (BLOCK as u64) - 1;
const MAX_WRITE: u64 = MAX_CLASSIC_TRANSFER;
const MAX_READ: u64 = MAX_CLASSIC_TRANSFER;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// A handle, so the path cannot be swapped after the check.
struct RootHandle {
    dir: File,
}

impl RootHandle {
    fn open(root: &Path) -> std::io::Result<Self> {
        let canonical = root.canonicalize()?;
        let metadata = canonical.symlink_metadata()?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(std::io::Error::other("TFTP root is not a safe directory"));
        }
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let dir = options.open(&canonical)?;
        if !dir.metadata()?.is_dir() {
            return Err(std::io::Error::other("TFTP root is not a directory"));
        }
        Ok(Self { dir })
    }

    fn open_read(&self, name: &str) -> std::io::Result<File> {
        let name =
            safe_file_name(name).ok_or_else(|| std::io::Error::other("Unsafe TFTP file name"))?;
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;

        let name = CString::new(std::ffi::OsStr::new(name).as_bytes())
            .map_err(|_| std::io::Error::other("TFTP file name contains NUL"))?;
        // Without O_NONBLOCK, opening a FIFO would hold the disk thread.
        let fd = unsafe {
            libc::openat(
                self.dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(std::io::Error::other("TFTP target is not a regular file"));
        }
        if metadata.len() > MAX_READ {
            return Err(std::io::Error::other("File size limit"));
        }
        Ok(file)
    }

    /// A symlink would overwrite its target.
    fn validate_final_name(&self, name: &str, allow_overwrite: bool) -> std::io::Result<()> {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        let name = CString::new(std::ffi::OsStr::new(name).as_bytes())
            .map_err(|_| std::io::Error::other("TFTP file name contains NUL"))?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        let rc = unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            let stat = unsafe { stat.assume_init() };
            if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(std::io::Error::other(
                    "Existing TFTP target is not a regular file or is a symlink",
                ));
            }

            if !allow_overwrite {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "Overwriting an existing TFTP file is not allowed; check tftp_allow_overwrite",
                ));
            }
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(error)
        }
    }
}

/// Renamed only when complete, so no half boot image gets the real name.
struct TempUpload {
    file: Option<File>,
    root: Arc<RootHandle>,
    temp_name: String,
    final_name: String,
    allow_overwrite: bool,
    committed: bool,
}

impl TempUpload {
    fn create(root: Arc<RootHandle>, name: &str, allow_overwrite: bool) -> std::io::Result<Self> {
        let name =
            safe_file_name(name).ok_or_else(|| std::io::Error::other("Unsafe TFTP file name"))?;
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = u64::from_le_bytes(onetdns_core::try_random_array::<8>()?);
        let temp_name = format!(
            ".{name}.onetdns-tftp-{}-{seq}-{nonce:016x}.tmp",
            std::process::id()
        );

        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;

        root.validate_final_name(name, allow_overwrite)?;
        let temp_c = CString::new(std::ffi::OsStr::new(&temp_name).as_bytes())
            .map_err(|_| std::io::Error::other("Temporary file name contains NUL"))?;
        let fd = unsafe {
            libc::openat(
                root.dir.as_raw_fd(),
                temp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        Ok(Self {
            file: Some(file),
            root,
            temp_name,
            final_name: name.to_string(),
            allow_overwrite,
            committed: false,
        })
    }

    fn file_mut(&mut self) -> std::io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("Upload file is closed"))
    }

    /// Something may have appeared at the target meanwhile.
    fn commit(mut self) -> std::io::Result<()> {
        if let Some(file) = self.file.take() {
            file.sync_all()?;
            drop(file);
        }
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        self.root
            .validate_final_name(&self.final_name, self.allow_overwrite)?;
        let temp = CString::new(std::ffi::OsStr::new(&self.temp_name).as_bytes())
            .map_err(|_| std::io::Error::other("Temporary file name contains NUL"))?;
        let final_name = CString::new(std::ffi::OsStr::new(&self.final_name).as_bytes())
            .map_err(|_| std::io::Error::other("Final file name contains NUL"))?;
        atomic_install(
            self.root.dir.as_raw_fd(),
            temp.as_ptr(),
            final_name.as_ptr(),
            self.allow_overwrite,
        )?;
        self.root.dir.sync_all()?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for TempUpload {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        if let Ok(temp) = CString::new(std::ffi::OsStr::new(&self.temp_name).as_bytes()) {
            let _ = unsafe { libc::unlinkat(self.root.dir.as_raw_fd(), temp.as_ptr(), 0) };
        }
    }
}

/// In one step: a file created between a check and the rename would be overwritten.
fn atomic_install(
    dirfd: std::os::fd::RawFd,
    temp: *const libc::c_char,
    final_name: *const libc::c_char,
    allow_overwrite: bool,
) -> std::io::Result<()> {
    if allow_overwrite {
        let rc = unsafe { libc::renameat(dirfd, temp, dirfd, final_name) };
        return if rc != 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        };
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dirfd,
                temp,
                dirfd,
                final_name,
                libc::RENAME_NOREPLACE,
            )
        };
        if rc >= 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();

        match err.raw_os_error() {
            Some(libc::ENOSYS) | Some(libc::EINVAL) => {
                let rc = unsafe { libc::linkat(dirfd, temp, dirfd, final_name, 0) };
                if rc != 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    let _ = unsafe { libc::unlinkat(dirfd, temp, 0) };
                    Ok(())
                }
            }
            _ => Err(err),
        }
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let rc = unsafe { libc::renameatx_np(dirfd, temp, dirfd, final_name, libc::RENAME_EXCL) };
        if rc != 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        let rc = unsafe { libc::linkat(dirfd, temp, dirfd, final_name, 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let _ = unsafe { libc::unlinkat(dirfd, temp, 0) };
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Read,
    Write,
}

pub fn parse_request(buf: &[u8]) -> Result<(Op, String), &'static str> {
    if buf.len() < 4 {
        return Err("Packet is too short");
    }
    let op = match u16::from_be_bytes([buf[0], buf[1]]) {
        OP_RRQ => Op::Read,
        OP_WRQ => Op::Write,
        _ => return Err("Not a TFTP RRQ or WRQ request"),
    };
    let mut fields = buf[2..].split(|byte| *byte == 0);
    let name = fields.next().ok_or("File name is missing")?;
    let mode = fields.next().ok_or("Transfer mode is missing")?;
    if name.is_empty() || mode.is_empty() {
        return Err("File name or transfer mode is empty");
    }
    if !mode.eq_ignore_ascii_case(b"octet") {
        return Err("Unsupported TFTP mode");
    }
    let rest: Vec<&[u8]> = fields.collect();
    if rest.last().is_some_and(|value| !value.is_empty()) {
        return Err("The request does not end with a NUL character");
    }
    let options = if rest.last().is_some_and(|value| value.is_empty()) {
        &rest[..rest.len().saturating_sub(1)]
    } else {
        &rest[..]
    };
    if options.len() % 2 != 0
        || options
            .chunks(2)
            .any(|pair| pair[0].is_empty() || pair[1].is_empty())
    {
        return Err("Malformed TFTP option key or value");
    }
    let name = std::str::from_utf8(name).map_err(|_| "File name is not valid UTF-8")?;
    Ok((op, name.to_string()))
}

fn error_packet(code: u16, msg: &str) -> Vec<u8> {
    let mut end = msg.len().min(256);
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    let safe = &msg[..end];
    let mut p = Vec::with_capacity(5 + safe.len());
    p.extend_from_slice(&OP_ERROR.to_be_bytes());
    p.extend_from_slice(&code.to_be_bytes());
    p.extend_from_slice(safe.as_bytes());
    p.push(0);
    p
}

fn safe_file_name(name: &str) -> Option<&str> {
    let name = name.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
    {
        return None;
    }
    Some(name)
}

fn source_allowed(source: IpAddr, nets: &[IpNet]) -> bool {
    let source = source.to_canonical();
    source.is_loopback() || nets.iter().any(|net| net.contains(&source))
}

/// The source of a UDP request can be forged, so one not allowed gets no reply.
pub struct Server {
    root: Arc<RootHandle>,
    sock: UdpSocket,
    ip: IpAddr,
    read_allow: Vec<IpNet>,
    write_allow: Vec<IpNet>,
    allow_overwrite: bool,
    reads: Disk<Done>,
    /// Apart from `reads`, so a slow upload holds up no boot.
    uploads: Option<Disk<Done>>,
    reports: Arc<Mailbox<Report<Done>>>,
    stop: Arc<Signal>,
    poller: Poller,
    _watches: [Watch; 3],
}

#[derive(Default)]
struct Active<'s> {
    transfers: Slab<Transfer<'s>>,
    timers: Timers,
}

impl<'s> Active<'s> {
    fn step(&mut self, slot: usize, step: impl FnOnce(&mut Transfer<'s>) -> bool) {
        let Some(transfer) = self.transfers.get_mut(slot) else {
            return;
        };
        if !step(transfer) {
            self.transfers.remove(slot);
        } else if let Some(due) = transfer.due {
            self.timers.arm(slot, due);
        }
    }
}

impl Server {
    pub fn open(
        root: &Path,
        listen: SocketAddr,
        read_allow: Vec<IpNet>,
        writable: bool,
        write_allow: Vec<IpNet>,
        allow_overwrite: bool,
        stop: Arc<Signal>,
    ) -> std::io::Result<Self> {
        let root = Arc::new(RootHandle::open(root)?);
        let sock = onetdns_core::listen::udp(listen)?;
        sock.set_nonblocking(true)?;
        let (reports, poller) = (Arc::new(Mailbox::new()?), Poller::new()?);
        let sources: [(&dyn Pollable, u32); 3] = [
            (&sock, REQUESTS),
            (reports.waker(), REPORTS),
            (stop.waker()?, STOPPED),
        ];
        let mut watches: [Watch; 3] = Default::default();
        for (watch, (source, tag)) in watches.iter_mut().zip(sources) {
            watch.follow(&poller, source, Interest::Read, tag)?;
        }
        let reads = Disk::start("tftp-read", reports.clone())?;
        let uploads = writable
            .then(|| Disk::start("tftp-upload", reports.clone()))
            .transpose()?;
        Ok(Server {
            root,
            ip: sock.local_addr()?.ip(),
            sock,
            read_allow,
            write_allow,
            allow_overwrite,
            reads,
            uploads,
            reports,
            stop,
            poller,
            _watches: watches,
        })
    }

    pub fn run(&self) {
        let mut active = Active::default();
        let (mut ready, mut reports) = (Vec::new(), Vec::new());
        // RFC 2347 keeps a request within 512 bytes.
        let mut buf = [0u8; 4 + BLOCK];
        while !self.stop.is_raised() {
            let due = active.timers.next_due();
            let left = due.map(|due| due.saturating_duration_since(Instant::now()));
            if let Err(error) = self.poller.wait(&mut ready, left) {
                static WAIT_FAILED: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&WAIT_FAILED) {
                    onetdns_core::warn!(event = "tftp.wait_failed", count = count, %error, "Could not wait for TFTP packets; trying again");
                }
                std::thread::sleep(ACCEPT_RETRY);
            }
            let now = Instant::now();
            for event in &ready {
                match event.tag {
                    REQUESTS | STOPPED => {}
                    REPORTS => self.reports.collect(&mut reports),
                    slot => active.step(slot as usize, |transfer| transfer.receive(&mut buf, now)),
                }
            }
            for (slot, done) in reports.drain(..) {
                active.step(slot, |transfer| transfer.resume(done, now));
            }
            while let Some(slot) = active.timers.due(now) {
                active.step(slot, |transfer| transfer.expire(now));
            }
            if ready.iter().any(|event| event.tag == REQUESTS) {
                self.accept(&mut active, &mut buf);
            }
        }
    }

    fn accept<'s>(&'s self, active: &mut Active<'s>, buf: &mut [u8]) {
        let (len, client) = match self.sock.recv_from(buf) {
            Ok(received) => received,
            Err(error) => {
                if error.kind() != std::io::ErrorKind::WouldBlock {
                    static RECV_FAILED: AtomicU64 = AtomicU64::new(0);
                    if let Some(count) = sampled(&RECV_FAILED) {
                        onetdns_core::warn!(event = "tftp.recv_failed", count = count, %error, "Failed to receive a TFTP request");
                    }
                }
                return;
            }
        };
        let Some((op, name)) = self.admit(&buf[..len], client) else {
            return;
        };
        let disk = match op {
            Op::Read => Some(&self.reads),
            Op::Write => self.uploads.as_ref(),
        };
        if disk.is_some_and(|disk| !disk.has_room()) {
            static BUSY: AtomicU64 = AtomicU64::new(0);
            if let Some(count) = sampled(&BUSY) {
                onetdns_core::warn!(event = "tftp.busy", %client, transfers = active.transfers.len(), count = count, "Rejected a TFTP request because there is no room for another transfer");
            }
            let _ = self.sock.send_to(&error_packet(0, "Server busy"), client);
            return;
        }
        if let Some(transfer) = self.start(op, name, client, active.transfers.vacant()) {
            active.transfers.insert(transfer);
        }
    }

    fn admit(&self, packet: &[u8], client: SocketAddr) -> Option<(Op, String)> {
        let may_read = source_allowed(client.ip(), &self.read_allow);
        let may_write = source_allowed(client.ip(), &self.write_allow);
        let request = match parse_request(packet) {
            Ok(request) => request,
            Err(error) => {
                onetdns_core::debug!(event = "tftp.request_invalid", %client, %error, "Rejected a malformed TFTP request");
                if may_read || may_write {
                    let _ = self
                        .sock
                        .send_to(&error_packet(4, "Unsupported TFTP request"), client);
                }
                return None;
            }
        };
        let (allowed, operation, list) = match request.0 {
            Op::Read => (may_read, "read", "tftp_read_allow"),
            Op::Write => (may_write, "write", "tftp_write_allow"),
        };
        if !allowed {
            static SOURCE_REFUSED: AtomicU64 = AtomicU64::new(0);
            if let Some(count) = sampled(&SOURCE_REFUSED) {
                onetdns_core::warn!(event = "tftp.source_refused", %client, operation = operation, list = list, count = count, "Dropped a TFTP request from an address outside the allowed list");
            }
            return None;
        }
        Some(request)
    }

    /// A refusal goes out from the socket of the transfer.
    fn start(&self, op: Op, name: String, client: SocketAddr, slot: usize) -> Option<Transfer<'_>> {
        let opened = upstream::udp_at(self.ip).and_then(|sock| {
            sock.set_nonblocking(true)?;
            let mut watch = Watch::default();
            watch.follow(&self.poller, &*sock, Interest::Read, slot as u32)?;
            Ok((watch, sock))
        });
        let (watch, sock) = match opened {
            Ok(watched) => watched,
            Err(error) => {
                onetdns_core::warn!(event = "tftp.transfer_bind_failed", %client, %error, "Could not open a transfer socket; TFTP request not handled");
                return None;
            }
        };
        let disk = match (op, &self.uploads) {
            (Op::Read, _) => &self.reads,
            (Op::Write, Some(uploads)) => uploads,
            (Op::Write, None) => {
                static WRITE_REJECTED: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&WRITE_REJECTED) {
                    onetdns_core::warn!(event = "tftp.write_rejected", %client, file = %name, count = count, "Rejected a TFTP write request because tftp_writable is off");
                }
                let _ = sock.send_to(&error_packet(2, "Write not permitted"), client);
                return None;
            }
        };
        let mut transfer = Transfer::new((watch, sock), client, name, op, disk, slot);
        transfer.open(self.root.clone(), self.allow_overwrite);
        Some(transfer)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/tftp/imp.rs"]
mod tests;
