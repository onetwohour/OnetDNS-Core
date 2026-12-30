//! TFTP server for PXE boot. The protocol has no authentication, so this side narrows what it
//! serves and accepts: a file name is a single component, and every open goes through a handle on
//! the root directory. Reopening by path would let the root change between check and use.

use std::fs::{File, OpenOptions};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::log::sampled;
use onetdns_core::poll::{AsSocket, Bell, Interest, PacedPoll};
use onetdns_core::IpNet;

mod disk;
mod transfer;

use disk::Disk;
use transfer::Transfer;

const OP_RRQ: u16 = 1;
const OP_WRQ: u16 = 2;
const OP_DATA: u16 = 3;
const OP_ACK: u16 = 4;
const OP_ERROR: u16 = 5;
const BLOCK: usize = 512;

/// Block numbers are 16 bits; a transfer stops before they wrap and become ambiguous.
const MAX_CLASSIC_TRANSFER: u64 = (u16::MAX as u64) * (BLOCK as u64) - 1;
const MAX_WRITE: u64 = MAX_CLASSIC_TRANSFER;
const MAX_READ: u64 = MAX_CLASSIC_TRANSFER;
/// How long the server waits at most before it checks for shutdown again.
const SHUTDOWN_POLL: Duration = Duration::from_millis(500);
/// Keeps temporary file names unique.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// An eighth of the descriptor limit, at two a transfer: its socket and its file.
fn transfer_limit() -> usize {
    (onetdns_core::udp::descriptor_limit() / 16).max(1)
}

/// The served directory, held as a handle so the path cannot be swapped after the check.
struct RootHandle {
    dir: File,
}

impl RootHandle {
    /// Refuses a symlink or a non-directory.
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

    /// Does not follow symlinks, which could point outside the root, and refuses a file larger than
    /// a classic transfer carries.
    fn open_read(&self, name: &str) -> std::io::Result<File> {
        let name =
            safe_file_name(name).ok_or_else(|| std::io::Error::other("Unsafe TFTP file name"))?;
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;

        let name = CString::new(std::ffi::OsStr::new(name).as_bytes())
            .map_err(|_| std::io::Error::other("TFTP file name contains NUL"))?;
        // Without O_NONBLOCK, a FIFO or device under this name would hold the disk thread in open,
        // before the check below. Reading a regular file ignores the flag.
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

    /// Refuses an existing entry that is not a regular file: a symlink would overwrite its target.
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

/// Received under a temporary name and renamed only when complete, so an interrupted upload never
/// leaves a half boot image under the real name.
struct TempUpload {
    file: Option<File>,
    root: Arc<RootHandle>,
    temp_name: String,
    final_name: String,
    allow_overwrite: bool,
    /// Without a commit the temporary file is removed on drop.
    committed: bool,
}

impl TempUpload {
    /// Fails if the name already exists.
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

    /// Rechecks the target right before renaming; something may have appeared there meanwhile.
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

/// Without overwrite this must succeed only when the target is absent, in one step: checking and
/// renaming separately would overwrite a file created in between. Platforms without such a rename
/// link the new name and remove the temporary one.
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

/// The request kind and file name, or why the packet is malformed.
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

/// Cuts a long message at a character boundary.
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

/// Refuses path separators and parent references, which would reach outside the root.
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

/// Loopback, or an address inside one of `nets`.
fn source_allowed(source: IpAddr, nets: &[IpNet]) -> bool {
    let source = source.to_canonical();
    source.is_loopback() || nets.iter().any(|net| net.contains(&source))
}

/// Each request gets its own transfer socket, and this one thread serves every transfer. A request
/// from outside the list for its operation is dropped without a reply before it takes a transfer
/// slot, since the source of a UDP request can be forged.
pub fn spawn_tftp(
    root: PathBuf,
    listen: SocketAddr,
    read_allow: Vec<IpNet>,
    writable: bool,
    write_allow: Vec<IpNet>,
    allow_overwrite: bool,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    let server = Server::open(
        &root,
        listen,
        read_allow,
        writable,
        write_allow,
        allow_overwrite,
    )?;
    std::thread::Builder::new()
        .name("tftp".into())
        .spawn(move || server.run(&shutdown))
}

struct Server {
    root: Arc<RootHandle>,
    sock: UdpSocket,
    /// The listening address with port 0, so each transfer gets a port of its own.
    transfer_bind: SocketAddr,
    read_allow: Vec<IpNet>,
    write_allow: Vec<IpNet>,
    allow_overwrite: bool,
    /// Opens and reads the files sent.
    reads: Disk,
    /// Creates, writes and puts in place the files received; present when uploads are allowed.
    /// Apart from `reads`, so an upload held up by the disk holds up no boot.
    uploads: Option<Disk>,
    /// Wakes the server thread when a disk job is done.
    bell: Bell,
    /// Transfers at once; more are refused as busy. Uploads take at most half, so uploads held up
    /// by their disk leave boots the other half.
    limit: usize,
}

impl Server {
    fn open(
        root: &Path,
        listen: SocketAddr,
        read_allow: Vec<IpNet>,
        writable: bool,
        write_allow: Vec<IpNet>,
        allow_overwrite: bool,
    ) -> std::io::Result<Self> {
        let root = Arc::new(RootHandle::open(root)?);
        let sock = onetdns_core::listen::udp(listen)?;
        sock.set_nonblocking(true)?;
        let bell = Bell::new()?;
        let reads = Disk::start("tftp-read", bell.addr())?;
        let uploads = writable
            .then(|| Disk::start("tftp-upload", bell.addr()))
            .transpose()?;
        Ok(Server {
            root,
            transfer_bind: SocketAddr::new(sock.local_addr()?.ip(), 0),
            sock,
            read_allow,
            write_allow,
            allow_overwrite,
            reads,
            uploads,
            bell,
            limit: transfer_limit(),
        })
    }

    fn run(&self, shutdown: &AtomicBool) {
        let mut transfers: Vec<Transfer<'_>> = Vec::new();
        let mut poll = PacedPoll::default();
        // Holds a request, which RFC 2347 keeps within 512 bytes, and a DATA packet.
        let mut buf = [0u8; 4 + BLOCK];
        while !shutdown.load(Ordering::Relaxed) {
            let now = Instant::now();
            let wait = transfers
                .iter()
                .filter_map(|transfer| transfer.due)
                .map(|due| due.saturating_duration_since(now))
                .fold(SHUTDOWN_POLL, Duration::min);
            let sockets = [&self.sock, self.bell.socket()]
                .into_iter()
                .chain(transfers.iter().map(|transfer| &transfer.sock))
                .map(|sock| (sock as &dyn AsSocket, Interest::Read));
            if let Err(error) = poll.wait(sockets, wait) {
                static WAIT_FAILED: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&WAIT_FAILED) {
                    onetdns_core::warn!(event = "tftp.wait_failed", count = count, %error, "Could not wait for TFTP packets; trying every socket instead");
                }
            }
            if poll.ready(1) {
                self.bell.drain();
            }
            let now = Instant::now();
            let mut index = 1;
            transfers.retain_mut(|transfer| {
                index += 1;
                transfer.step(poll.ready(index), &mut buf, now)
            });
            if poll.ready(0) {
                self.accept(&mut transfers, &mut buf);
            }
        }
    }

    /// Takes one request and starts its transfer, unless it is refused.
    fn accept<'s>(&'s self, transfers: &mut Vec<Transfer<'s>>, buf: &mut [u8]) {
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
        let uploads_full = op == Op::Write
            && self
                .uploads
                .as_ref()
                .is_some_and(|uploads| uploads.transfers.load(Ordering::Relaxed) >= self.limit / 2);
        if transfers.len() >= self.limit || uploads_full {
            static BUSY: AtomicU64 = AtomicU64::new(0);
            if let Some(count) = sampled(&BUSY) {
                onetdns_core::warn!(event = "tftp.busy", %client, limit = self.limit, count = count, "Rejected a TFTP request because the concurrent transfer limit was reached; uploads take at most half of it");
            }
            let _ = self.sock.send_to(&error_packet(0, "Server busy"), client);
            return;
        }
        if let Some(transfer) = self.start(op, name, client) {
            transfers.push(transfer);
        }
    }

    /// The request, when it parses and its source may make it.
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

    /// Opens the transfer's socket, and hands opening its file to a disk thread. A refusal goes out
    /// from that socket, as the first packet of the transfer would have.
    fn start(&self, op: Op, name: String, client: SocketAddr) -> Option<Transfer<'_>> {
        let opened = onetdns_core::listen::udp(self.transfer_bind)
            .and_then(|sock| sock.set_nonblocking(true).map(|()| sock));
        let sock = match opened {
            Ok(sock) => sock,
            Err(error) => {
                onetdns_core::warn!(event = "tftp.transfer_bind_failed", %client, %error, "Could not open a transfer socket; TFTP request not handled");
                return None;
            }
        };
        let root = self.root.clone();
        match (op, &self.uploads) {
            (Op::Read, _) => Some(Transfer::send_file(sock, client, name, root, &self.reads)),
            (Op::Write, Some(uploads)) => {
                let overwrite = self.allow_overwrite;
                let transfer = Transfer::receive_file(sock, client, name, root, overwrite, uploads);
                Some(transfer)
            }
            (Op::Write, None) => {
                static WRITE_REJECTED: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&WRITE_REJECTED) {
                    onetdns_core::warn!(event = "tftp.write_rejected", %client, file = %name, count = count, "Rejected a TFTP write request because tftp_writable is off");
                }
                let _ = sock.send_to(&error_packet(2, "Write not permitted"), client);
                None
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/tftp/imp.rs"]
mod tests;
