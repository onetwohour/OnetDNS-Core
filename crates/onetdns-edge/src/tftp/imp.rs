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
                    onetdns_core::warn!(event = "tftp.recv_failed", %error, "Failed to receive a TFTP request");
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
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;
    use std::io::{Read, Write};

    #[test]
    fn parse_rrq_and_wrq() {
        let mut rrq = vec![0, OP_RRQ as u8];
        rrq.extend_from_slice(b"boot.bin\0octet\0");
        assert_eq!(parse_request(&rrq).unwrap(), (Op::Read, "boot.bin".into()));

        let wrq = vec![0, OP_WRQ as u8, b'x', 0, b'o', b'c', b't', b'e', b't', 0];
        assert_eq!(parse_request(&wrq).unwrap(), (Op::Write, "x".into()));
        assert!(parse_request(b"\0\x01x\0netascii\0").is_err());
        assert!(parse_request(b"\0\x01x\0").is_err());

        let bad = vec![0, 9u8, b'x', 0];
        assert!(parse_request(&bad).is_err());
    }

    #[test]
    fn only_loopback_and_listed_sources_are_served() {
        let lan: Vec<IpNet> = vec!["192.168.1.0/24".parse().unwrap()];
        for (source, nets, allowed) in [
            ("127.0.0.1", &[][..], true),
            ("::1", &[][..], true),
            ("192.168.1.20", &[][..], false),
            ("192.168.1.20", &lan[..], true),
            ("::ffff:192.168.1.20", &lan[..], true),
            ("192.168.2.20", &lan[..], false),
            ("2001:db8::20", &lan[..], false),
        ] {
            assert_eq!(
                source_allowed(source.parse().unwrap(), nets),
                allowed,
                "{source} in {nets:?}"
            );
        }
    }

    #[test]
    fn error_packets_end_with_nul() {
        let e = error_packet(1, "파일을 찾을 수 없습니다");
        assert_eq!(&e[..4], &[0, OP_ERROR as u8, 0, 1]);
        assert_eq!(e.last(), Some(&0u8));
    }

    /// A server on a loopback port, stopped and joined on drop.
    struct Running {
        addr: SocketAddr,
        server: Arc<Server>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Running {
        fn reads(&self) -> &Disk {
            &self.server.reads
        }

        fn uploads(&self) -> &Disk {
            self.server.uploads.as_ref().unwrap()
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap();
            }
        }
    }

    fn writable(server: &mut Server) {
        server.uploads = Some(Disk::start("tftp-upload", server.bell.addr()).unwrap());
    }

    fn serve(root: &Path, configure: impl FnOnce(&mut Server)) -> Running {
        let listen = "127.0.0.1:0".parse().unwrap();
        let mut server = Server::open(root, listen, Vec::new(), false, Vec::new(), false).unwrap();
        configure(&mut server);
        let server = Arc::new(server);
        let addr = server.sock.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (serving, running) = (server.clone(), stop.clone());
        let thread = std::thread::spawn(move || serving.run(&running));
        Running {
            addr,
            server,
            stop,
            thread: Some(thread),
        }
    }

    fn peer() -> UdpSocket {
        let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock
    }

    fn request(op: u16, name: &str) -> Vec<u8> {
        [&op.to_be_bytes(), name.as_bytes(), b"\0octet\0"].concat()
    }

    fn packet(op: u16, number: u16, payload: &[u8]) -> Vec<u8> {
        [&op.to_be_bytes(), &number.to_be_bytes(), payload].concat()
    }

    /// The opcode, number and rest of the next packet, and where it came from.
    fn receive(sock: &UdpSocket) -> Option<(u16, u16, Vec<u8>, SocketAddr)> {
        let mut buf = [0u8; 1024];
        let (len, from) = sock.recv_from(&mut buf).ok()?;
        let op = u16::from_be_bytes([buf[0], buf[1]]);
        let number = u16::from_be_bytes([buf[2], buf[3]]);
        Some((op, number, buf[4..len].to_vec(), from))
    }

    fn header(sock: &UdpSocket) -> Option<(u16, u16)> {
        receive(sock).map(|(op, number, ..)| (op, number))
    }

    #[test]
    /// Each block waits for the ACK of the one before, a short block ends the file, and an empty
    /// one ends a file whose size is a multiple of the block.
    fn a_file_goes_out_block_by_block_from_its_own_port() {
        let root = ScratchDir::new();
        let odd: Vec<u8> = (0..1200u32).map(|i| i as u8).collect();
        let even = vec![7u8; 2 * BLOCK];
        std::fs::write(root.join("odd.bin"), &odd).unwrap();
        std::fs::write(root.join("even.bin"), &even).unwrap();
        let server = serve(&root, |_| {});
        let client = peer();
        for (name, expected) in [("odd.bin", odd), ("even.bin", even)] {
            client.send_to(&request(OP_RRQ, name), server.addr).unwrap();
            let mut received = Vec::new();
            for block in 1.. {
                let (op, number, data, from) = receive(&client).expect("다음 블록이 오지 않았다");
                assert_eq!((op, number), (OP_DATA, block));
                assert_ne!(from, server.addr, "전송은 자기 포트에서 보낸다");
                received.extend_from_slice(&data);
                client.send_to(&packet(OP_ACK, block, b""), from).unwrap();
                if data.len() < BLOCK {
                    break;
                }
            }
            assert_eq!(received, expected, "{name}");
        }
    }

    #[test]
    /// A late ACK brings the block again, without waiting on the disk; a repeated ACK does not, or
    /// every later block would go out twice.
    fn a_late_ack_brings_the_block_again_and_a_repeated_one_does_not() {
        let root = ScratchDir::new();
        std::fs::write(root.join("boot.bin"), vec![1u8; 3 * BLOCK]).unwrap();
        let server = serve(&root, |_| {});
        let client = peer();
        client
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        let (_, first, _, from) = receive(&client).unwrap();
        assert_eq!(first, 1);
        let release = server.reads().hold();
        assert_eq!(
            header(&client),
            Some((OP_DATA, 1)),
            "디스크 스레드가 바쁜 동안 늦은 ACK 의 블록을 다시 보내지 않았다"
        );
        drop(release);
        let ack = packet(OP_ACK, 1, b"");
        client.send_to(&ack, from).unwrap();
        client.send_to(&ack, from).unwrap();
        assert_eq!(header(&client), Some((OP_DATA, 2)));
        client
            .set_read_timeout(Some(transfer::RETRANSMIT / 2))
            .unwrap();
        assert_eq!(header(&client), None, "되풀이한 ACK 에 블록을 또 보냈다");
    }

    /// Whether the kernel reads `file` from the page cache without waiting on the disk. glibc
    /// answers apart from the code under test; elsewhere the code under test answers.
    fn reads_without_waiting(file: &File) -> bool {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            use std::os::fd::AsRawFd;
            let mut byte = [0u8; 1];
            let iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            // SAFETY: the one iovec covers `byte`, which outlives the call.
            unsafe { libc::preadv2(file.as_raw_fd(), &iov, 1, 0, libc::RWF_NOWAIT) == 1 }
        }
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        transfer::read_cached(file, &mut [0; 1], 0).is_ok()
    }

    #[test]
    /// A block the page cache holds goes out while the disk thread is busy, where the kernel can
    /// read without waiting on the disk; elsewhere it waits for the disk thread.
    fn a_cached_block_goes_out_while_the_disk_is_busy() {
        let root = ScratchDir::new();
        let path = root.join("boot.bin");
        std::fs::write(&path, vec![5u8; BLOCK + 10]).unwrap();
        let in_place = reads_without_waiting(&File::open(&path).unwrap());
        let server = serve(&root, |_| {});
        let client = peer();
        client
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        let (_, _, _, from) = receive(&client).unwrap();
        let release = server.reads().hold();
        client.send_to(&packet(OP_ACK, 1, b""), from).unwrap();
        if !in_place {
            client
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            assert_eq!(
                header(&client),
                None,
                "캐시를 바로 읽을 수 없는데 디스크 스레드를 거치지 않았다"
            );
            drop(release);
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
        }
        let next = receive(&client).map(|(op, number, data, _)| (op, number, data.len()));
        assert_eq!(
            next,
            Some((OP_DATA, 2, 10)),
            "캐시에 있는 블록이 디스크 스레드를 기다렸다"
        );
    }

    #[test]
    /// The upload takes its name only once complete, and a repeated block gets its ACK again.
    fn an_upload_lands_whole_under_its_name() {
        let root = ScratchDir::new();
        let server = serve(&root, writable);
        let client = peer();
        client
            .send_to(&request(OP_WRQ, "up.bin"), server.addr)
            .unwrap();
        let (op, number, _, from) = receive(&client).unwrap();
        assert_eq!((op, number), (OP_ACK, 0));
        let first = packet(OP_DATA, 1, &[3u8; BLOCK]);
        client.send_to(&first, from).unwrap();
        assert_eq!(header(&client), Some((OP_ACK, 1)));
        client.send_to(&first, from).unwrap();
        assert_eq!(
            header(&client),
            Some((OP_ACK, 1)),
            "되풀이한 블록에 ACK 가 없다"
        );
        assert!(
            !root.join("up.bin").exists(),
            "끝나지 않은 업로드가 제 이름으로 보였다"
        );
        client.send_to(&packet(OP_DATA, 2, b"end"), from).unwrap();
        assert_eq!(header(&client), Some((OP_ACK, 2)));
        let written = std::fs::read(root.join("up.bin")).unwrap();
        assert_eq!(written, [&[3u8; BLOCK][..], b"end"].concat());
    }

    #[test]
    /// A request past the limit is refused, and the transfers within it all move on the one thread.
    fn transfers_share_the_server_thread_up_to_the_limit() {
        let root = ScratchDir::new();
        std::fs::write(root.join("boot.bin"), vec![9u8; BLOCK + 100]).unwrap();
        let server = serve(&root, |server| server.limit = 3);
        let clients: Vec<UdpSocket> = (0..4).map(|_| peer()).collect();
        let mut ports = Vec::new();
        for client in &clients[..3] {
            client
                .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
                .unwrap();
            let (op, number, _, from) = receive(client).unwrap();
            assert_eq!((op, number), (OP_DATA, 1));
            ports.push(from);
        }
        clients[3]
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        let (op, code, message, from) = receive(&clients[3]).unwrap();
        assert_eq!((op, code, from), (OP_ERROR, 0, server.addr));
        assert!(message.starts_with(b"Server busy"));
        for (client, port) in clients.iter().zip(&ports).rev() {
            client.send_to(&packet(OP_ACK, 1, b""), *port).unwrap();
            let (op, number, data, _) = receive(client).unwrap();
            assert_eq!((op, number, data.len()), (OP_DATA, 2, 100));
        }
    }

    #[test]
    /// Stopping the server ends its transfers, and an unfinished upload leaves nothing behind.
    fn stopping_leaves_no_partial_upload() {
        let root = ScratchDir::new();
        let server = serve(&root, writable);
        let client = peer();
        client
            .send_to(&request(OP_WRQ, "up.bin"), server.addr)
            .unwrap();
        let (_, _, _, from) = receive(&client).unwrap();
        client
            .send_to(&packet(OP_DATA, 1, &[3u8; BLOCK]), from)
            .unwrap();
        assert_eq!(header(&client), Some((OP_ACK, 1)));
        assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 1);
        drop(server);
        assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 0);
    }

    #[test]
    /// An install that takes long holds up no other transfer, and the last ACK goes out only once
    /// the upload is in place.
    fn a_slow_install_holds_up_no_other_transfer() {
        let root = ScratchDir::new();
        std::fs::write(root.join("boot.bin"), [9u8; 100]).unwrap();
        let server = serve(&root, writable);
        let uploader = peer();
        uploader
            .send_to(&request(OP_WRQ, "up.bin"), server.addr)
            .unwrap();
        let (_, _, _, from) = receive(&uploader).unwrap();
        let release = server.uploads().hold();
        uploader.send_to(&packet(OP_DATA, 1, b"end"), from).unwrap();
        let reader = peer();
        reader
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        assert_eq!(
            header(&reader),
            Some((OP_DATA, 1)),
            "옮기는 동안 다른 전송이 멈췄다"
        );
        uploader.set_nonblocking(true).unwrap();
        assert_eq!(header(&uploader), None, "옮기기 전에 마지막 ACK 를 보냈다");
        assert!(!root.join("up.bin").exists());
        uploader.set_nonblocking(false).unwrap();
        drop(release);
        assert_eq!(header(&uploader), Some((OP_ACK, 1)));
        assert_eq!(std::fs::read(root.join("up.bin")).unwrap(), b"end");
    }

    #[test]
    /// A transfer keeps its slot while its disk job is held up, even once the peer gives up, so
    /// the transfer limit also bounds the jobs queued. Once the job is done it sends nothing more,
    /// and an upload it held leaves no file behind.
    fn a_transfer_holds_its_slot_until_its_disk_job_is_done() {
        let root = ScratchDir::new();
        std::fs::write(root.join("boot.bin"), [9u8; 100]).unwrap();
        let server = serve(&root, |server| {
            writable(server);
            server.limit = 2;
        });
        let uploader = peer();
        uploader
            .send_to(&request(OP_WRQ, "up.bin"), server.addr)
            .unwrap();
        let (_, _, _, from) = receive(&uploader).unwrap();
        let release = server.uploads().hold();
        uploader
            .send_to(&packet(OP_DATA, 1, &[3u8; BLOCK]), from)
            .unwrap();
        uploader.send_to(&packet(OP_ERROR, 0, b"\0"), from).unwrap();
        let reader = peer();
        reader
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        assert_eq!(header(&reader), Some((OP_DATA, 1)));
        let third = peer();
        third
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        assert_eq!(
            header(&third),
            Some((OP_ERROR, 0)),
            "디스크 일을 기다리는 전송이 자리를 내줬다"
        );
        drop(release);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            third
                .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
                .unwrap();
            match header(&third) {
                Some((OP_DATA, 1)) => break,
                Some((OP_ERROR, 0)) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => panic!("디스크 일을 마친 전송이 자리를 비우지 않았다: {other:?}"),
            }
        }
        let left = std::fs::read_dir(&*root).unwrap().count();
        assert_eq!(left, 1, "상대가 포기한 업로드의 임시 파일이 남았다");
        uploader.set_nonblocking(true).unwrap();
        assert_eq!(header(&uploader), None, "포기한 상대에게 ACK 를 보냈다");
    }

    #[test]
    /// Boots take the whole limit while nothing uploads, and uploads take at most half of it, so
    /// uploads held up by their disk leave boots the rest.
    fn held_up_uploads_leave_boots_the_rest() {
        let root = ScratchDir::new();
        std::fs::write(root.join("boot.bin"), [9u8; 100]).unwrap();
        let server = serve(&root, |server| {
            writable(server);
            server.limit = 2;
        });
        let readers = [peer(), peer()];
        let mut ports = Vec::new();
        for reader in &readers {
            reader
                .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
                .unwrap();
            let (op, number, _, from) = receive(reader).unwrap();
            assert_eq!(
                (op, number),
                (OP_DATA, 1),
                "업로드가 없는데 부팅이 한도를 다 쓰지 못했다"
            );
            ports.push(from);
        }
        for (reader, port) in readers.iter().zip(ports) {
            reader.send_to(&packet(OP_ACK, 1, b""), port).unwrap();
        }

        let _held = server.uploads().hold();
        let (first, second) = (peer(), peer());
        first
            .send_to(&request(OP_WRQ, "one.bin"), server.addr)
            .unwrap();
        second
            .send_to(&request(OP_WRQ, "two.bin"), server.addr)
            .unwrap();
        assert_eq!(
            header(&second),
            Some((OP_ERROR, 0)),
            "업로드가 한도의 절반을 넘게 차지했다"
        );
        let reader = peer();
        reader
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        assert_eq!(
            header(&reader),
            Some((OP_DATA, 1)),
            "막힌 업로드가 부팅의 자리를 차지했다"
        );
    }

    #[test]
    /// A FIFO under the name asked for is refused at once, so it holds up no boot after it.
    fn a_fifo_holds_up_no_boot() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        let root = ScratchDir::new();
        std::fs::write(root.join("boot.bin"), [9u8; 100]).unwrap();
        let fifo = root.join("pipe");
        let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: mkfifo reads only the NUL-terminated path, which outlives the call.
        let made = unsafe { libc::mkfifo(path.as_ptr(), 0o600) };
        assert_eq!(made, 0, "{}", std::io::Error::last_os_error());
        let server = serve(&root, |_| {});
        let client = peer();
        client
            .send_to(&request(OP_RRQ, "pipe"), server.addr)
            .unwrap();
        let answer = header(&client);
        // A writer frees a disk thread held in open, so a failure here ends instead of hanging.
        let _writer = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo);
        assert_eq!(
            answer,
            Some((OP_ERROR, 1)),
            "FIFO 를 여는 데서 디스크 스레드가 멈췄다"
        );
        client
            .send_to(&request(OP_RRQ, "boot.bin"), server.addr)
            .unwrap();
        assert_eq!(header(&client), Some((OP_DATA, 1)));
    }

    #[test]
    fn dirfd_pins_root_against_ancestor_replacement() {
        let dir = ScratchDir::new();
        use std::os::unix::fs::symlink;

        let base = dir.join("tftp-dirfd");
        let root = base.join("root");
        let pinned = base.join("pinned");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("inside.bin"), b"inside").unwrap();
        std::fs::write(outside.join("secret.bin"), b"outside").unwrap();

        let handle = Arc::new(RootHandle::open(&root).unwrap());
        std::fs::rename(&root, &pinned).unwrap();
        symlink(&outside, &root).unwrap();

        assert!(handle.open_read("secret.bin").is_err());
        let mut inside = String::new();
        handle
            .open_read("inside.bin")
            .unwrap()
            .read_to_string(&mut inside)
            .unwrap();
        assert_eq!(inside, "inside");

        let mut upload = TempUpload::create(handle, "written.bin", false).unwrap();
        upload.file_mut().unwrap().write_all(b"pinned").unwrap();
        upload.commit().unwrap();
        assert_eq!(
            std::fs::read(pinned.join("written.bin")).unwrap(),
            b"pinned"
        );
        assert!(!outside.join("written.bin").exists());
    }

    #[test]
    fn overwrite_gate_blocks_existing_file_unless_allowed() {
        let base = ScratchDir::new();
        std::fs::write(base.join("existing.bin"), b"original").unwrap();

        let handle = Arc::new(RootHandle::open(&base).unwrap());

        let denied = TempUpload::create(handle.clone(), "existing.bin", false);
        assert_eq!(
            denied.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::AlreadyExists),
            "덮어쓰기 비활성 시 기존 파일은 거부되어야"
        );
        assert_eq!(
            std::fs::read(base.join("existing.bin")).unwrap(),
            b"original"
        );

        let mut upload = TempUpload::create(handle, "existing.bin", true).unwrap();
        upload.file_mut().unwrap().write_all(b"replaced").unwrap();
        upload.commit().unwrap();
        assert_eq!(
            std::fs::read(base.join("existing.bin")).unwrap(),
            b"replaced"
        );
    }

    #[test]
    fn concurrent_commit_no_overwrite_only_one_wins() {
        let base = ScratchDir::new();
        let handle = Arc::new(RootHandle::open(&base).unwrap());

        let mut a = TempUpload::create(handle.clone(), "race.bin", false).unwrap();
        let mut b = TempUpload::create(handle.clone(), "race.bin", false).unwrap();
        a.file_mut().unwrap().write_all(b"aaaa").unwrap();
        b.file_mut().unwrap().write_all(b"bbbb").unwrap();

        let ta = std::thread::spawn(move || a.commit());
        let tb = std::thread::spawn(move || b.commit());
        let ra = ta.join().unwrap();
        let rb = tb.join().unwrap();

        let oks = [ra.is_ok(), rb.is_ok()].into_iter().filter(|x| *x).count();
        assert_eq!(oks, 1, "덮어쓰기 금지 동시 커밋은 하나만 성공");
        let err = ra
            .err()
            .unwrap_or_else(|| rb.expect_err("성공은 하나뿐이므로 나머지는 반드시 실패"));
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    }
}

#[cfg(test)]
mod fuzz_tests {
    use super::*;

    #[test]
    fn request_parsing_never_panics_on_malformed_bytes() {
        use onetdns_core::fuzz::{havoc, Rng};

        let mut seed = vec![0u8, 1];

        seed.extend_from_slice(b"pxelinux.0\0octet\0blksize\x001468\0tsize\x000\0");
        let mut rng = Rng::new(0x7F7F_0BAD_5EED_4321);
        for index in 0..20_000u32 {
            let bytes = if index % 3 == 0 {
                rng.rand_bytes(200)
            } else {
                havoc(&mut rng, &seed)
            };
            let _ = parse_request(&bytes);
        }
    }
}
