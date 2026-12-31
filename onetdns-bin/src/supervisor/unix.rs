use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, ExitStatus};
use std::sync::atomic::Ordering;
use std::time::Duration;

use onetdns_core::signal::Signal;

use super::channel::CHANNEL_ENV;
use super::supervise::{Worker, WorkerCommand};
use crate::error::{BoxResult, Context};
use crate::generation::handoff::wire::{self, Frame, Reader, Stream};
use crate::generation::handoff::LinkError;
use crate::tui::ChildConsole;

/// The install path would name another version after an update.
#[cfg(target_os = "linux")]
pub(super) const SELF_IMAGE: &str = "/proc/self/exe";
/// The PID of the worker handed down and the descriptor of its channel.
const ADOPT_ENV: &str = "ONETDNS_SUPERVISOR_ADOPT";
const CONSOLE_ENV: &str = "ONETDNS_SUPERVISOR_CONSOLE";
#[cfg(target_os = "linux")]
const PR_SET_DUMPABLE: libc::c_int = 4;
/// A process closes its channel as it ends, and nothing tells when it has ended.
const EXIT_POLL: Duration = Duration::from_millis(20);

pub(super) struct Process {
    pid: libc::pid_t,
}

impl Process {
    pub(super) fn id(&self) -> u32 {
        self.pid as u32
    }

    pub(super) fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
        let mut status = 0;
        loop {
            // SAFETY: `status` is valid for writing; WNOHANG returns at once.
            let rc = unsafe { libc::waitpid(self.pid, &raw mut status, libc::WNOHANG) };
            match rc {
                0 => return Ok(None),
                pid if pid == self.pid => return Ok(Some(ExitStatus::from_raw(status))),
                _ => {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
            }
        }
    }

    pub(super) fn wait(&self) -> io::Result<ExitStatus> {
        let mut status = 0;
        loop {
            // SAFETY: `status` is valid for writing.
            let rc = unsafe { libc::waitpid(self.pid, &raw mut status, 0) };
            if rc == self.pid {
                return Ok(ExitStatus::from_raw(status));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    pub(super) fn await_exit(&self, time: Duration) {
        std::thread::sleep(time.min(EXIT_POLL));
    }

    pub(super) fn stop(&self) {
        self.signal(libc::SIGTERM);
    }

    pub(super) fn kill(&self) {
        self.signal(libc::SIGKILL);
    }

    fn signal(&self, signal: libc::c_int) {
        // SAFETY: Signals a child this process has not reaped, so the PID is still its.
        let result = unsafe { libc::kill(self.pid, signal) };
        if result != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                onetdns_core::warn!(event = "supervisor.shutdown_signal_failed", pid = self.pid, %error, "Supervisor could not forward the shutdown signal to the DNS service");
            }
        }
    }
}

pub(super) fn wait(stop: &Signal, workers: &[&Worker], time: Duration) {
    let open = workers.iter().filter(|worker| worker.open);
    let open: Vec<&Stream> = open.map(|worker| &worker.channel).collect();
    let time = if open.len() < workers.len() {
        time.min(EXIT_POLL)
    } else {
        time
    };
    wire::wait(&[stop], &open, time);
}

#[cfg(target_os = "linux")]
pub(super) fn worker_image() -> BoxResult<PathBuf> {
    Ok(PathBuf::from(SELF_IMAGE))
}

/// On macOS no path names this supervisor's own image after an update.
#[cfg(target_os = "macos")]
pub(super) fn worker_image() -> BoxResult<PathBuf> {
    crate::update::install::current()
        .map(|install| install.path().to_path_buf())
        .map_err(|reason| crate::anyhow!(reason))
}

pub(super) fn spawn(command: &WorkerCommand) -> BoxResult<(Process, Stream)> {
    let (channel, worker_end) = UnixStream::pair()
        .with_context(|| "Could not create the channel to the DNS service process")?;
    let worker_fd = worker_end.as_raw_fd();
    let mut process = Command::new(command.image);
    process.arg0(command.program);
    process.args(&command.args);
    for (name, value) in &command.env {
        process.env(name, value);
    }
    process.env(CHANNEL_ENV, worker_fd.to_string());
    #[cfg(target_os = "linux")]
    crate::os::net::harden_child_env(&mut process);
    // SAFETY: runs between fork and exec and calls only fcntl, which is async-signal-safe.
    unsafe {
        process.pre_exec(move || {
            if libc::fcntl(worker_fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = process
        .spawn()
        .with_context(|| "Could not create the supervised DNS child process")?;
    drop(worker_end);
    Ok((
        Process {
            pid: child.id() as libc::pid_t,
        },
        channel,
    ))
}

pub(super) fn adopted() -> BoxResult<Option<(Process, Stream)>> {
    let Some(named) = std::env::var_os(ADOPT_ENV) else {
        return Ok(None);
    };
    std::env::remove_var(ADOPT_ENV);
    let invalid = || {
        crate::anyhow!(
            "The previous supervisor handed down a DNS service process this version cannot find"
        )
    };
    let (pid, fd) = named
        .to_str()
        .and_then(|text| text.split_once(':'))
        .ok_or_else(invalid)?;
    let pid: libc::pid_t = pid.parse().map_err(|_| invalid())?;
    if pid <= 0 {
        return Err(invalid());
    }
    Ok(Some((Process { pid }, adopt(fd)?)))
}

pub(super) fn handed_down_console() -> Option<ChildConsole> {
    let text = std::env::var(CONSOLE_ENV).ok();
    std::env::remove_var(CONSOLE_ENV);
    ChildConsole::decode(&text?)
}

/// Returns only when exec failed, with the reason.
pub(super) fn exec_adopting(worker: &Worker, console: Option<&ChildConsole>) -> String {
    let install = match crate::update::install::current() {
        Ok(install) => install,
        Err(reason) => return reason,
    };
    let fd = worker.channel.as_raw_fd();
    // SAFETY: Clears close-on-exec on a descriptor this process owns, so the new image keeps it.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
        return format!(
            "Could not keep the channel to the DNS service process open: {}",
            io::Error::last_os_error()
        );
    }
    let mut command = crate::update::launch::installed_command(install);
    command.env(ADOPT_ENV, format!("{}:{fd}", worker.process.pid));
    if let Some(console) = console {
        command.env(CONSOLE_ENV, console.encode());
    }
    let error = command.exec();
    // SAFETY: Same descriptor; puts the flag back.
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    format!("Could not start {}: {error}", install.path().display())
}

pub(super) fn follow_install() -> Result<(), String> {
    Err(supersede())
}

/// Returns only when exec failed, with the reason.
pub(super) fn supersede() -> String {
    match crate::update::install::current() {
        Ok(install) => format!(
            "Could not start {}: {}",
            install.path().display(),
            crate::update::launch::exec_installed(install)
        ),
        Err(reason) => reason,
    }
}

pub(super) fn harden() -> BoxResult<()> {
    disable_core_dumps()
        .with_context(|| "Could not disable core dumps in the supervisor process")?;
    #[cfg(target_os = "linux")]
    disable_process_dumping()
        .with_context(|| "Could not make the supervisor process non-dumpable")?;
    Ok(())
}

/// A dump would hold keys and tokens.
fn disable_core_dumps() -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn disable_process_dumping() -> io::Result<()> {
    if unsafe { libc::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Else it is named exe, which hides it from top, pgrep and OOM records.
#[cfg(target_os = "linux")]
fn restore_process_name() -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let Some(argv0) = std::env::args_os().next() else {
        return Ok(());
    };
    let Some(name) = Path::new(&argv0).file_name() else {
        return Ok(());
    };
    let name = std::ffi::CString::new(name.as_bytes())?;
    if unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn prepare_worker() -> BoxResult<()> {
    disable_process_dumping()
        .with_context(|| "Could not make the DNS child process non-dumpable")?;
    if let Err(error) = restore_process_name() {
        onetdns_core::warn!(event = "supervisor.process_name_failed", %error, "Could not restore the process name of the DNS service process; it is listed as exe");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn prepare_worker() -> BoxResult<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn memory(current: &Process) -> Option<(u64, u64)> {
    memory_of(&current.pid.to_string())
}

#[cfg(target_os = "linux")]
pub(crate) fn own_memory() -> Option<(u64, u64)> {
    memory_of("self")
}

pub(crate) fn own_cpu_time() -> Option<std::time::Duration> {
    // SAFETY: All-zero bits are a valid rusage.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` is valid for writing.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut usage) } != 0 {
        return None;
    }
    let time = |value: libc::timeval| {
        let seconds = u64::try_from(value.tv_sec).ok()?;
        let micros = u64::try_from(value.tv_usec).ok()?;
        Some(std::time::Duration::from_secs(seconds) + std::time::Duration::from_micros(micros))
    };
    Some(time(usage.ru_utime)? + time(usage.ru_stime)?)
}

#[cfg(target_os = "linux")]
fn memory_of(pid: &str) -> Option<(u64, u64)> {
    let read = |path: &str, field: &str| {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| kib(&text, field))
            .map(|kib| kib * 1024)
    };
    Some((
        read("/proc/meminfo", "MemAvailable:")?,
        read(&format!("/proc/{pid}/status"), "VmRSS:")?,
    ))
}

#[cfg(target_os = "linux")]
fn kib(text: &str, field: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(field))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()
}

#[cfg(target_os = "macos")]
pub(super) fn memory(current: &Process) -> Option<(u64, u64)> {
    memory_of(current.pid)
}

#[cfg(target_os = "macos")]
pub(crate) fn own_memory() -> Option<(u64, u64)> {
    memory_of(libc::pid_t::try_from(std::process::id()).ok()?)
}

/// Available is the share the kernel reports for its memory pressure level.
#[cfg(target_os = "macos")]
fn memory_of(pid: libc::pid_t) -> Option<(u64, u64)> {
    let total: u64 = sysctl(c"hw.memsize")?;
    let level: libc::c_int = sysctl(c"kern.memorystatus_level")?;
    let level = u64::try_from(level).ok().filter(|level| *level <= 100)?;
    // SAFETY: All-zero bits are a valid proc_taskinfo.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: `info` is valid for `size` bytes.
    let filled =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTASKINFO, 0, (&raw mut info).cast(), size) };
    (filled == size).then_some((total / 100 * level, info.pti_resident_size))
}

#[cfg(target_os = "macos")]
fn sysctl<T: Default>(name: &std::ffi::CStr) -> Option<T> {
    let mut value = T::default();
    let mut len = std::mem::size_of::<T>();
    // SAFETY: `value` is valid for `len` bytes, and nothing is written to the kernel.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == std::mem::size_of::<T>()).then_some(value)
}

pub(super) fn status_text(status: ExitStatus) -> String {
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit={code}"),
        (_, Some(signal)) => format!("signal={signal}"),
        _ => "unknown".to_string(),
    }
}

pub(super) fn with_stream(
    kind: u8,
    stream: Stream,
    _to: &Process,
    _peer: &Process,
) -> io::Result<Frame> {
    let mut frame = Frame::new(kind);
    frame.fds.push(stream.into());
    Ok(frame)
}

pub(super) fn take_stream(mut frame: Frame) -> Result<Stream, LinkError> {
    if frame.fds.len() != 1 {
        return Err(LinkError::Unreadable);
    }
    Reader(&frame.payload).skip_later()?;
    Ok(UnixStream::from(frame.fds.remove(0)))
}

/// The descriptor came through the environment, so it is checked first.
pub(super) fn adopt(named: &str) -> BoxResult<Stream> {
    let invalid = || {
        crate::anyhow!(format!(
            "{named} does not name a supervisor channel descriptor"
        ))
    };
    let fd: libc::c_int = named.parse().map_err(|_| invalid())?;
    if fd < 3 {
        return Err(invalid());
    }
    // SAFETY: F_GETFD only reads the descriptor flags; it fails on a descriptor that is not open.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(invalid());
    }
    let family = {
        // SAFETY: All-zero bits are a valid sockaddr_storage.
        let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: `address` and `len` are valid for the size passed.
        let rc = unsafe { libc::getsockname(fd, (&raw mut address).cast(), &raw mut len) };
        (rc == 0).then_some(libc::c_int::from(address.ss_family))
    };
    let kind = {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `value` and `len` are valid for the size passed.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&raw mut value).cast(),
                &raw mut len,
            )
        };
        (rc == 0).then_some(value)
    };
    if family != Some(libc::AF_UNIX) || kind != Some(libc::SOCK_STREAM) {
        return Err(invalid());
    }
    // SAFETY: Same descriptor, checked open above.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(invalid());
    }
    // SAFETY: passed to this process alone, and the variable naming it is gone.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    debug_assert_eq!(owned.as_raw_fd(), fd);
    Ok(UnixStream::from(owned))
}

/// The supervisor holds its end for life, so the end of the stream means it died.
pub(super) fn watch_supervisor(channel: &Stream) -> BoxResult<()> {
    let closed = until_released(channel)?;
    std::thread::Builder::new()
        .name("supervisor-watch".to_string())
        .spawn(move || {
            if closed(None) {
                onetdns_core::error!(
                    event = "supervisor.lost",
                    "The supervisor ended without stopping the DNS service process; shutting down"
                );
                crate::os::shutdown::request_shutdown();
            }
        })
        .with_context(|| "Could not watch the channel to the supervisor")?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn until_released(link: &Stream) -> BoxResult<crate::tui::Wait> {
    let link = link
        .try_clone()
        .with_context(|| "Could not watch the link to the running version")?;
    Ok(Box::new(move |done| {
        let mut watched = libc::pollfd {
            fd: link.as_raw_fd(),
            events: libc::POLLRDHUP,
            revents: 0,
        };
        let limit = if done.is_some() { 200 } else { -1 };
        while !done.is_some_and(|done| done.load(Ordering::Acquire)) {
            // SAFETY: one pollfd, as the count says.
            match unsafe { libc::poll(&raw mut watched, 1, limit) } {
                0 => {}
                -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
                _ => return true,
            }
        }
        false
    }))
}

/// Messages go on over the link, so only the end-of-file flag counts.
#[cfg(target_os = "macos")]
pub(super) fn until_released(link: &Stream) -> BoxResult<crate::tui::Wait> {
    let link = link
        .try_clone()
        .with_context(|| "Could not watch the link to the running version")?;
    // SAFETY: Takes no arguments.
    let queue = unsafe { libc::kqueue() };
    if queue < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| "Could not watch the link to the running version");
    }
    // SAFETY: kqueue returned a new descriptor this process owns.
    let queue = unsafe { OwnedFd::from_raw_fd(queue) };
    let watch = libc::kevent {
        ident: link.as_raw_fd() as libc::uintptr_t,
        filter: libc::EVFILT_READ,
        flags: libc::EV_ADD | libc::EV_CLEAR,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    // SAFETY: One change and no event buffer, as the counts say.
    if unsafe {
        libc::kevent(
            queue.as_raw_fd(),
            &raw const watch,
            1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error())
            .with_context(|| "Could not watch the link to the running version");
    }
    Ok(Box::new(move |done| {
        // Closing the watched descriptor would drop the filter.
        let _link = link;
        let limit = done.map(|_| libc::timespec {
            tv_sec: 0,
            tv_nsec: 200_000_000,
        });
        // SAFETY: All-zero bits are a valid kevent.
        let mut event: libc::kevent = unsafe { std::mem::zeroed() };
        while !done.is_some_and(|done| done.load(Ordering::Acquire)) {
            // SAFETY: No changes and one event, as the counts say.
            match unsafe {
                libc::kevent(
                    queue.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    &raw mut event,
                    1,
                    limit.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
                )
            } {
                1 if event.flags & libc::EV_EOF != 0 => return true,
                -1 if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted => {
                    return true
                }
                _ => {}
            }
        }
        false
    }))
}

#[cfg(test)]
#[path = "../../tests/unit/supervisor/unix.rs"]
mod tests;
