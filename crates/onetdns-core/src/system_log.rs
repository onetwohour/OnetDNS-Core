//! The operating system's log, for a process whose stderr goes nowhere, as under a Windows service
//! or a launchd job: the event log on Windows, syslog on Unix.

use std::ffi::CStr;

use crate::log::Level;

/// The event log source and the syslog identity.
const SOURCE: &CStr = c"OnetDNS";

#[cfg(windows)]
pub use imp::{register_source, unregister_source};
pub(crate) use imp::{stderr_discarded, SystemLog};

#[cfg(unix)]
mod imp {
    use super::{Level, SOURCE};

    /// syslog(3) keeps one connection for the process, so this holds nothing.
    pub(crate) struct SystemLog(());

    impl SystemLog {
        pub(crate) fn open() -> Option<Self> {
            // SAFETY: openlog keeps the identity pointer, and SOURCE is static.
            unsafe { libc::openlog(SOURCE.as_ptr(), libc::LOG_PID, libc::LOG_DAEMON) };
            Some(Self(()))
        }

        pub(crate) fn write(&self, level: Level, text: &str) {
            // The macOS unified log keeps info entries only in memory but stores notice ones, and
            // info lines are rare already.
            let priority = match level {
                Level::Error => libc::LOG_ERR,
                Level::Warn => libc::LOG_WARNING,
                Level::Info => libc::LOG_NOTICE,
                Level::Debug | Level::Trace => libc::LOG_DEBUG,
            };
            // Lines have their control characters escaped, so this fails only on a caller's bug.
            let Ok(text) = std::ffi::CString::new(text) else {
                return;
            };
            // SAFETY: Both strings are NUL-terminated, and the format reads exactly one string.
            unsafe { libc::syslog(priority, c"%s".as_ptr(), text.as_ptr()) };
        }
    }

    /// Standard error is /dev/null, as launchd leaves it unless the job names a file. The runtime
    /// opens /dev/null for a standard descriptor that starts closed.
    pub(crate) fn stderr_discarded() -> bool {
        // SAFETY: All-zero bits are a valid stat, and each call writes only the one it is given.
        unsafe {
            let mut stderr: libc::stat = std::mem::zeroed();
            if libc::fstat(libc::STDERR_FILENO, &mut stderr) != 0 {
                return true;
            }
            let mut null: libc::stat = std::mem::zeroed();
            libc::stat(c"/dev/null".as_ptr(), &mut null) == 0
                && stderr.st_mode & libc::S_IFMT == libc::S_IFCHR
                && stderr.st_rdev == null.st_rdev
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::ptr;

    use super::{Level, SOURCE};

    type Handle = *mut c_void;

    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const EVENTLOG_ERROR_TYPE: u16 = 0x0001;
    const EVENTLOG_WARNING_TYPE: u16 = 0x0002;
    const EVENTLOG_INFORMATION_TYPE: u16 = 0x0004;
    /// EventCreate.exe has a message that is only the inserted text for every ID from 1 to 1000.
    const MESSAGE_FILE: &str = r"%SystemRoot%\System32\EventCreate.exe";
    const EVENT_ID: u32 = 1;
    /// The most UTF-16 units one inserted string may hold.
    const MAX_TEXT: usize = 31_839;
    const HKEY_LOCAL_MACHINE: Handle = 0x8000_0002u32 as i32 as isize as Handle;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    #[link(name = "Advapi32")]
    extern "system" {
        fn RegisterEventSourceW(server: *const u16, source: *const u16) -> Handle;
        fn DeregisterEventSource(log: Handle) -> i32;
        fn ReportEventW(
            log: Handle,
            kind: u16,
            category: u16,
            event_id: u32,
            user: *mut c_void,
            string_count: u16,
            data_size: u32,
            strings: *const *const u16,
            data: *mut c_void,
        ) -> i32;
        fn RegCreateKeyExW(
            key: Handle,
            sub_key: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            access: u32,
            security: *const c_void,
            result: *mut Handle,
            disposition: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            key: Handle,
            name: *const u16,
            reserved: u32,
            kind: u32,
            data: *const u8,
            size: u32,
        ) -> i32;
        fn RegCloseKey(key: Handle) -> i32;
        fn RegDeleteKeyW(key: Handle, sub_key: *const u16) -> i32;
    }

    #[link(name = "Kernel32")]
    extern "system" {
        fn GetStdHandle(which: u32) -> Handle;
    }

    pub(crate) struct SystemLog(Handle);

    // SAFETY: An event log handle may be used from any thread.
    unsafe impl Send for SystemLog {}
    // SAFETY: ReportEventW may be called on one handle from several threads at once.
    unsafe impl Sync for SystemLog {}

    impl SystemLog {
        pub(crate) fn open() -> Option<Self> {
            let source = wide(&SOURCE.to_string_lossy());
            // SAFETY: The name is NUL-terminated; a null server means this computer.
            let log = unsafe { RegisterEventSourceW(ptr::null(), source.as_ptr()) };
            (!log.is_null()).then_some(Self(log))
        }

        pub(crate) fn write(&self, level: Level, text: &str) {
            let kind = match level {
                Level::Error => EVENTLOG_ERROR_TYPE,
                Level::Warn => EVENTLOG_WARNING_TYPE,
                Level::Info | Level::Debug | Level::Trace => EVENTLOG_INFORMATION_TYPE,
            };
            let mut wide = Vec::with_capacity(text.len().min(MAX_TEXT) + 1);
            for ch in text.chars() {
                if wide.len() + ch.len_utf16() > MAX_TEXT {
                    break;
                }
                wide.extend_from_slice(ch.encode_utf16(&mut [0; 2]));
            }
            wide.push(0);
            let strings = [wide.as_ptr()];
            // SAFETY: One NUL-terminated string and no raw data, on a handle open for the process.
            unsafe {
                ReportEventW(
                    self.0,
                    kind,
                    0,
                    EVENT_ID,
                    ptr::null_mut(),
                    1,
                    0,
                    strings.as_ptr(),
                    ptr::null_mut(),
                )
            };
        }
    }

    impl Drop for SystemLog {
        fn drop(&mut self) {
            // SAFETY: Closes the handle `open` returned, once.
            unsafe { DeregisterEventSource(self.0) };
        }
    }

    /// No standard error handle, as a service and the workers it starts have.
    pub(crate) fn stderr_discarded() -> bool {
        // SAFETY: Takes no pointers.
        let handle = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        handle.is_null() || handle == INVALID_HANDLE_VALUE
    }

    /// Names the message file the event viewer needs to show each line as written. Writes
    /// `HKEY_LOCAL_MACHINE`, so it needs administrator rights.
    pub fn register_source() -> io::Result<()> {
        let mut key: Handle = ptr::null_mut();
        // SAFETY: The subkey name is NUL-terminated and `key` receives the opened handle.
        status(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                source_key().as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_SET_VALUE,
                ptr::null(),
                &mut key,
                ptr::null_mut(),
            )
        })?;
        let message_file: Vec<u8> = wide(MESSAGE_FILE)
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        let types =
            u32::from(EVENTLOG_ERROR_TYPE | EVENTLOG_WARNING_TYPE | EVENTLOG_INFORMATION_TYPE);
        let set = set_value(key, "EventMessageFile", REG_EXPAND_SZ, &message_file)
            .and_then(|()| set_value(key, "TypesSupported", REG_DWORD, &types.to_le_bytes()));
        // SAFETY: Closes the handle opened above.
        unsafe { RegCloseKey(key) };
        set
    }

    pub fn unregister_source() -> io::Result<()> {
        // SAFETY: The subkey name is NUL-terminated.
        match unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, source_key().as_ptr()) } {
            0 | ERROR_FILE_NOT_FOUND => Ok(()),
            code => Err(io::Error::from_raw_os_error(code)),
        }
    }

    fn source_key() -> Vec<u16> {
        wide(&format!(
            r"SYSTEM\CurrentControlSet\Services\EventLog\Application\{}",
            SOURCE.to_string_lossy()
        ))
    }

    fn set_value(key: Handle, name: &str, kind: u32, data: &[u8]) -> io::Result<()> {
        // SAFETY: The name is NUL-terminated and `data` is `data.len()` bytes.
        status(unsafe {
            RegSetValueExW(
                key,
                wide(name).as_ptr(),
                0,
                kind,
                data.as_ptr(),
                data.len() as u32,
            )
        })
    }

    fn status(code: i32) -> io::Result<()> {
        match code {
            0 => Ok(()),
            code => Err(io::Error::from_raw_os_error(code)),
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    /// Set in a child the detection test starts.
    const CHILD: &str = "ONETDNS_SYSTEM_LOG_TEST_CHILD";

    #[test]
    fn a_process_sees_whether_its_stderr_goes_nowhere() {
        let discarded = |stderr: Stdio| {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "system_log::tests::reports_where_stderr_goes",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .stdout(Stdio::piped())
                .stderr(stderr)
                .output()
                .unwrap();
            assert!(output.status.success());
            String::from_utf8_lossy(&output.stdout).contains("discarded=true")
        };
        assert!(
            !discarded(Stdio::piped()),
            "파이프로 받는 stderr 를 버려진 것으로 봤다"
        );
        #[cfg(unix)]
        assert!(
            discarded(Stdio::null()),
            "/dev/null 로 가는 stderr 를 알아보지 못했다"
        );
    }

    #[test]
    fn reports_where_stderr_goes() {
        if std::env::var_os(CHILD).is_some() {
            println!("discarded={}", super::stderr_discarded());
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_event_log_opens_without_writing() {
        assert!(
            super::SystemLog::open().is_some(),
            "이벤트 로그를 열지 못했다"
        );
    }
}
