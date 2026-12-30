use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};

use super::PrivateOpen;

/// `OW` is whoever owns the file, which changes with the account that writes it.
const PRIVATE_RULES: &str = "(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";

const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;
const SE_DACL_AUTO_INHERITED: u16 = 0x0400;
const SE_DACL_PROTECTED: u16 = 0x1000;
const SE_FILE_OBJECT: u32 = 1;
const SDDL_REVISION_1: u32 = 1;
const GENERIC_WRITE: u32 = 0x4000_0000;
// FILE_GENERIC_WRITE without FILE_WRITE_DATA, so every write lands at the end.
const FILE_APPEND_ONLY: u32 = 0x0012_0114;
const FILE_SHARE_READ_WRITE_DELETE: u32 = 0x0000_0007;
const CREATE_NEW: u32 = 1;
const OPEN_ALWAYS: u32 = 4;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[link(name = "Advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *mut c_void,
        revision: u32,
        information: u32,
        sddl: *mut *mut u16,
        length: *mut u32,
    ) -> i32;
    fn GetFileSecurityW(
        file_name: *const u16,
        information: u32,
        descriptor: *mut c_void,
        length: u32,
        needed: *mut u32,
    ) -> i32;
    fn SetFileSecurityW(file_name: *const u16, information: u32, descriptor: *mut c_void) -> i32;
    fn GetSecurityDescriptorControl(
        descriptor: *mut c_void,
        control: *mut u16,
        revision: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        descriptor: *mut c_void,
        present: *mut i32,
        dacl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn SetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        information: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        information: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, text: *mut *mut u16) -> i32;
}

#[link(name = "Kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn CreateFileW(
        file_name: *const u16,
        access: u32,
        share: u32,
        security: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn MoveFileExW(existing: *const u16, replacement: *const u16, flags: u32) -> i32;
}

pub(super) fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(once(0)).collect()
}

/// Takes NUL-terminated paths from [`wide`].
pub(super) fn move_replacing(src: &[u16], dst: &[u16]) -> io::Result<()> {
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
    // SAFETY: both buffers are NUL-terminated and outlive the call.
    let moved = unsafe {
        MoveFileExW(
            src.as_ptr(),
            dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn allow_rule(account: &str) -> String {
    format!("(A;;FA;;;{account})")
}

fn private_sddl(accounts: &BTreeSet<String>) -> String {
    let listed: String = accounts.iter().map(|account| allow_rule(account)).collect();
    format!("D:P{listed}{PRIVATE_RULES}")
}

/// Accounts a private file names besides `OW`. The owner alone is not enough: what an elevated
/// process or a service writes is owned by Administrators or SYSTEM, which locks out the user
/// who runs OnetDNS without elevation. Only account SIDs count; SDDL aliases such as `BA` and
/// `WD` are groups or already listed.
fn kept_accounts(
    current: &str,
    folder_owner: Option<&str>,
    file_owner: Option<&str>,
    protected_rules: Option<&str>,
) -> BTreeSet<String> {
    // A service has no user of its own, so the folder's owner stands in.
    let stand_in = folder_owner.filter(|_| current == "SY");
    let listed = protected_rules
        .into_iter()
        .flat_map(|rules| rules.split('('))
        .filter_map(|rule| rule.split(')').next()?.strip_prefix("A;;FA;;;"));
    [Some(current), stand_in, file_owner]
        .into_iter()
        .flatten()
        .chain(listed)
        .filter(|account| account.starts_with("S-"))
        .map(str::to_string)
        .collect()
}

/// Reads what [`kept_accounts`] needs. Anything unreadable only leaves the ACL narrower.
fn accounts_for(file: &Path, replaced: Option<&Path>) -> io::Result<BTreeSet<String>> {
    let current = current_user()?;
    let folder = file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let rules = replaced
        .and_then(|path| Descriptor::of_file(path).ok().flatten())
        .filter(Descriptor::is_protected)
        .and_then(|descriptor| descriptor.to_sddl().ok());
    Ok(kept_accounts(
        &current,
        owner_of(folder).as_deref(),
        replaced.and_then(owner_of).as_deref(),
        rules.as_deref(),
    ))
}

fn owner_of(path: &Path) -> Option<String> {
    Descriptor::read(path, OWNER_SECURITY_INFORMATION)
        .ok()??
        .owner()
        .ok()
}

/// This process's account in SDDL form, so that well-known accounts come back as aliases.
fn current_user() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the pseudo handle needs no closing and `token` receives a handle closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Holds TOKEN_USER and the longest SID. `u64` words keep its pointer aligned.
    let mut buffer = [0u64; 16];
    let mut returned = 0u32;
    // SAFETY: `token` is open and `buffer` has the length passed.
    let read = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(&buffer) as u32,
            &mut returned,
        )
    };
    let read_error = (read == 0).then(io::Error::last_os_error);
    // SAFETY: closes the handle opened above, once.
    unsafe { CloseHandle(token) };
    if let Some(error) = read_error {
        return Err(error);
    }
    // SAFETY: TOKEN_USER starts with a pointer to the SID, which lies inside `buffer`.
    let sid = unsafe { *buffer.as_ptr().cast::<*mut c_void>() };
    let mut text = null_mut();
    // SAFETY: `sid` is valid and `text` receives a LocalAlloc buffer freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut length = 0;
    // SAFETY: the call wrote a NUL-terminated string.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units were just read from `text`.
    let raw = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    // SAFETY: `text` came from LocalAlloc in the conversion call.
    unsafe { LocalFree(text.cast()) };
    Descriptor::from_sddl(&format!("O:{raw}"))?.owner()
}

/// A self-relative security descriptor holding a DACL.
pub(super) enum Descriptor {
    /// From `ConvertStringSecurityDescriptorToSecurityDescriptorW`; freed with `LocalFree`.
    Local(*mut c_void),
    /// From `GetFileSecurityW`. `u64` words keep the pointer alignment it needs.
    Owned(Vec<u64>),
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        if let Descriptor::Local(memory) = *self {
            // SAFETY: the conversion call allocated this with LocalAlloc and nothing else frees it.
            unsafe { LocalFree(memory) };
        }
    }
}

impl Descriptor {
    /// A private ACL for `file`. `replaced` is the file it will replace, if any.
    pub(super) fn private(file: &Path, replaced: Option<&Path>) -> io::Result<Self> {
        Self::from_sddl(&private_sddl(&accounts_for(file, replaced)?))
    }

    /// This copy of `template`'s ACL, for `file` to replace it. A private ACL names the
    /// accounts that must keep access, since `OW` will mean the replacement's owner.
    pub(super) fn keeping_access(self, file: &Path, template: &Path) -> io::Result<Self> {
        let mut sddl = self.to_sddl()?;
        if !self.is_protected() || !sddl.contains(";;;OW)") {
            return Ok(self);
        }
        for account in accounts_for(file, Some(template))? {
            let rule = allow_rule(&account);
            if !sddl.contains(&rule) {
                sddl.push_str(&rule);
            }
        }
        Self::from_sddl(&sddl)
    }

    pub(super) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain(once(0)).collect();
        let mut memory = null_mut();
        // SAFETY: `sddl` is NUL-terminated and `memory` receives a buffer that `Descriptor` frees.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut memory,
                null_mut(),
            )
        };
        if converted == 0 || memory.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Descriptor::Local(memory))
    }

    /// The DACL of `path`, or `None` when the file does not exist.
    pub(super) fn of_file(path: &Path) -> io::Result<Option<Self>> {
        Self::read(path, DACL_SECURITY_INFORMATION)
    }

    fn read(path: &Path, information: u32) -> io::Result<Option<Self>> {
        let name = wide(path);
        let mut needed = 0u32;
        // SAFETY: a zero-length request with a null buffer only reports the size needed.
        let sized =
            unsafe { GetFileSecurityW(name.as_ptr(), information, null_mut(), 0, &mut needed) };
        if sized == 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(ERROR_FILE_NOT_FOUND) => return Ok(None),
                Some(ERROR_INSUFFICIENT_BUFFER) => {}
                _ => return Err(error),
            }
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buffer` holds at least `needed` writable bytes.
        let read = unsafe {
            GetFileSecurityW(
                name.as_ptr(),
                information,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if read == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(Descriptor::Owned(buffer)))
    }

    fn as_ptr(&self) -> *mut c_void {
        match self {
            Descriptor::Local(memory) => *memory,
            Descriptor::Owned(buffer) => buffer.as_ptr().cast_mut().cast(),
        }
    }

    pub(super) fn apply(&self, path: &Path) -> io::Result<()> {
        let name = wide(path);
        // SAFETY: `name` is NUL-terminated and the descriptor outlives the call, which only reads it.
        let applied =
            unsafe { SetFileSecurityW(name.as_ptr(), DACL_SECURITY_INFORMATION, self.as_ptr()) };
        if applied == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn control(&self) -> Option<u16> {
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: the descriptor is valid and both outputs are plain integers.
        let read =
            unsafe { GetSecurityDescriptorControl(self.as_ptr(), &mut control, &mut revision) };
        (read != 0).then_some(control)
    }

    /// Whether the DACL takes entries from its folder through automatic inheritance.
    pub(super) fn inherits_automatically(&self) -> bool {
        self.control().is_some_and(|control| {
            control & SE_DACL_AUTO_INHERITED != 0 && control & SE_DACL_PROTECTED == 0
        })
    }

    fn is_protected(&self) -> bool {
        self.control()
            .is_some_and(|control| control & SE_DACL_PROTECTED != 0)
    }

    /// Sets this DACL's explicit entries on `path` and inherits the rest from its folder.
    pub(super) fn apply_inheriting(&self, path: &Path) -> io::Result<()> {
        let mut present = 0i32;
        let mut dacl = null_mut();
        let mut defaulted = 0i32;
        // SAFETY: the descriptor is valid; `dacl` points into it and is used while it lives.
        let read = unsafe {
            GetSecurityDescriptorDacl(self.as_ptr(), &mut present, &mut dacl, &mut defaulted)
        };
        if read == 0 {
            return Err(io::Error::last_os_error());
        }
        if present == 0 {
            return Err(io::Error::other("The security descriptor has no DACL"));
        }
        let name = wide(path);
        // SAFETY: `name` is NUL-terminated and `dacl` stays valid for the call.
        let status = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    pub(super) fn to_sddl(&self) -> io::Result<String> {
        self.sddl(DACL_SECURITY_INFORMATION)
    }

    /// The owner as a SID string or an SDDL alias.
    fn owner(&self) -> io::Result<String> {
        let sddl = self.sddl(OWNER_SECURITY_INFORMATION)?;
        sddl.strip_prefix("O:")
            .map(str::to_string)
            .ok_or_else(|| io::Error::other("The security descriptor has no owner"))
    }

    fn sddl(&self, information: u32) -> io::Result<String> {
        let mut text = null_mut();
        let mut length = 0u32;
        // SAFETY: the descriptor is valid and `text` receives a LocalAlloc buffer freed below.
        let converted = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.as_ptr(),
                SDDL_REVISION_1,
                information,
                &mut text,
                &mut length,
            )
        };
        if converted == 0 || text.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call wrote `length` UTF-16 units, counting the terminating NUL.
        let units = unsafe { std::slice::from_raw_parts(text, length as usize) };
        let sddl = String::from_utf16_lossy(units)
            .trim_end_matches('\0')
            .to_string();
        // SAFETY: `text` came from LocalAlloc in the conversion call.
        unsafe { LocalFree(text.cast()) };
        Ok(sddl)
    }
}

pub(super) fn create(
    path: &Path,
    how: PrivateOpen,
    descriptor: Option<&Descriptor>,
) -> io::Result<File> {
    let name = wide(path);
    let (access, disposition) = match how {
        PrivateOpen::CreateNew => (GENERIC_WRITE, CREATE_NEW),
        PrivateOpen::Append => (FILE_APPEND_ONLY, OPEN_ALWAYS),
    };
    let attributes = descriptor.map(|descriptor| SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: descriptor.as_ptr(),
        inherit_handle: 0,
    });
    let security = attributes
        .as_ref()
        .map_or(null(), |attributes| attributes as *const SecurityAttributes);
    // SAFETY: `name` is NUL-terminated and `security`, when set, points at live attributes.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_READ_WRITE_DELETE,
            security,
            disposition,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a valid handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

#[cfg(test)]
#[path = "../../tests/unit/fs/windows.rs"]
mod tests;
