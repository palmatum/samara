// SPDX-License-Identifier: AGPL-3.0-or-later
//! The agent's data directory on Windows (B6): where it is, and the owners
//! and DACLs it and its files get. The checks are in `state.rs`, with the
//! policy shared with the server ([`samara_common::winacl`]).
//!
//! Flagged for review (AGENTS.md): the standard library can't create a
//! file or directory with a security descriptor, set one, or open a link
//! itself rather than its target, so these few calls are made directly.
//! Each `unsafe` block has its justification.

#![allow(unsafe_code)]

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES, SetKernelObjectSecurity,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

/// The data directory: owned by Administrators; SYSTEM and Administrators
/// have full control, passed on to what is created in it; users may list
/// and enter it, and that isn't passed on. Protected (`P`): nothing is
/// inherited from `C:\ProgramData`, which lets users create entries.
pub const DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)";
/// A file only the service reads: `identity.pem` (the key), `roots.pem`.
pub const PRIVATE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
/// A file users' programs read (the tray, `samara-agent status`, the
/// browser host, the browsers loading the host manifest): read only
/// (`FILE_GENERIC_READ`).
pub const SHARED_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120089;;;BU)";

pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
/// A link, junction or mount point (or another reparse point).
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut w: Vec<u16> = path.as_os_str().encode_wide().collect();
    if w.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"));
    }
    w.push(0);
    Ok(w)
}

/// A security descriptor from SDDL, freed on drop.
struct Sd(PSECURITY_DESCRIPTOR);

impl Sd {
    fn new(sddl: &str) -> io::Result<Self> {
        let s: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut sd = null_mut();
        // SAFETY: `s` is a NUL-terminated UTF-16 string that outlives the
        // call; `sd` receives a LocalAlloc'd descriptor, freed in drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                s.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        // SAFETY: from ConvertStringSecurityDescriptorToSecurityDescriptorW,
        // freed exactly once, here.
        unsafe { LocalFree(self.0) };
    }
}

/// Create a directory with exactly this descriptor. An existing one (or a
/// link there) is an `AlreadyExists` error, and is left alone.
pub fn create_dir(path: &Path, sddl: &str) -> io::Result<()> {
    let p = wide(path)?;
    let sd = Sd::new(sddl)?;
    let sa = sd.attributes();
    // SAFETY: `p` is NUL-terminated; `sa` and the descriptor it points to
    // are alive for the call, which copies them.
    if unsafe { CreateDirectoryW(p.as_ptr(), &sa) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Create a new file for writing with exactly this descriptor, from the
/// first moment: there is no time when it has another. Fails if anything
/// (a file, a link) is already there. Nobody else can open it while the
/// handle is open (no sharing).
pub fn create_new(path: &Path, sddl: &str) -> io::Result<std::fs::File> {
    let p = wide(path)?;
    let sd = Sd::new(sddl)?;
    let sa = sd.attributes();
    // SAFETY: `p` is NUL-terminated; `sa` and its descriptor are alive for
    // the call; no template handle.
    let h = unsafe {
        CreateFileW(
            p.as_ptr(),
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle CreateFileW just returned, owned by nothing
    // else; the File closes it.
    Ok(unsafe { std::fs::File::from_raw_handle(h) })
}

/// An open file or directory, itself (not what a link points to).
pub struct Entry {
    pub handle: OwnedHandle,
    pub attributes: u32,
    pub links: u32,
}

impl Entry {
    pub fn is_link(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    pub fn is_dir(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
    }
}

/// Open what is at `path` without following a link there, to read its
/// security (and, with `write`, set it). Doesn't read or change contents.
pub fn open(path: &Path, write: bool) -> io::Result<Entry> {
    let p = wide(path)?;
    let mut access = READ_CONTROL | FILE_READ_ATTRIBUTES;
    if write {
        access |= WRITE_DAC | WRITE_OWNER;
    }
    // SAFETY: `p` is NUL-terminated; no security attributes or template.
    let h = unsafe {
        CreateFileW(
            p.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle CreateFileW just returned, owned only here.
    let handle = unsafe { OwnedHandle::from_raw_handle(h) };
    // SAFETY: plain old data, all zeroes is a valid value.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open; `info` is a valid out pointer.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Entry {
        handle,
        attributes: info.dwFileAttributes,
        links: info.nNumberOfLinks,
    })
}

/// Replace the owner and DACL of an open entry (opened with `write`) with
/// the descriptor's. The low-level call: unlike `SetSecurityInfo`, it
/// doesn't walk what is inside a directory to pass the change on, so it
/// never follows a link someone left there.
pub fn set(handle: BorrowedHandle<'_>, sddl: &str) -> io::Result<()> {
    let sd = Sd::new(sddl)?;
    // SAFETY: the handle is open for the borrow; the descriptor is alive
    // for the call, which copies what it needs.
    let ok = unsafe {
        SetKernelObjectSecurity(
            handle.as_raw_handle(),
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            sd.0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `C:\ProgramData` as the system knows it (the known folder), not from
/// `%ProgramData%`, which whoever starts a program can set. `None` if it
/// can't be had, or isn't an absolute local path.
pub fn program_data() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
    };
    let mut p = null_mut();
    // SAFETY: a valid GUID pointer; no token (not a per-user folder); `p`
    // receives a CoTaskMemAlloc'd string, freed below whatever the result.
    let hr = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_ProgramData,
            KF_FLAG_DEFAULT as u32,
            null_mut(),
            &mut p,
        )
    };
    let path = if hr == 0 && !p.is_null() {
        // SAFETY: on success `p` is a NUL-terminated UTF-16 string.
        let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        // SAFETY: `len` units before the NUL, all readable.
        let s = unsafe { std::slice::from_raw_parts(p, len) };
        Some(PathBuf::from(std::ffi::OsString::from_wide(s)))
    } else {
        None
    };
    // SAFETY: `p` is null or from SHGetKnownFolderPath, freed once.
    unsafe { CoTaskMemFree(p.cast()) };
    // Only on the drive Windows runs from: a user can't then point it,
    // through anything the lookup might expand, at a volume they
    // formatted elsewhere with whatever owners and DACLs they like.
    let system = system_drive()?;
    path.filter(|p| p.is_absolute() && disk(p) == Some(system))
}

/// The drive Windows is installed on, from the system, not the
/// environment (`%SystemDrive%` is the caller's to set).
pub fn system_drive() -> Option<u8> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 261];
    // SAFETY: the buffer is writable for the length passed, in UTF-16 units.
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    disk(&PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])))
}

/// The drive letter of a `C:\...` path, upper case.
fn disk(p: &Path) -> Option<u8> {
    use std::path::{Component, Prefix};
    match p.components().next() {
        Some(Component::Prefix(x)) => match x.kind() {
            Prefix::Disk(d) => Some(d.to_ascii_uppercase()),
            _ => None,
        },
        _ => None,
    }
}
