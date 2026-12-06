// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who can change a file or directory on Windows: owners and DACLs. Used
//! for the server's database (B10) and the agent's data directory (B6).
//!
//! Only `sys` calls Windows. It copies the owner SID and the raw DACL out of
//! the security descriptor; parsing and the policy are portable safe Rust,
//! tested on every platform. Anything that doesn't parse, or an access
//! entry that can't be evaluated, is refused.

/// Accounts that may own or write what is checked, besides the caller's
/// `me`: they can already control the whole machine.
pub const SYSTEM: &str = "S-1-5-18";
pub const ADMINISTRATORS: &str = "S-1-5-32-544";
pub const TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Entries that stand for the owner (already required to be trusted) or,
/// in inheritable entries, for whoever creates a child (only trusted
/// accounts can, once the directory passes).
const CREATOR_OWNER: &str = "S-1-3-0";
const OWNER_RIGHTS: &str = "S-1-3-4";

// Access rights (winnt.h).
const FILE_WRITE_DATA: u32 = 0x2; // FILE_ADD_FILE on a directory
const FILE_APPEND_DATA: u32 = 0x4; // FILE_ADD_SUBDIRECTORY
const FILE_WRITE_EA: u32 = 0x10;
const FILE_DELETE_CHILD: u32 = 0x40;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const DELETE: u32 = 0x1_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const MAXIMUM_ALLOWED: u32 = 0x200_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

/// Rights that change a directory or its entries, or its security.
const MODIFY: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_DELETE_CHILD
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | MAXIMUM_ALLOWED
    | GENERIC_ALL
    | GENERIC_WRITE;
/// Rights on an ancestor that let someone rename or delete what's below
/// it (and so substitute their own directory), or take it over. Creating
/// entries isn't one: `C:\ProgramData` lets every user do that, like a
/// sticky `/tmp`.
const REPLACE: u32 =
    FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED | GENERIC_ALL;

// ACE flags.
const OBJECT_INHERIT: u8 = 0x1;
const INHERIT_ONLY: u8 = 0x8;

/// One access control entry, reduced to what the policy needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    /// Grants access (as opposed to denying it, or auditing). Denials are
    /// ignored, which can only make the check stricter.
    pub allow: bool,
    pub flags: u8,
    pub mask: u32,
    /// `None` for an allow entry Samara can't evaluate (object, compound,
    /// conditional or unknown types): always refused.
    pub sid: Option<String>,
}

/// What the check is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The database or its `-wal`/`-shm`/`-journal`: owner-only, like 0600.
    File,
    /// The database directory: nobody else may change it, and nothing it
    /// passes on to new files (SQLite creates `-wal` and `-shm` there) may
    /// grant anyone else access.
    Dir,
    /// A directory above it: nobody else may rename, delete or take over
    /// its entries.
    Ancestor,
    /// A file or directory others may read but not change, nor pass on
    /// the right to change to what is created in it: the agent's data
    /// directory and the files users' programs read there, as the tray
    /// and the browser host check them.
    Shared,
}

/// Whether `sid` is `me` or an account that already controls the machine.
pub fn trusted(sid: &str, me: &str) -> bool {
    sid == me || [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER].contains(&sid)
}

/// Whether a file or directory with this owner and DACL (`None`: a NULL
/// DACL, which grants everyone full access) is safe for `kind`, trusting
/// `me` (the account the caller runs as, or the one whose files it reads)
/// besides SYSTEM, Administrators and TrustedInstaller. The error names
/// the problem.
pub fn check(owner: &str, dacl: Option<&[Ace]>, me: &str, kind: Kind) -> Result<(), String> {
    if !trusted(owner, me) {
        return Err(format!(
            "is owned by {owner}, not by this account ({me}), SYSTEM or Administrators"
        ));
    }
    let Some(dacl) = dacl else {
        return Err("has a NULL DACL, which gives everyone full access".into());
    };
    for ace in dacl.iter().filter(|a| a.allow && a.mask != 0) {
        let sid = match &ace.sid {
            Some(s) if trusted(s, me) || s == CREATOR_OWNER || s == OWNER_RIGHTS => continue,
            Some(s) => s.as_str(),
            None => return Err("has an access entry Samara can't evaluate".into()),
        };
        let applies_here = ace.flags & INHERIT_ONLY == 0;
        let refused = match kind {
            Kind::File => applies_here,
            Kind::Dir => {
                (applies_here && ace.mask & MODIFY != 0) || ace.flags & OBJECT_INHERIT != 0
            }
            Kind::Ancestor => applies_here && ace.mask & REPLACE != 0,
            // Whether here or only inherited: an inherited grant would
            // reach a file created later.
            Kind::Shared => ace.mask & MODIFY != 0,
        };
        if refused {
            return Err(format!(
                "gives {sid} access (mask {:#x}, flags {:#x})",
                ace.mask, ace.flags
            ));
        }
    }
    Ok(())
}

/// A binary SID at the start of `b` in `S-1-...` form, and its length.
/// Revision 1, at most 15 sub-authorities.
pub fn sid_prefix(b: &[u8]) -> Option<(String, usize)> {
    let (&rev, rest) = b.split_first()?;
    let (&count, rest) = rest.split_first()?;
    if rev != 1 || count > 15 {
        return None;
    }
    let len = 6 + 4 * usize::from(count);
    let body = rest.get(..len)?;
    let authority = body[..6].iter().fold(0u64, |a, &x| (a << 8) | u64::from(x));
    let mut s = format!("S-1-{authority}");
    for sub in body[6..].as_chunks::<4>().0 {
        s.push_str(&format!("-{}", u32::from_le_bytes(*sub)));
    }
    Some((s, 2 + len))
}

/// A binary SID that is exactly `b`.
pub fn sid(b: &[u8]) -> Option<String> {
    sid_prefix(b).and_then(|(s, n)| (n == b.len()).then_some(s))
}

/// The entries of a binary ACL: an 8-byte header (revision 2 or 4, size,
/// entry count), then that many entries, each starting with type, flags
/// and size. `None` if anything is out of place.
pub fn parse_acl(b: &[u8]) -> Option<Vec<Ace>> {
    let header = b.get(..8)?;
    let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let count = u16::from_le_bytes([header[4], header[5]]);
    if !matches!(header[0], 2 | 4) || size != b.len() {
        return None;
    }
    let mut rest = &b[8..];
    let mut out = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let len = usize::from(u16::from_le_bytes([*rest.get(2)?, *rest.get(3)?]));
        if len < 4 {
            return None;
        }
        let ace = rest.get(..len)?;
        rest = &rest[len..];
        let (kind, flags) = (ace[0], ace[1]);
        out.push(match kind {
            // ACCESS_ALLOWED_ACE: header, mask, SID.
            0 => {
                let mask = u32::from_le_bytes(ace.get(4..8)?.try_into().ok()?);
                let (sid, _) = sid_prefix(&ace[8..])?;
                Ace {
                    allow: true,
                    flags,
                    mask,
                    sid: Some(sid),
                }
            }
            // Denials (plain, object, callback, callback object), audit
            // and alarm entries, mandatory labels, resource attributes,
            // scoped policies and trust labels grant nothing.
            1 | 2 | 3 | 6 | 7 | 8 | 10 | 12 | 13 | 15 | 16 | 0x11..=0x14 => Ace {
                allow: false,
                flags,
                mask: 0,
                sid: None,
            },
            // Compound, object and conditional (callback) grants, and
            // types newer than this code: grants Samara can't evaluate.
            _ => Ace {
                allow: true,
                flags,
                mask: u32::MAX,
                sid: None,
            },
        });
    }
    Some(out)
}

/// The owner (`S-1-...`) and parsed DACL (`None`: NULL) of a path, as
/// [`check`] takes them. A link in the path is followed.
#[cfg(windows)]
pub fn read_path(path: &std::path::Path) -> std::io::Result<(String, Option<Vec<Ace>>)> {
    parsed(sys::security(path)?)
}

/// The same for an open handle: what it refers to, whatever the path names
/// by now. The handle needs `READ_CONTROL`.
#[cfg(windows)]
pub fn read_handle(
    handle: std::os::windows::io::BorrowedHandle<'_>,
) -> std::io::Result<(String, Option<Vec<Ace>>)> {
    parsed(sys::security_of(handle)?)
}

#[cfg(windows)]
fn parsed(
    (owner, dacl): (Vec<u8>, Option<Vec<u8>>),
) -> std::io::Result<(String, Option<Vec<Ace>>)> {
    let bad = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_string());
    let owner = sid(&owner).ok_or_else(|| bad("unreadable owner"))?;
    let dacl = match dacl {
        Some(b) => Some(parse_acl(&b).ok_or_else(|| bad("unreadable DACL"))?),
        None => None,
    };
    Ok((owner, dacl))
}

/// The `S-1-...` SID of the account this process runs as.
#[cfg(windows)]
pub fn current_user() -> std::io::Result<String> {
    sid(&sys::current_user()?).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "unreadable account SID")
    })
}

/// The Win32 calls. Flagged for review (AGENTS.md): no crate offers a
/// maintained safe API for reading file security, and these are the only
/// operations needed. Each copies what it needs into owned memory
/// before the system's buffer is freed.
#[cfg(windows)]
#[allow(unsafe_code)]
mod sys {
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetLengthSid, GetTokenInformation, IsValidAcl, IsValidSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct LocalMem(PSECURITY_DESCRIPTOR);
    impl Drop for LocalMem {
        fn drop(&mut self) {
            // SAFETY: the pointer came from GetNamedSecurityInfoW, which
            // allocates it with LocalAlloc; it is freed exactly once, here.
            unsafe { LocalFree(self.0) };
        }
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: a handle OpenProcessToken returned, closed once, here.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Copy a SID out of system memory, after validating it (which bounds
    /// the length GetLengthSid reports).
    ///
    /// SAFETY (caller): `sid` is null or points into memory that stays
    /// valid for the duration of the call.
    unsafe fn copy_sid(sid: PSID) -> io::Result<Vec<u8>> {
        // SAFETY: per the caller's guarantee; IsValidSid accepts any
        // pointer to a live buffer and checks the structure.
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SID"));
        }
        // SAFETY: a valid SID is GetLengthSid bytes long.
        Ok(
            unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize) }
                .to_vec(),
        )
    }

    /// The owner SID and the DACL (`None` if NULL) of a file or directory.
    pub fn security(path: &Path) -> io::Result<(Vec<u8>, Option<Vec<u8>>)> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"));
        }
        wide.push(0);
        let mut owner: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide` is NUL-terminated and outlives the call; the out
        // pointers are valid locals; the group and SACL aren't requested.
        let err = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let _sd = LocalMem(sd);
        // SAFETY: `owner` and `dacl` point into `sd`, alive until `_sd`
        // drops at the end of this function.
        unsafe { copy(owner, dacl) }
    }

    /// The same for an open file or directory handle.
    pub fn security_of(
        handle: std::os::windows::io::BorrowedHandle<'_>,
    ) -> io::Result<(Vec<u8>, Option<Vec<u8>>)> {
        use std::os::windows::io::AsRawHandle;
        let mut owner: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: the handle stays open for the borrow; the out pointers
        // are valid locals; the group and SACL aren't requested.
        let err = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let _sd = LocalMem(sd);
        // SAFETY: as above.
        unsafe { copy(owner, dacl) }
    }

    /// Copy the owner and DACL out of a security descriptor.
    ///
    /// SAFETY (caller): `owner` and `dacl` are null or point into a
    /// descriptor that stays alive for the call.
    unsafe fn copy(owner: PSID, dacl: *mut ACL) -> io::Result<(Vec<u8>, Option<Vec<u8>>)> {
        // SAFETY: per the caller's guarantee.
        let owner = unsafe { copy_sid(owner) }?;
        if dacl.is_null() {
            return Ok((owner, None));
        }
        // SAFETY: `dacl` is live per the caller; IsValidAcl checks the
        // header, size and entries before the size is trusted to bound
        // the copy.
        let acl = unsafe {
            if IsValidAcl(dacl) == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid ACL"));
            }
            std::slice::from_raw_parts(dacl.cast::<u8>(), usize::from((*dacl).AclSize)).to_vec()
        };
        Ok((owner, Some(acl)))
    }

    /// The user SID of this process's token.
    pub fn current_user() -> io::Result<Vec<u8>> {
        let mut token: HANDLE = null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle (not closed);
        // `token` is a valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle(token);
        let mut len = 0u32;
        // SAFETY: a null buffer of size 0 only asks for the size needed
        // (the call fails with ERROR_INSUFFICIENT_BUFFER, expected).
        unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut len) };
        if (len as usize) < size_of::<TOKEN_USER>() {
            return Err(io::Error::last_os_error());
        }
        // u64s: aligned for TOKEN_USER.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` is at least `len` bytes and suitably aligned.
        if unsafe {
            GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success `buf` holds a TOKEN_USER (size checked above)
        // whose SID points into `buf`, which is alive here.
        unsafe { copy_sid((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "S-1-5-21-1-2-3-1001";
    const USERS: &str = "S-1-5-32-545";
    const EVERYONE: &str = "S-1-1-0";

    fn sid_bytes(s: &str) -> Vec<u8> {
        let parts: Vec<u64> = s[4..].split('-').map(|p| p.parse().unwrap()).collect();
        let mut b = vec![1, (parts.len() - 1) as u8];
        b.extend(&parts[0].to_be_bytes()[2..]);
        for p in &parts[1..] {
            b.extend((*p as u32).to_le_bytes());
        }
        b
    }

    fn ace_bytes(kind: u8, flags: u8, mask: u32, sid: &str) -> Vec<u8> {
        let s = sid_bytes(sid);
        let len = (8 + s.len()) as u16;
        let mut b = vec![kind, flags];
        b.extend(len.to_le_bytes());
        b.extend(mask.to_le_bytes());
        b.extend(s);
        b
    }

    fn acl_bytes(aces: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = aces.concat();
        let mut b = vec![2, 0];
        b.extend(((8 + body.len()) as u16).to_le_bytes());
        b.extend((aces.len() as u16).to_le_bytes());
        b.extend([0, 0]);
        b.extend(body);
        b
    }

    fn allow(flags: u8, mask: u32, sid: &str) -> Ace {
        Ace {
            allow: true,
            flags,
            mask,
            sid: Some(sid.into()),
        }
    }

    /// What a fresh directory under the server's profile looks like.
    fn private() -> Vec<Ace> {
        vec![
            allow(0x3, 0x1f01ff, SYSTEM),
            allow(0x3, 0x1f01ff, ADMINISTRATORS),
            allow(0x3, 0x1f01ff, ME),
        ]
    }

    fn with(extra: Ace) -> Vec<Ace> {
        let mut v = private();
        v.push(extra);
        v
    }

    #[test]
    fn sids_round_trip_strictly() {
        for s in [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER, ME, EVERYONE] {
            assert_eq!(sid(&sid_bytes(s)).as_deref(), Some(s));
        }
        let b = sid_bytes(ME);
        assert_eq!(sid(&b[..b.len() - 1]), None);
        assert_eq!(sid(&[b.clone(), vec![0]].concat()), None);
        assert_eq!(
            sid_prefix(&[b.clone(), vec![0]].concat()).unwrap().1,
            b.len()
        );
        let mut bad = b.clone();
        bad[0] = 2;
        assert_eq!(sid(&bad), None);
        let mut many = vec![1u8, 16, 0, 0, 0, 0, 0, 5];
        many.extend([0u8; 64]);
        assert_eq!(sid(&many), None);
        assert_eq!(sid(&[]), None);
    }

    #[test]
    fn acls_parse_strictly() {
        let good = acl_bytes(&[
            ace_bytes(0, 0x3, 0x1f01ff, SYSTEM),
            ace_bytes(1, 0, 0x1f01ff, EVERYONE),
            ace_bytes(9, 0, 0x1, ME),
        ]);
        let aces = parse_acl(&good).unwrap();
        assert_eq!(aces[0], allow(0x3, 0x1f01ff, SYSTEM));
        assert!(!aces[1].allow);
        // A conditional grant can't be evaluated, so it counts as unknown.
        assert_eq!((aces[2].allow, aces[2].sid.as_ref()), (true, None));
        assert_eq!(parse_acl(&acl_bytes(&[])).unwrap(), []);

        // Size field disagrees, too many entries, truncated entry, entry
        // size below its header, bad revision, bad SID.
        let mut b = good.clone();
        b.push(0);
        assert_eq!(parse_acl(&b), None);
        let mut b = good.clone();
        b[4] = 4;
        assert_eq!(parse_acl(&b), None);
        let mut b = good.clone();
        b[10] = 0xff;
        assert_eq!(parse_acl(&b), None);
        let mut b = good.clone();
        b[10] = 2;
        b[11] = 0;
        assert_eq!(parse_acl(&b), None);
        let mut b = good.clone();
        b[0] = 3;
        assert_eq!(parse_acl(&b), None);
        let mut b = good.clone();
        b[16] = 9;
        assert_eq!(parse_acl(&b), None);
        assert_eq!(parse_acl(&good[..7]), None);
        // An entry claiming zero or two bytes (not even its header).
        for len in [0u8, 2] {
            assert_eq!(parse_acl(&[2, 0, 12, 0, 1, 0, 0, 0, 1, 0, len, 0]), None);
        }
    }

    #[test]
    fn database_files_are_owner_only() {
        let ok = |owner: &str, dacl: &[Ace]| check(owner, Some(dacl), ME, Kind::File);
        assert_eq!(ok(ME, &private()), Ok(()));
        assert_eq!(ok(SYSTEM, &private()), Ok(()));
        assert_eq!(ok(ADMINISTRATORS, &private()), Ok(()));
        // Pre-created by someone else.
        let e = ok(USERS, &private()).unwrap_err();
        assert!(e.contains("owned by S-1-5-32-545"), "{e}");
        assert!(ok("S-1-5-21-1-2-3-1002", &private()).is_err());
        // Anyone else may not even read it (hashes, alerts, hostnames).
        let e = ok(ME, &with(allow(0, 0x120089, USERS))).unwrap_err();
        assert!(e.contains(USERS), "{e}");
        assert!(ok(ME, &with(allow(0, 0x2, EVERYONE))).is_err());
        assert!(ok(ME, &with(allow(0x10, 0x1, EVERYONE))).is_err());
        // Doesn't apply to the file itself, or grants nothing.
        assert_eq!(ok(ME, &with(allow(0x9, 0x1f01ff, USERS))), Ok(()));
        assert_eq!(ok(ME, &with(allow(0, 0, USERS))), Ok(()));
        // Denials are ignored, grants that can't be evaluated aren't.
        let mut deny = allow(0, 0x1f01ff, EVERYONE);
        deny.allow = false;
        assert_eq!(ok(ME, &with(deny)), Ok(()));
        let unknown = Ace {
            allow: true,
            flags: 0,
            mask: u32::MAX,
            sid: None,
        };
        assert!(ok(ME, &with(unknown)).is_err());
        // NULL DACL: everyone has full access.
        let e = check(ME, None, ME, Kind::File).unwrap_err();
        assert!(e.contains("NULL DACL"), "{e}");
        assert!(check(ME, None, ME, Kind::Dir).is_err());
        assert!(check(ME, None, ME, Kind::Ancestor).is_err());
    }

    #[test]
    fn database_directory_passes_nothing_on() {
        let ok = |dacl: &[Ace]| check(ME, Some(dacl), ME, Kind::Dir);
        assert_eq!(ok(&private()), Ok(()));
        // Others may list it.
        assert_eq!(ok(&with(allow(0, 0x1200a9, USERS))), Ok(()));
        assert_eq!(ok(&with(allow(0x2, 0x1200a9, USERS))), Ok(()));
        // Creator owner on new entries: only trusted accounts create them.
        assert_eq!(ok(&with(allow(0xb, 0x1f01ff, CREATOR_OWNER))), Ok(()));
        // Write-ish rights for anyone else, each on its own.
        for right in [
            FILE_WRITE_DATA,
            FILE_APPEND_DATA,
            FILE_WRITE_EA,
            FILE_DELETE_CHILD,
            FILE_WRITE_ATTRIBUTES,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            MAXIMUM_ALLOWED,
            GENERIC_ALL,
            GENERIC_WRITE,
        ] {
            assert!(ok(&with(allow(0, right, USERS))).is_err(), "{right:#x}");
        }
        // Inherited by new files (SQLite's -wal and -shm), even read only,
        // and even if it doesn't apply to the directory itself. This is
        // the default under C:\ProgramData.
        let e = ok(&with(allow(0x1, 0x120089, USERS))).unwrap_err();
        assert!(e.contains(USERS), "{e}");
        assert!(ok(&with(allow(0x9, 0x120089, USERS))).is_err());
        // Only for future subdirectories: doesn't reach the database.
        assert_eq!(ok(&with(allow(0xa, 0x1f01ff, USERS))), Ok(()));
        assert!(check(USERS, Some(&private()), ME, Kind::Dir).is_err());
    }

    #[test]
    fn ancestors_may_not_let_others_replace_entries() {
        let ok = |dacl: &[Ace]| check(SYSTEM, Some(dacl), ME, Kind::Ancestor);
        assert_eq!(ok(&private()), Ok(()));
        // C:\ProgramData and C:\ let users create entries.
        assert_eq!(
            ok(&with(allow(0x2, FILE_WRITE_DATA | FILE_APPEND_DATA, USERS))),
            Ok(())
        );
        assert_eq!(ok(&with(allow(0, GENERIC_WRITE, USERS))), Ok(()));
        // C:\ grants Authenticated Users "modify" to subfolders only.
        assert_eq!(ok(&with(allow(0xb, 0x1301bf, "S-1-5-11"))), Ok(()));
        for right in [
            FILE_DELETE_CHILD,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            MAXIMUM_ALLOWED,
            GENERIC_ALL,
        ] {
            let e = ok(&with(allow(0, right, USERS))).unwrap_err();
            assert!(e.contains(USERS), "{right:#x}: {e}");
        }
        assert_eq!(ok(&with(allow(0, 0x1301bf, OWNER_RIGHTS))), Ok(()));
        assert_eq!(
            check(TRUSTED_INSTALLER, Some(&private()), ME, Kind::Ancestor),
            Ok(())
        );
        // An owner can rewrite the DACL.
        let e = check(USERS, Some(&private()), ME, Kind::Ancestor).unwrap_err();
        assert!(e.contains("owned by"), "{e}");
    }

    /// The agent's data directory and the files users read there, as the
    /// tray and the browser host check them (B6): others may read, but
    /// not change, nor be passed the right to change.
    #[test]
    fn shared_files_are_read_only_for_others() {
        let ok = |owner: &str, dacl: &[Ace]| check(owner, Some(dacl), SYSTEM, Kind::Shared);
        // What the agent sets: SYSTEM and Administrators only.
        let with = |extra: Ace| {
            vec![
                allow(0x3, 0x1f01ff, SYSTEM),
                allow(0x3, 0x1f01ff, ADMINISTRATORS),
                extra,
            ]
        };
        let read = |flags| allow(flags, 0x1200a9, USERS);
        assert_eq!(ok(SYSTEM, &with(read(0))), Ok(()));
        assert_eq!(ok(ADMINISTRATORS, &with(read(0x3))), Ok(()));
        assert_eq!(ok(TRUSTED_INSTALLER, &with(read(0xb))), Ok(()));
        // Only SYSTEM, Administrators and TrustedInstaller may own it when
        // the reader trusts the service (SYSTEM): not the user reading.
        let e = ok(ME, &with(read(0))).unwrap_err();
        assert!(e.contains("owned by S-1-5-21-1-2-3-1001"), "{e}");
        assert!(ok(USERS, &private()).is_err());
        // Any right to change, here or passed on to new entries.
        for right in [
            FILE_WRITE_DATA,
            FILE_APPEND_DATA,
            FILE_WRITE_EA,
            FILE_DELETE_CHILD,
            FILE_WRITE_ATTRIBUTES,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            MAXIMUM_ALLOWED,
            GENERIC_ALL,
            GENERIC_WRITE,
        ] {
            for flags in [0, 0x1, 0x2, 0x9, 0xb] {
                let e = ok(SYSTEM, &with(allow(flags, right, EVERYONE))).unwrap_err();
                assert!(e.contains(EVERYONE), "{right:#x} {flags:#x}: {e}");
            }
        }
        // Creator owner: only trusted accounts can create entries.
        assert_eq!(
            ok(SYSTEM, &with(allow(0xb, 0x1f01ff, CREATOR_OWNER))),
            Ok(())
        );
        assert!(check(SYSTEM, None, SYSTEM, Kind::Shared).is_err());
        let unknown = Ace {
            allow: true,
            flags: 0,
            mask: u32::MAX,
            sid: None,
        };
        assert!(ok(SYSTEM, &with(unknown)).is_err());
    }
}
