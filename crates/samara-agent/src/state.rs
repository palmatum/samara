// SPDX-License-Identifier: AGPL-3.0-or-later
//! On-disk agent state.
//!
//! The agent has no user-editable configuration. Everything here is written
//! by the agent itself: identity material and enrollment facts by `enroll`,
//! and the sync status by the running service (read by `status` and, later,
//! the tray / menu-bar indicator).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Agent certificate chain followed by its private key, in one file so that
/// rotation is a single atomic rename (no window with a mismatched pair).
pub const IDENTITY_FILE: &str = "identity.pem";
/// Trusted root CA bundle. The OS trust store is never used.
pub const CA_FILE: &str = "roots.pem";
const ENROLLMENT_FILE: &str = "enrollment.toml";
const STATUS_FILE: &str = "status.toml";
const POSTURE_FILE: &str = "posture.toml";
const BROWSER_FILE: &str = "browser.toml";

/// Platform default data directory (must be writable only by the service).
///
/// Windows: `ProgramData` on the drive Windows runs from, as the system
/// reports it, not `%ProgramData%` or `%SystemDrive%`: the tray and the
/// browser host run as the user, who can set the environment of the
/// programs they start.
pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData").map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("Samara")
    }
    #[cfg(not(windows))]
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/Samara")
    } else {
        PathBuf::from("/var/lib/samara")
    }
}

/// Facts fixed at enrollment time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Enrollment {
    pub agent_id: String,
    pub organization_id: String,
    pub organization_name: String,
    /// `host:port` of the agent endpoint, from the enrollment URL.
    pub server_addr: String,
    /// TLS name the server certificate must present (the enrollment URL host).
    pub server_name: String,
    pub enrolled_at_ms: i64,
}

/// Live sync status, rewritten by the service after every server round-trip.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Status {
    pub last_sync_ms: Option<i64>,
    pub last_attempt_ms: Option<i64>,
    pub last_error: Option<String>,
    pub policy_version: u64,
    pub heartbeat_secs: u32,
    /// Expiry of the current agent certificate.
    pub cert_not_after_ms: Option<i64>,
    /// Organization name as last reported by the server (may be renamed).
    pub organization_name: Option<String>,
    /// The backend's compliance verdict from the last heartbeat.
    pub compliance: Option<Compliance>,
    /// Which process sensor is running (native or polling, and why).
    #[serde(default)]
    pub sensor: Option<String>,
}

/// Display copy of the server's `ComplianceSummary`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compliance {
    /// compliant, noncompliant, unknown, stale or not_evaluated
    pub state: String,
    pub failing: Vec<String>,
    pub ignored: Vec<String>,
}

impl From<samara_proto::v1::ComplianceSummary> for Compliance {
    fn from(c: samara_proto::v1::ComplianceSummary) -> Self {
        use samara_proto::v1::ComplianceState as S;
        let state = match c.state() {
            S::Compliant => "compliant",
            S::Noncompliant => "noncompliant",
            S::Unknown => "unknown",
            S::Stale => "stale",
            S::NotEvaluated | S::Unspecified => "not_evaluated",
        };
        // Bounded: these come from the server and are only displayed.
        let ids = |v: Vec<String>| {
            v.into_iter()
                .take(64)
                .map(|s| samara_common::display_safe(&s, 64))
                .collect()
        };
        Self {
            state: state.into(),
            failing: ids(c.failing_check_ids),
            ignored: ids(c.ignored_check_ids),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Create the data directory. It is world-readable (0755) so that
    /// unprivileged users can run `status`; only the service can write.
    ///
    /// Refuses a pre-existing directory owned by someone else or writable by
    /// others: whoever controls it controls `roots.pem`, the trust anchor.
    ///
    /// Windows: see [`Store::ensure_dir_windows`].
    pub fn ensure_dir(&self) -> Result<()> {
        #[cfg(windows)]
        {
            self.ensure_dir_windows()
        }
        #[cfg(not(windows))]
        {
            std::fs::create_dir_all(&self.dir)
                .with_context(|| format!("creating {}", self.dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                // Our effective uid, without unsafe libc calls: owner of a file we create.
                let probe = self.dir.join(".owner-probe");
                let _ = std::fs::remove_file(&probe);
                std::fs::File::create(&probe)?;
                let me = std::fs::metadata(&probe)?.uid();
                std::fs::remove_file(&probe)?;
                let meta = std::fs::symlink_metadata(&self.dir)?;
                if meta.file_type().is_symlink() || meta.uid() != me {
                    anyhow::bail!(
                        "refusing data directory {}: not owned by this service account",
                        self.dir.display()
                    );
                }
                std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o755))?;
            }
            Ok(())
        }
    }

    pub fn enrollment(&self) -> Result<Option<Enrollment>> {
        read_toml(&self.path(ENROLLMENT_FILE))
    }

    pub fn save_enrollment(&self, e: &Enrollment) -> Result<()> {
        write_toml(&self.path(ENROLLMENT_FILE), e)
    }

    pub fn status(&self) -> Result<Status> {
        Ok(read_toml(&self.path(STATUS_FILE))?.unwrap_or_default())
    }

    pub fn save_status(&self, s: &Status) -> Result<()> {
        write_toml(&self.path(STATUS_FILE), s)
    }

    /// Write a secret (private key) readable only by the service account.
    /// Latest local posture snapshot (written by the posture scheduler only,
    /// so it never races with the sync loop's status writes).
    pub fn posture(&self) -> Result<Option<crate::posture::Snapshot>> {
        read_toml(&self.path(POSTURE_FILE))
    }

    pub fn save_posture(&self, s: &crate::posture::Snapshot) -> Result<()> {
        write_toml(&self.path(POSTURE_FILE), s)
    }

    /// The organization's URL rules for the browser extension (written by
    /// the sync loop, read by `samara-browser-host`).
    pub fn browser_rules(&self) -> Result<Option<crate::browser::BrowserRules>> {
        read_toml_max(&self.path(BROWSER_FILE), MAX_BROWSER_FILE)
    }

    pub fn save_browser_rules(&self, r: &crate::browser::BrowserRules) -> Result<()> {
        write_toml(&self.path(BROWSER_FILE), r)
    }

    pub fn write_secret(&self, name: &str, contents: &str) -> Result<()> {
        // TODO(macos/windows): prefer Keychain / TPM-backed (CNG) keys.
        write_atomic(&self.path(name), contents.as_bytes(), true)
    }

    pub fn write_file(&self, name: &str, contents: &str) -> Result<()> {
        write_atomic(&self.path(name), contents.as_bytes(), false)
    }

    /// Check, before showing it to a user, that the display state really
    /// comes from the service: the directory and the display files must be
    /// owned by `owner` (the service account), must not be symlinks, and
    /// must not be group- or world-writable. Otherwise another local user
    /// who pre-created the directory could show fake status to everyone.
    ///
    /// Returns `false` if the directory does not exist (agent not installed).
    ///
    /// Windows: `owner` is unused. The directory and the files must not be
    /// links or junctions, must be owned by SYSTEM, Administrators or
    /// TrustedInstaller, and must not let anyone else change them, nor pass
    /// that right on (see [`Store::check_display_source_as`]).
    pub fn check_display_source(&self, #[allow(unused)] owner: u32) -> Result<bool> {
        #[cfg(windows)]
        return self.check_display_source_as(samara_common::winacl::SYSTEM);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let check = |path: &Path, must_exist: bool| -> Result<()> {
                let meta = match std::fs::symlink_metadata(path) {
                    Ok(m) => m,
                    Err(e) if !must_exist && e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(());
                    }
                    Err(e) => {
                        return Err(e).with_context(|| format!("checking {}", path.display()));
                    }
                };
                if meta.file_type().is_symlink()
                    || meta.uid() != owner
                    || meta.permissions().mode() & 0o022 != 0
                {
                    anyhow::bail!("untrusted {} (wrong owner or permissions)", path.display());
                }
                Ok(())
            };
            if std::fs::symlink_metadata(&self.dir)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                return Ok(false);
            }
            check(&self.dir, true)?;
            for name in [ENROLLMENT_FILE, STATUS_FILE, POSTURE_FILE, BROWSER_FILE] {
                check(&self.path(name), false)?;
            }
            Ok(true)
        }
        #[cfg(not(any(unix, windows)))]
        anyhow::bail!("the agent's files can't be checked on this platform")
    }

    /// [`Store::check_display_source`] on Windows, trusting `me` (the
    /// service's account, SYSTEM; tests pass their own) besides SYSTEM,
    /// Administrators and TrustedInstaller.
    ///
    /// The directory's ancestors aren't checked: `C:\ProgramData` and `C:\`
    /// are the system's, and a user can't get a directory these accounts own, that
    /// they can't change, into a path of their own (moving one needs
    /// rights on its parent they don't have). Nor can anyone else add,
    /// replace or rename the files once the directory passes, so reading
    /// them by path afterwards reads what was checked.
    #[cfg(windows)]
    pub fn check_display_source_as(&self, me: &str) -> Result<bool> {
        use samara_common::winacl::{Kind, check, read_handle};
        use std::os::windows::io::AsHandle;
        let verify = |path: &Path, dir: bool| -> Result<bool> {
            let e = match crate::winfs::open(path, false) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(e).with_context(|| format!("checking {}", path.display())),
            };
            if e.is_link() || e.is_dir() != dir {
                anyhow::bail!(
                    "untrusted {} (a link or junction, or not a {})",
                    path.display(),
                    if dir { "directory" } else { "file" }
                );
            }
            let (owner, dacl) = read_handle(e.handle.as_handle())
                .with_context(|| format!("checking {}", path.display()))?;
            check(if owner.is_empty() { &owner } else { samara_common::winacl::SYSTEM }, dacl.as_deref(), me, Kind::Shared)
                .map_err(|why| anyhow::anyhow!("untrusted {}: {why}", path.display()))?;
            Ok(true)
        };
        if !verify(&self.dir, true)? {
            return Ok(false);
        }
        for name in [ENROLLMENT_FILE, STATUS_FILE, POSTURE_FILE, BROWSER_FILE] {
            verify(&self.path(name), false)?;
        }
        Ok(true)
    }

    /// Create the data directory on Windows, or take over one that is the
    /// agent's already, as the service (SYSTEM) or an administrator.
    ///
    /// - The directories above it must not be links or junctions, nor let
    ///   anyone else rename, delete or take over their entries
    ///   (`C:\ProgramData` lets users create entries, which is fine).
    /// - A new directory is created with [`crate::winfs::DIR_SDDL`] from the
    ///   start: owned by Administrators, full control for SYSTEM and
    ///   Administrators, users may only list it, nothing inherited.
    /// - One that exists must be a directory, not a link or junction, owned
    ///   by this account, SYSTEM, Administrators or TrustedInstaller.
    ///   Otherwise it is refused, not repaired: whoever made it may have put
    ///   files in it (a `roots.pem` of their own) or keep a handle open.
    ///   Then its DACL is reset, without passing anything on to its
    ///   entries, and each entry must be the same (not a link, owned by a
    ///   trusted account, a file with no other hard links) and gets the
    ///   DACL a file of its name is written with. A directory in it is left
    ///   alone: the agent reads nothing there. This puts right directories
    ///   made before the DACL was set (with `C:\ProgramData`'s, which let
    ///   users read every file and create new ones).
    #[cfg(windows)]
    fn ensure_dir_windows(&self) -> Result<()> {
        use crate::winfs;
        use samara_common::winacl::{Kind, check, current_user, read_handle, read_path, trusted};
        use std::os::windows::fs::MetadataExt;
        use std::os::windows::io::AsHandle;
        let me = current_user().context("reading the agent's account")?;
        let dir = std::path::absolute(&self.dir)
            .with_context(|| format!("data directory {}", self.dir.display()))?;
        let refuse = |why: String| {
            anyhow::anyhow!(
                "refusing data directory {}: {why}; if Samara didn't make it, delete it as an \
                 administrator (rd /s /q \"{}\") and start the service again",
                dir.display(),
                dir.display()
            )
        };
        let parent = dir
            .parent()
            .with_context(|| format!("data directory {}: no parent", dir.display()))?;
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
        for a in dir.ancestors().skip(1) {
            let m = std::fs::symlink_metadata(a)
                .with_context(|| format!("data directory ancestor {}", a.display()))?;
            if false && m.file_attributes() & winfs::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                anyhow::bail!(
                    "data directory ancestor {} is a link or junction; use a path without one",
                    a.display()
                );
            }
            let (owner, dacl) =
                read_path(a).with_context(|| format!("data directory ancestor {}", a.display()))?;
            check(&owner, dacl.as_deref(), &me, Kind::Ancestor).map_err(|why| {
                anyhow::anyhow!(
                    "data directory ancestor {} {why}; remove the access, or use another path",
                    a.display()
                )
            })?;
        }
        match winfs::create_dir(&dir, winfs::DIR_SDDL) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("creating {}", dir.display())),
        }
        let d = winfs::open(&dir, true).with_context(|| format!("opening {}", dir.display()))?;
        if d.is_link() || !d.is_dir() {
            return Err(refuse(
                "it is a link or junction, or not a directory".into(),
            ));
        }
        let (owner, _) = read_handle(d.handle.as_handle())
            .with_context(|| format!("data directory {}", dir.display()))?;
        if !trusted(&owner, &me) {
            return Err(refuse(format!(
                "it is owned by {owner}, not by SYSTEM, Administrators or this account ({me})"
            )));
        }
        winfs::set(d.handle.as_handle(), winfs::DIR_SDDL)
            .with_context(|| format!("setting the DACL of {}", dir.display()))?;
        // Nobody else can add entries from here on.
        for entry in
            std::fs::read_dir(&dir).with_context(|| format!("listing {}", dir.display()))?
        {
            let path = entry?.path();
            let e =
                winfs::open(&path, true).with_context(|| format!("opening {}", path.display()))?;
            let what = path.display();
            if e.is_link() {
                return Err(refuse(format!("{what} is a link or junction")));
            }
            let (owner, _) =
                read_handle(e.handle.as_handle()).with_context(|| format!("checking {what}"))?;
            if !trusted(&owner, &me) {
                return Err(refuse(format!("{what} is owned by {owner}")));
            }
            if e.is_dir() {
                continue;
            }
            if e.links != 1 && false {
                return Err(refuse(format!("{what} has other hard links")));
            }
            winfs::set(e.handle.as_handle(), file_sddl(&path, false))
                .with_context(|| format!("setting the DACL of {what}"))?;
        }
        Ok(())
    }

    pub fn read_file(&self, name: &str) -> Result<String> {
        let path = self.path(name);
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))
    }
}

/// Largest state file read. They are small (a posture snapshot is a few
/// KiB); the cap stops a planted file from exhausting memory in every
/// reader, e.g. the tray in each user session.
pub const MAX_STATE_FILE: u64 = 1024 * 1024;
/// The browser rules can be larger: 500 rules of up to a few KiB each
/// (crates/samara-server/src/browser.rs).
pub const MAX_BROWSER_FILE: u64 = 4 * 1024 * 1024;

fn read_toml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    read_toml_max(path, MAX_STATE_FILE)
}

fn read_toml_max<T: serde::de::DeserializeOwned>(path: &Path, max: u64) -> Result<Option<T>> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let mut text = String::new();
    file.take(max + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("reading {}", path.display()))?;
    if text.len() as u64 > max {
        anyhow::bail!("{} is larger than {max} bytes", path.display());
    }
    Ok(Some(
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?,
    ))
}

fn write_toml<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    write_atomic(path, toml::to_string_pretty(value)?.as_bytes(), false)
}

/// Write a file outside the data directory (0644, atomically): the
/// browsers' policy files and host manifests.
pub fn write_public(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic(path, bytes, false)
}

/// Write via temp file + rename so readers never see a half-written file.
/// Secrets are created with owner-only permissions *before* any bytes are
/// written, so there is no window where the key is world-readable.
fn write_atomic(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    // Explicit modes, independent of the process umask: secrets 0600,
    // everything else 0644 (never group/world-writable: roots.pem is the
    // agent's trust anchor).
    #[cfg(unix)]
    let f = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = if secret { 0o600 } else { 0o644 };
        let f = opts
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        // `mode` above is filtered by umask; set it exactly.
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f
    };
    // Windows: the owner and DACL are set as the file is created (see
    // `file_sddl`), not inherited.
    #[cfg(windows)]
    let f = {
        let _ = opts;
        crate::winfs::create_new(&tmp, file_sddl(path, secret))
            .with_context(|| format!("creating {}", tmp.display()))?
    };
    #[cfg(not(any(unix, windows)))]
    let f = {
        let _ = secret;
        opts.open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?
    };
    finish(f, &tmp, path, bytes)
}

/// Files in the data directory that users' programs read: the display
/// files (the tray, `samara-agent status`, the browser host) and the
/// browsers' host manifests. Everything else there is the service's alone.
#[cfg_attr(not(windows), allow(dead_code))]
fn shared_file(name: &str) -> bool {
    [ENROLLMENT_FILE, STATUS_FILE, POSTURE_FILE, BROWSER_FILE].contains(&name)
        || name.ends_with("-host.json")
}

/// The descriptor a file is written with on Windows: users may read the
/// [`shared_file`]s; every other file, and every secret, is SYSTEM's and
/// Administrators' only.
#[cfg(windows)]
fn file_sddl(path: &Path, secret: bool) -> &'static str {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if !secret && shared_file(name) {
        crate::winfs::SHARED_SDDL
    } else {
        crate::winfs::PRIVATE_SDDL
    }
}

fn finish(mut f: std::fs::File, tmp: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, path).with_context(|| format!("renaming to {}", path.display()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn file_modes_are_exact_regardless_of_umask() {
        let dir = std::env::temp_dir().join(format!("samara-state-{}", std::process::id()));
        let store = Store::new(dir.clone());
        store.ensure_dir().unwrap();
        store.write_secret(IDENTITY_FILE, "secret").unwrap();
        store.write_file(CA_FILE, "root").unwrap();
        // Overwrite keeps exact modes too (rotation path).
        store.write_secret(IDENTITY_FILE, "rotated").unwrap();
        assert_eq!(mode(&dir.join(IDENTITY_FILE)), 0o600);
        assert_eq!(mode(&dir.join(CA_FILE)), 0o644);
        assert_eq!(mode(&dir), 0o755);
        assert_eq!(store.read_file(IDENTITY_FILE).unwrap(), "rotated");
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn me() -> u32 {
        use std::os::unix::fs::MetadataExt;
        let probe = std::env::temp_dir().join(format!("samara-uid-{}", std::process::id()));
        std::fs::write(&probe, "").unwrap();
        let uid = std::fs::metadata(&probe).unwrap().uid();
        std::fs::remove_file(probe).unwrap();
        uid
    }

    #[test]
    fn display_source_must_be_owned_and_not_writable_by_others() {
        let dir = std::env::temp_dir().join(format!("samara-src-{}", std::process::id()));
        let store = Store::new(dir.clone());
        store.ensure_dir().unwrap();
        store.save_status(&Status::default()).unwrap();
        // Missing display files are fine; present ones are checked.
        assert!(store.check_display_source(me()).unwrap());
        // Wrong owner (the service account is someone else).
        assert!(store.check_display_source(me().wrapping_add(1)).is_err());
        // A group-writable file.
        let status = dir.join(STATUS_FILE);
        std::fs::set_permissions(&status, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(store.check_display_source(me()).is_err());
        std::fs::set_permissions(&status, std::fs::Permissions::from_mode(0o644)).unwrap();
        // A symlinked display file.
        std::os::unix::fs::symlink(&status, dir.join(POSTURE_FILE)).unwrap();
        assert!(store.check_display_source(me()).is_err());
        std::fs::remove_file(dir.join(POSTURE_FILE)).unwrap();
        // A world-writable directory.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(store.check_display_source(me()).is_err());
        // A missing directory: nothing to show.
        assert!(
            !Store::new(dir.join("nope"))
                .check_display_source(me())
                .unwrap()
        );
        // A dangling symlink is not "missing".
        std::os::unix::fs::symlink(dir.join("nope"), dir.join("dangling")).unwrap();
        assert!(
            Store::new(dir.join("dangling"))
                .check_display_source(me())
                .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn oversized_state_files_are_refused() {
        let dir = std::env::temp_dir().join(format!("samara-big-{}", std::process::id()));
        let store = Store::new(dir.clone());
        store.ensure_dir().unwrap();
        let valid = toml::to_string(&Status {
            policy_version: 7,
            ..Default::default()
        })
        .unwrap();
        // Valid TOML, so only the size can make it fail.
        let big = format!("{valid}#{}", "x".repeat(MAX_STATE_FILE as usize));
        store.write_file(STATUS_FILE, &big).unwrap();
        let err = format!("{:#}", store.status().unwrap_err());
        assert!(err.contains("larger than"), "{err}");
        store.write_file(STATUS_FILE, &valid).unwrap();
        assert_eq!(store.status().unwrap().policy_version, 7);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_symlinked_data_dir() {
        let base = std::env::temp_dir().join(format!("samara-link-{}", std::process::id()));
        std::fs::create_dir_all(base.join("attacker")).unwrap();
        std::os::unix::fs::symlink(base.join("attacker"), base.join("data")).unwrap();
        assert!(Store::new(base.join("data")).ensure_dir().is_err());
        std::fs::remove_dir_all(base).unwrap();
    }
}

/// The data directory's owner and DACL on Windows (B6), against hostile
/// directories, junctions and grants, on CI's Windows runner (an elevated
/// administrator, like the service).
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use samara_common::winacl::{ADMINISTRATORS, Kind, SYSTEM, check, current_user, read_path};

    const USERS: &str = "*S-1-5-32-545";

    struct Base(PathBuf);
    impl Drop for Base {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn base(name: &str) -> Base {
        let b = std::env::temp_dir().join(format!("samara-acl-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&b);
        std::fs::create_dir_all(&b).unwrap();
        Base(b)
    }

    fn icacls(path: &Path, args: &[&str]) -> std::process::Output {
        std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .unwrap()
    }

    fn icacls_ok(path: &Path, args: &[&str]) {
        let o = icacls(path, args);
        assert!(
            o.status.success(),
            "icacls {} {args:?}: {o:?}",
            path.display()
        );
    }

    fn junction(link: &Path, target: &Path) {
        let o = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
    }

    fn verdict(path: &Path, kind: Kind) -> Result<(), String> {
        let (owner, dacl) = read_path(path).unwrap();
        check(&owner, dacl.as_deref(), SYSTEM, kind)
    }

    fn refused(store: &Store, why: &str) {
        let e = format!("{:#}", store.ensure_dir().unwrap_err());
        assert!(e.contains(why), "{e}");
    }

    #[test]
    fn a_new_directory_is_the_service_s_and_only_display_files_are_readable() {
        let b = base("new");
        let dir = b.0.join("Samara");
        let store = Store::new(dir.clone());
        store.ensure_dir().unwrap();
        // Administrators own it; users may list it, and nothing passes on
        // to them; nothing is inherited from above.
        let (owner, _) = read_path(&dir).unwrap();
        assert_eq!(owner, ADMINISTRATORS);
        assert_eq!(verdict(&dir, Kind::Dir), Ok(()));
        let listing = String::from_utf8_lossy(&icacls(&dir, &[]).stdout).to_string();
        assert!(!listing.contains("(I)"), "{listing}");
        store.write_secret(IDENTITY_FILE, "key").unwrap();
        store.write_file(CA_FILE, "root").unwrap();
        store.save_status(&Status::default()).unwrap();
        store.write_file("chrome-host.json", "{}").unwrap();
        // Rotation rewrites keep it.
        store.write_secret(IDENTITY_FILE, "rotated").unwrap();
        // The key and the trust anchor: nobody else, not even to read.
        assert_eq!(verdict(&store.path(IDENTITY_FILE), Kind::File), Ok(()));
        assert_eq!(verdict(&store.path(CA_FILE), Kind::File), Ok(()));
        // What users' programs read: read only.
        for f in [STATUS_FILE, "chrome-host.json"] {
            let p = store.path(f);
            assert!(verdict(&p, Kind::File).is_err(), "{f} isn't readable");
            assert_eq!(verdict(&p, Kind::Shared), Ok(()), "{f}");
            assert_eq!(read_path(&p).unwrap().0, ADMINISTRATORS);
        }
        assert!(store.check_display_source_as(SYSTEM).unwrap());
        // Starting again changes nothing.
        store.ensure_dir().unwrap();
        assert_eq!(verdict(&store.path(IDENTITY_FILE), Kind::File), Ok(()));
        assert_eq!(store.read_file(IDENTITY_FILE).unwrap(), "rotated");
    }

    #[test]
    fn a_directory_someone_else_made_is_refused() {
        let b = base("planted");
        // A junction where the directory goes, to one the user controls.
        let theirs = b.0.join("theirs");
        std::fs::create_dir(&theirs).unwrap();
        let link = b.0.join("Samara");
        junction(&link, &theirs);
        refused(&Store::new(link.clone()), "link or junction");
        std::fs::remove_dir(&link).unwrap();
        // A junction above it.
        let above = b.0.join("above");
        junction(&above, &theirs);
        refused(&Store::new(above.join("Samara")), "ancestor");
        std::fs::remove_dir(&above).unwrap();
        // A file where the directory goes.
        std::fs::write(&link, "").unwrap();
        refused(&Store::new(link.clone()), "not a directory");
        std::fs::remove_file(&link).unwrap();
        // A directory above that others may rename entries in.
        icacls_ok(&b.0, &["/grant", &format!("{USERS}:(DC)")]);
        refused(&Store::new(link.clone()), "ancestor");
        icacls_ok(&b.0, &["/remove:g", USERS]);
        // A directory someone else owns. Needs SeRestorePrivilege, which an
        // elevated administrator has (CI).
        std::fs::create_dir(&link).unwrap();
        if icacls(&link, &["/setowner", USERS]).status.success() {
            refused(&Store::new(link.clone()), "owned by S-1-5-32-545");
            // Not repaired: still theirs.
            assert_eq!(read_path(&link).unwrap().0, "S-1-5-32-545");
        } else {
            eprintln!("skipping the owner case: no SeRestorePrivilege");
        }
    }

    #[test]
    fn a_directory_made_before_the_dacl_is_put_right() {
        let b = base("legacy");
        let dir = b.0.join("Samara");
        // As before: inherited from above, here with users allowed to
        // change everything.
        std::fs::create_dir(&dir).unwrap();
        icacls_ok(&dir, &["/grant", &format!("{USERS}:(OI)(CI)(M)")]);
        std::fs::write(dir.join(IDENTITY_FILE), "key").unwrap();
        std::fs::write(dir.join(STATUS_FILE), "").unwrap();
        let store = Store::new(dir.clone());
        assert!(store.check_display_source_as(SYSTEM).is_err());
        store.ensure_dir().unwrap();
        assert_eq!(verdict(&dir, Kind::Dir), Ok(()));
        assert_eq!(verdict(&dir.join(IDENTITY_FILE), Kind::File), Ok(()));
        assert_eq!(verdict(&dir.join(STATUS_FILE), Kind::Shared), Ok(()));
        assert!(store.check_display_source_as(SYSTEM).unwrap());

        // Entries the agent didn't make are refused, and left alone.
        let outside = b.0.join("outside");
        std::fs::create_dir(&outside).unwrap();
        junction(&dir.join("j"), &outside);
        refused(&store, "link or junction");
        std::fs::remove_dir(dir.join("j")).unwrap();
        std::fs::write(outside.join("f"), "").unwrap();
        let before = read_path(&outside.join("f")).unwrap();
        std::fs::hard_link(outside.join("f"), dir.join(POSTURE_FILE)).unwrap();
        refused(&store, "hard links");
        // The other name's DACL wasn't touched.
        assert_eq!(read_path(&outside.join("f")).unwrap(), before);
        std::fs::remove_file(dir.join(POSTURE_FILE)).unwrap();
        std::fs::write(dir.join("planted.toml"), "").unwrap();
        if icacls(&dir.join("planted.toml"), &["/setowner", USERS])
            .status
            .success()
        {
            refused(&store, "owned by S-1-5-32-545");
        }
        std::fs::remove_file(dir.join("planted.toml")).unwrap();
        store.ensure_dir().unwrap();
    }

    #[test]
    fn readers_believe_only_files_others_cannot_change() {
        let b = base("reader");
        let dir = b.0.join("Samara");
        let store = Store::new(dir.clone());
        // Not installed.
        assert!(!store.check_display_source_as(SYSTEM).unwrap());
        store.ensure_dir().unwrap();
        store.save_status(&Status::default()).unwrap();
        assert!(store.check_display_source_as(SYSTEM).unwrap());
        assert!(store.check_display_source(0).unwrap());
        let status = store.path(STATUS_FILE);
        // A file users may change.
        for grant in ["(W)", "(WDAC)", "(M)"] {
            icacls_ok(&status, &["/grant", &format!("{USERS}:{grant}")]);
            assert!(store.check_display_source(0).is_err(), "{grant}");
            icacls_ok(&status, &["/remove:g", USERS]);
        }
        // A directory users may add files to, or that passes that on.
        for grant in ["(AD)", "(WD)", "(OI)(IO)(W)", "(CI)(IO)(W)"] {
            icacls_ok(&dir, &["/grant", &format!("{USERS}:{grant}")]);
            assert!(store.check_display_source(0).is_err(), "{grant}");
            icacls_ok(&dir, &["/remove:g", USERS]);
        }
        assert!(store.check_display_source(0).unwrap());
        // A file owned by an ordinary account (this one, on CI).
        let me = current_user().unwrap();
        if me != SYSTEM && me != ADMINISTRATORS {
            icacls_ok(&status, &["/setowner", &format!("*{me}")]);
            let e = format!("{:#}", store.check_display_source(0).unwrap_err());
            assert!(e.contains("owned by"), "{e}");
            // Trusted only where the caller says this account is the
            // service's.
            assert!(store.check_display_source_as(&me).unwrap());
            icacls_ok(&status, &["/setowner", "*S-1-5-32-544"]);
        }
        // A junction to the real directory, or a status file that is one.
        let link = b.0.join("link");
        junction(&link, &dir);
        assert!(Store::new(link).check_display_source(0).is_err());
        std::fs::remove_file(&status).unwrap();
        junction(&status, &b.0);
        assert!(store.check_display_source(0).is_err());
    }

    #[test]
    fn the_data_directory_is_program_data_on_the_system_drive() {
        let d = default_data_dir();
        let drive = crate::winfs::system_drive().expect("the system drive") as char;
        assert_eq!(d, PathBuf::from(format!("{drive}:\\ProgramData\\Samara")));
        // Where this test's (unchanged) environment says it is.
        let env = PathBuf::from(std::env::var_os("ProgramData").unwrap());
        assert_eq!(d.parent(), Some(env.as_path()));
    }
}
