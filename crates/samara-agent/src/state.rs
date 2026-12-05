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
/// The browser management the service last received (only the service
/// reads it).
const MANAGED_FILE: &str = "browser-managed.toml";
/// What the service wrote into the browsers' policy, so turning management
/// off removes only that.
const OURS_FILE: &str = "browser-ours.toml";

/// Platform default data directory (must be writable only by the service).
pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(base).join("Samara")
    } else if cfg!(target_os = "macos") {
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
    pub fn ensure_dir(&self) -> Result<()> {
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
        // TODO(windows, B6 release blocker): create with a SYSTEM/Administrators
        // -only DACL and refuse a pre-existing directory with any other owner
        // or ACL. Default %ProgramData% ACLs let users create subfolders.
        Ok(())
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

    pub fn browser_managed(&self) -> Result<Option<crate::browser::manage::Managed>> {
        read_toml(&self.path(MANAGED_FILE))
    }

    pub fn save_browser_managed(&self, m: &crate::browser::manage::Managed) -> Result<()> {
        write_toml(&self.path(MANAGED_FILE), m)
    }

    pub fn browser_ours(&self) -> Result<Option<crate::browser::manage::Ours>> {
        read_toml(&self.path(OURS_FILE))
    }

    pub fn save_browser_ours(&self, o: &crate::browser::manage::Ours) -> Result<()> {
        write_toml(&self.path(OURS_FILE), o)
    }

    pub fn write_secret(&self, name: &str, contents: &str) -> Result<()> {
        // TODO(windows): restrict ACL to SYSTEM + Administrators.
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
    /// Windows: not yet checked (B6 release blocker: the directory DACL).
    pub fn check_display_source(&self, #[allow(unused)] owner: u32) -> Result<bool> {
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
        #[cfg(not(unix))]
        Ok(self.dir.exists())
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
    #[cfg(not(unix))]
    let f = {
        // TODO(windows, B5/B6): SYSTEM-only ACL for secrets.
        let _ = secret;
        opts.open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?
    };
    finish(f, &tmp, path, bytes)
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
