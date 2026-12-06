// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Cloud-sync folders in users' home directories: what is saved there is
//! uploaded by the sync client (OneDrive, Dropbox, iCloud Drive, Google
//! Drive, Box).
//!
//! - macOS: each provider's folder under `~/Library/CloudStorage` (where
//!   current OneDrive, Dropbox, Google Drive and Box clients keep it),
//!   iCloud Drive (`~/Library/Mobile Documents/com~apple~CloudDocs`), and an
//!   older `~/Dropbox`.
//! - Windows: folders in the home directory named `OneDrive*` (personal
//!   and "OneDrive - Org"), `Dropbox*`, `iCloudDrive` and `Box`.
//!
//! Homes and folders are user-controlled, so links are never followed:
//! a home, or a folder on the way, that is a link is skipped.

use std::path::{Path, PathBuf};

/// The directory holding users' home directories. It isn't the user's
/// to replace, so paths in homes are walked from it.
pub fn homes() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    return Some(PathBuf::from("/Users"));
    #[cfg(windows)]
    {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        return Some(PathBuf::from(format!("{drive}\\Users")));
    }
    #[allow(unreachable_code)]
    None
}

/// Accounts whose home isn't a person's.
const NOT_PEOPLE: &[&str] = &[
    "Shared",
    "Guest",
    "Public",
    "Default",
    "Default User",
    "All Users",
];

/// The cloud-sync folders in the homes under `homes`.
pub fn folders(homes: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = people(homes).iter().flat_map(|h| in_home(h)).collect();
    out.sort();
    out
}

/// The homes under `homes` that are people's: not hidden, not shared,
/// not links.
pub(super) fn people(homes: &Path) -> Vec<PathBuf> {
    dirs_in(homes)
        .into_iter()
        .filter(|home| {
            let name = home
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default();
            !name.starts_with('.') && !NOT_PEOPLE.iter().any(|n| name.eq_ignore_ascii_case(n))
        })
        .collect()
}

#[cfg(not(windows))]
fn in_home(home: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    let library = home.join("Library");
    if is_dir(&library) {
        let storage = library.join("CloudStorage");
        if is_dir(&storage) {
            out.extend(dirs_in(&storage));
        }
        let mobile = library.join("Mobile Documents");
        let icloud = mobile.join("com~apple~CloudDocs");
        if is_dir(&mobile) && is_dir(&icloud) {
            out.push(icloud);
        }
    }
    let dropbox = home.join("Dropbox");
    if is_dir(&dropbox) {
        out.push(dropbox);
    }
    out
}

#[cfg(windows)]
fn in_home(home: &Path) -> Vec<PathBuf> {
    dirs_in(home)
        .into_iter()
        .filter(|d| {
            let n = d
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default();
            n.starts_with("OneDrive")
                || n.starts_with("Dropbox")
                || n.eq_ignore_ascii_case("iCloudDrive")
                || n.eq_ignore_ascii_case("Box")
        })
        .collect()
}

/// Whether `p` is a directory itself, not a link to one (nor, on
/// Windows, a junction).
pub(super) fn is_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
}

/// The directories directly in `p`, links left out.
pub(super) fn dirs_in(p: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(p) else {
        return vec![];
    };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()))
        .map(|e| e.path())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_folders_are_found_in_people_s_homes_without_following_links() {
        let homes = std::env::temp_dir().join(format!("samara-homes-{}", uuid::Uuid::new_v4()));
        let mk = |p: &str| std::fs::create_dir_all(homes.join(p)).unwrap();
        // Hidden directories aren't anyone's home.
        mk(".admin/Dropbox");
        mk(".admin/OneDrive");
        #[cfg(not(windows))]
        let want = {
            mk("alice/Library/CloudStorage/OneDrive-Contoso");
            mk("alice/Library/CloudStorage/GoogleDrive-alice@example.com");
            mk("alice/Library/Mobile Documents/com~apple~CloudDocs");
            mk("alice/Library/Mobile Documents/com~apple~Pages");
            mk("bob/Dropbox");
            mk("bob/Documents");
            mk("Shared/Library/CloudStorage/Dropbox");
            mk("carol");
            vec![
                "alice/Library/CloudStorage/GoogleDrive-alice@example.com",
                "alice/Library/CloudStorage/OneDrive-Contoso",
                "alice/Library/Mobile Documents/com~apple~CloudDocs",
                "bob/Dropbox",
            ]
        };
        #[cfg(windows)]
        let want = {
            mk("alice/OneDrive");
            mk("alice/OneDrive - Contoso");
            mk("alice/Documents");
            mk("bob/Dropbox (Personal)");
            mk("bob/iCloudDrive");
            mk("Public/OneDrive");
            vec![
                "alice/OneDrive",
                "alice/OneDrive - Contoso",
                "bob/Dropbox (Personal)",
                "bob/iCloudDrive",
            ]
        };
        #[cfg(unix)]
        {
            // A link where a home, a library or a sync folder would be is
            // skipped: what it points at is the user's choice.
            let elsewhere = homes.join("elsewhere");
            std::fs::create_dir_all(elsewhere.join("Library/CloudStorage/X")).unwrap();
            std::os::unix::fs::symlink(&elsewhere, homes.join("mallory")).unwrap();
            mk("dave");
            std::os::unix::fs::symlink(elsewhere.join("Library"), homes.join("dave/Library"))
                .unwrap();
            std::os::unix::fs::symlink(&elsewhere, homes.join("carol/Dropbox")).unwrap();
            std::fs::create_dir_all(homes.join("erin/Library/CloudStorage")).unwrap();
            std::os::unix::fs::symlink(&elsewhere, homes.join("erin/Library/CloudStorage/Box"))
                .unwrap();
            mk("elsewhere-not-a-home/.x");
        }
        let got: Vec<PathBuf> = folders(&homes)
            .into_iter()
            .map(|p| p.strip_prefix(&homes).unwrap().to_path_buf())
            .filter(|p| !p.starts_with("elsewhere"))
            .collect();
        let want: Vec<PathBuf> = want.iter().map(PathBuf::from).collect();
        assert_eq!(got, want);
        assert!(folders(&homes.join("missing")).is_empty());
        std::fs::remove_dir_all(&homes).unwrap();
    }
}
