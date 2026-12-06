// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Sent mail, as the email channel: what mail clients keep of the
//! messages a person sends, as files in their home.
//!
//! - Apple Mail (macOS): each account's sent mailbox,
//!   `~/Library/Mail/V<n>/<account>/<Sent>.mbox` (or nested in another, as
//!   Gmail's `[Gmail].mbox/Sent Mail.mbox`), holds one `.emlx` file per
//!   message, and attachments kept apart from their message under
//!   `Attachments`. A message is written once: each is scanned once.
//! - Thunderbird (macOS and Windows): each account's folder in a profile's
//!   `Mail` or `ImapMail` holds its sent folder as a mailbox file
//!   (messages appended to it) or, in a maildir profile, one file per
//!   message under `<Sent>/cur`. Only what is appended to a mailbox is
//!   scanned; when it is first seen, its last message.
//!
//! Sent folders are found by their names (`Sent`, `Sent Messages`, `Sent
//! Items`, `Sent Mail`), in any case: a folder renamed or named in another
//! language isn't. Homes and the folders in them are the user's, so links
//! are never followed (see [`super::cloud`]), and files are opened from
//! the homes' directory, as cloud-sync files are.
//!
//! A copy kept is evidence of a message sent, not proof (the user can
//! write those files, and can send without keeping one): visibility, not
//! enforcement. Outlook keeps mail in a store of its own, and webmail on
//! the server: neither is seen here.

// Sent folders are only looked for on macOS and Windows.
#![cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]

use std::path::{Component, Path, PathBuf};

use super::cloud::{dirs_in, is_dir};

/// Which mail client a watched folder is, and so which files in it are
/// messages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mail {
    /// Not a mail folder.
    #[default]
    None,
    /// An Apple Mail sent mailbox (`<Sent>.mbox`).
    Apple,
    /// A Thunderbird account's folder.
    Thunderbird,
}

/// How a message file is scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message {
    /// A file holding one message (or one attachment), written once:
    /// scanned once.
    Whole,
    /// A mailbox, messages appended to it: what was appended is scanned.
    Appended,
}

/// Names of sent folders, in any case.
const SENT: &[&str] = &["Sent", "Sent Messages", "Sent Items", "Sent Mail"];

fn is_sent(name: &str) -> bool {
    SENT.iter().any(|s| name.eq_ignore_ascii_case(s))
}

// Apple Mail is only looked for on macOS.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn name_of(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// How deep mailboxes nest inside each other, at most, when looking for
/// sent ones.
const MAX_DEPTH: usize = 3;

/// The sent folders in the homes under `homes`, and whose they are.
pub fn folders(homes: &Path) -> Vec<(PathBuf, Mail)> {
    let mut out = vec![];
    for home in super::cloud::people(homes) {
        #[cfg(target_os = "macos")]
        {
            out.extend(apple(&home).into_iter().map(|p| (p, Mail::Apple)));
            let profiles = home.join("Library").join("Thunderbird").join("Profiles");
            out.extend(
                thunderbird(&home, &profiles)
                    .into_iter()
                    .map(|p| (p, Mail::Thunderbird)),
            );
        }
        #[cfg(windows)]
        {
            let profiles = home
                .join("AppData")
                .join("Roaming")
                .join("Thunderbird")
                .join("Profiles");
            out.extend(
                thunderbird(&home, &profiles)
                    .into_iter()
                    .map(|p| (p, Mail::Thunderbird)),
            );
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        let _ = home;
    }
    out.sort();
    out
}

/// Whether every directory from `home` down to `dir` is one, not a link.
fn plain_path(home: &Path, dir: &Path) -> bool {
    let Ok(rel) = dir.strip_prefix(home) else {
        return false;
    };
    let mut at = home.to_path_buf();
    for c in rel.components() {
        let Component::Normal(n) = c else {
            return false;
        };
        at.push(n);
        if !is_dir(&at) {
            return false;
        }
    }
    true
}

/// Apple Mail's sent mailboxes in `home`.
// Apple Mail is only looked for on macOS.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(super) fn apple(home: &Path) -> Vec<PathBuf> {
    let mail = home.join("Library").join("Mail");
    if !plain_path(home, &mail) {
        return vec![];
    }
    let mut out = vec![];
    for version in dirs_in(&mail) {
        let v = name_of(&version);
        let numbered = v
            .strip_prefix('V')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()));
        if !numbered {
            continue;
        }
        for account in dirs_in(&version) {
            if name_of(&account) == "MailData" {
                continue;
            }
            sent_mailboxes(&account, 0, &mut out);
        }
    }
    out
}

/// The sent mailboxes (`<Sent>.mbox`) in `dir`, and in the mailboxes in
/// it, to [`MAX_DEPTH`].
// Apple Mail is only looked for on macOS.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn sent_mailboxes(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    for d in dirs_in(dir) {
        let name = name_of(&d);
        let Some(mailbox) = name.strip_suffix(".mbox") else {
            continue;
        };
        if is_sent(mailbox) {
            out.push(d);
        } else if depth + 1 < MAX_DEPTH {
            sent_mailboxes(&d, depth + 1, out);
        }
    }
}

/// The Thunderbird accounts in the profiles at `profiles` (in `home`) that
/// have a sent folder.
pub(super) fn thunderbird(home: &Path, profiles: &Path) -> Vec<PathBuf> {
    if !plain_path(home, profiles) {
        return vec![];
    }
    let mut out = vec![];
    for profile in dirs_in(profiles) {
        for kind in ["Mail", "ImapMail"] {
            let accounts = profile.join(kind);
            if !is_dir(&accounts) {
                continue;
            }
            for account in dirs_in(&accounts) {
                if has_sent(&account, 0) {
                    out.push(account);
                }
            }
        }
    }
    out
}

/// Whether a Thunderbird folder holds a sent folder (a mailbox file, or a
/// maildir), in it or in the subfolders (`<name>.sbd`) in it.
fn has_sent(dir: &Path, depth: usize) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut subfolders = vec![];
    for e in entries.flatten() {
        let Ok(t) = e.file_type() else { continue };
        if t.is_symlink() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        if is_sent(&name) {
            return true;
        }
        if t.is_dir() && name.ends_with(".sbd") {
            subfolders.push(e.path());
        }
    }
    depth + 1 < MAX_DEPTH && subfolders.iter().any(|d| has_sent(d, depth + 1))
}

/// For a file written in a mail folder at `root`, whether it is a message
/// to scan, and how.
pub fn message(root: &Path, mail: Mail, path: &Path) -> Option<Message> {
    let rel = path.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Option<_>>()?;
    let (last, dirs) = parts.split_last()?;
    match mail {
        Mail::None => None,
        Mail::Apple => {
            let emlx = last.to_ascii_lowercase().ends_with(".emlx");
            let attachment = dirs.iter().any(|d| d == "Attachments");
            (emlx || attachment).then_some(Message::Whole)
        }
        Mail::Thunderbird => {
            let sbd = |ds: &[String]| ds.iter().all(|d| d.ends_with(".sbd"));
            if is_sent(last) && sbd(dirs) {
                return Some(Message::Appended);
            }
            // A maildir: <Sent>/cur/<message> (or new).
            match dirs {
                [outer @ .., folder, sub]
                    if is_sent(folder)
                        && (sub == "cur" || sub == "new")
                        && sbd(outer)
                        && !last.starts_with('.') =>
                {
                    Some(Message::Whole)
                }
                _ => None,
            }
        }
    }
}

/// Whose home `path` is in: its first name below `homes`.
pub fn owner(homes: &Path, path: &Path) -> Option<String> {
    match path.strip_prefix(homes).ok()?.components().next()? {
        Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
        _ => None,
    }
}

/// Where the last message in `tail` (the end of a mailbox) starts: after
/// the last `From ` line, or at its start if there is none.
pub fn last_message(tail: &[u8]) -> usize {
    if let Some(i) = tail.windows(6).rposition(|w| w == b"\nFrom ") {
        return i + 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("samara-mail-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn sent_mailboxes_are_found_in_people_s_homes_without_following_links() {
        let homes = tmp();
        let mk = |p: &str| std::fs::create_dir_all(homes.join(p)).unwrap();
        let file = |p: &str| {
            let p = homes.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"").unwrap();
        };
        let acct = "alice/Library/Mail/V10/0A1B2C3D-0000-4000-8000-000000000001";
        mk(&format!("{acct}/Sent Messages.mbox/X/Data/Messages"));
        mk(&format!("{acct}/INBOX.mbox"));
        mk(&format!("{acct}/[Gmail].mbox/Sent Mail.mbox"));
        mk(&format!("{acct}/[Gmail].mbox/All Mail.mbox"));
        mk("alice/Library/Mail/V10/MailData/Sent.mbox");
        mk("alice/Library/Mail/Backup/acct/Sent.mbox");
        mk("bob/Library/Mail/V9/acct/sent items.mbox");
        // Nested deeper than looked for.
        mk("bob/Library/Mail/V9/acct/a.mbox/b.mbox/c.mbox/Sent.mbox");
        let apple_found: Vec<PathBuf> = super::super::cloud::people(&homes)
            .iter()
            .flat_map(|h| apple(h))
            .map(|p| p.strip_prefix(&homes).unwrap().to_path_buf())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(
            apple_found,
            [
                format!("{acct}/Sent Messages.mbox"),
                format!("{acct}/[Gmail].mbox/Sent Mail.mbox"),
                "bob/Library/Mail/V9/acct/sent items.mbox".into(),
            ]
            .iter()
            .map(PathBuf::from)
            .collect::<Vec<_>>()
        );
        let tb = "Library/Thunderbird/Profiles";
        file(&format!("carol/{tb}/ab12.default/Mail/Local Folders/Sent"));
        file(&format!("carol/{tb}/ab12.default/Mail/Local Folders/Inbox"));
        file(&format!(
            "carol/{tb}/ab12.default/ImapMail/imap.example.com/[Gmail].sbd/Sent Mail"
        ));
        file(&format!(
            "carol/{tb}/ab12.default/ImapMail/other.example.com/INBOX"
        ));
        mk(&format!(
            "carol/{tb}/cd34.work/Mail/maildir.example.com/Sent/cur"
        ));
        let mut tb_found: Vec<PathBuf> =
            thunderbird(&homes.join("carol"), &homes.join("carol").join(tb))
                .into_iter()
                .map(|p| {
                    p.strip_prefix(homes.join("carol").join(tb))
                        .unwrap()
                        .to_path_buf()
                })
                .collect();
        tb_found.sort();
        assert_eq!(
            tb_found,
            [
                "ab12.default/ImapMail/imap.example.com",
                "ab12.default/Mail/Local Folders",
                "cd34.work/Mail/maildir.example.com",
            ]
            .iter()
            .map(PathBuf::from)
            .collect::<Vec<_>>()
        );
        #[cfg(unix)]
        {
            // A link where the mail folder, a profile folder or a sent
            // mailbox would be is skipped: what it points at is the user's.
            let elsewhere = tmp();
            std::fs::create_dir_all(elsewhere.join("V10/acct/Sent.mbox")).unwrap();
            mk("dave/Library");
            std::os::unix::fs::symlink(&elsewhere, homes.join("dave/Library/Mail")).unwrap();
            assert!(apple(&homes.join("dave")).is_empty());
            mk("erin/Library/Mail/V10/acct");
            std::os::unix::fs::symlink(
                elsewhere.join("V10/acct/Sent.mbox"),
                homes.join("erin/Library/Mail/V10/acct/Sent.mbox"),
            )
            .unwrap();
            assert!(apple(&homes.join("erin")).is_empty());
            std::fs::create_dir_all(elsewhere.join("p/Mail/acct")).unwrap();
            std::fs::write(elsewhere.join("p/Mail/acct/Sent"), b"").unwrap();
            mk("frank/Library");
            std::os::unix::fs::symlink(&elsewhere, homes.join("frank/Library/Thunderbird"))
                .unwrap();
            assert!(thunderbird(&homes.join("frank"), &homes.join("frank").join(tb)).is_empty());
            mk(&format!("gina/{tb}/p/Mail/acct"));
            std::os::unix::fs::symlink(
                elsewhere.join("p/Mail/acct/Sent"),
                homes.join(format!("gina/{tb}/p/Mail/acct/Sent")),
            )
            .unwrap();
            assert!(thunderbird(&homes.join("gina"), &homes.join("gina").join(tb)).is_empty());
            std::fs::remove_dir_all(&elsewhere).unwrap();
        }
        std::fs::remove_dir_all(&homes).unwrap();
    }

    #[test]
    fn only_sent_messages_are_scanned() {
        let root = Path::new("/Users/a/Library/Mail/V10/x/Sent Messages.mbox");
        let apple = |p: &str| message(root, Mail::Apple, &root.join(p));
        assert_eq!(apple("U/Data/1/Messages/12.emlx"), Some(Message::Whole));
        assert_eq!(
            apple("U/Data/Messages/12.partial.emlx"),
            Some(Message::Whole)
        );
        assert_eq!(
            apple("U/Data/1/Attachments/12/2/payroll.pdf"),
            Some(Message::Whole)
        );
        for other in [
            "U/Info.plist",
            "U/Data/Messages/12.emlxpart",
            ".mboxCache.plist",
            "Info.plist",
        ] {
            assert_eq!(apple(other), None, "{other}");
        }
        let root = Path::new("/Users/a/Library/Thunderbird/Profiles/p/ImapMail/imap.example.com");
        let tb = |p: &str| message(root, Mail::Thunderbird, &root.join(p));
        assert_eq!(tb("Sent"), Some(Message::Appended));
        assert_eq!(tb("sent"), Some(Message::Appended));
        assert_eq!(tb("[Gmail].sbd/Sent Mail"), Some(Message::Appended));
        assert_eq!(tb("Sent/cur/1700000000.M1P2.host"), Some(Message::Whole));
        assert_eq!(tb("Archive.sbd/Sent Items/new/x"), Some(Message::Whole));
        for other in [
            "Sent.msf",
            "INBOX",
            "Drafts",
            "Sent/tmp/x",
            "Sent/cur/.hidden",
            "Archive/Sent",
            "Sent.sbd/Inbox",
            "popstate.dat",
        ] {
            assert_eq!(tb(other), None, "{other}");
        }
        assert_eq!(message(root, Mail::None, &root.join("Sent")), None);
        assert_eq!(
            message(root, Mail::Thunderbird, Path::new("/elsewhere/Sent")),
            None
        );
    }

    #[test]
    fn a_mailbox_s_last_message_is_found() {
        assert_eq!(last_message(b"From a\nx\n\nFrom b\ny\n"), 10);
        assert_eq!(last_message(b"From a\nx\n"), 0);
        assert_eq!(last_message(b"no separator"), 0);
        assert_eq!(last_message(b""), 0);
        // A quoted From in a body isn't a separator (">From ").
        assert_eq!(last_message(b"From a\n>From b\n"), 0);
        assert_eq!(
            owner(Path::new("/Users"), Path::new("/Users/alice/x")).as_deref(),
            Some("alice")
        );
        assert_eq!(owner(Path::new("/Users"), Path::new("/elsewhere")), None);
    }
}
