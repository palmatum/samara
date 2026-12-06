// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use samara_proto::v1::{Action, DlpClassifier, DlpRule, DlpViolation, Policy, event};
use tokio::sync::watch;

use super::print::Spool;
use super::watch::{Discover, Root};
use super::*;

fn rule(id: &str, detectors: &[&str], channels: &[&str], min: u32) -> DlpRule {
    DlpRule {
        id: id.into(),
        name: id.into(),
        detectors: detectors.iter().map(|d| d.to_string()).collect(),
        min_matches: min,
        action: Action::Alert as i32,
        channels: channels.iter().map(|c| c.to_string()).collect(),
        ..Default::default()
    }
}

fn policy() -> Policy {
    Policy {
        version: 1,
        dlp_rules: vec![
            rule("ssn_usb", &["us_ssn"], &["usb"], 2),
            rule("emp", &["employee_id"], &[], 1),
            rule("cards_email", &["credit_card"], &["email"], 1),
        ],
        dlp_classifiers: vec![DlpClassifier {
            id: "employee_id".into(),
            name: "Employee ID".into(),
            pattern: r"EMP-(?P<v>\d{6})".into(),
            secret: false,
        }],
        ..Default::default()
    }
}

// Test values, built so the source holds no whole one.
fn ssn(n: u32) -> String {
    format!("SSN: {}-{}-{:04}", "123", "45", 6780 + n)
}
fn card() -> String {
    ["4111", "1111", "1111", "1111"].join(" ")
}

fn rules_of(v: &[DlpViolation]) -> Vec<&str> {
    v.iter().map(|v| v.matches[0].rule_id.as_str()).collect()
}

#[test]
fn rules_fire_on_their_channels_classifiers_and_counts() {
    let s = Scanner::new(&policy());
    assert!(s.covers("usb") && s.covers("print"));
    let one = ssn(1);
    let two = format!("{}\n{}", ssn(1), ssn(2));
    // One SSN is below the rule's two.
    assert!(s.evaluate("usb", one.as_bytes()).is_empty());
    let v = s.evaluate("usb", two.as_bytes());
    assert_eq!(rules_of(&v), ["ssn_usb"]);
    assert_eq!(v[0].channel, "usb");
    assert_eq!(v[0].matches[0].count, 2);
    assert_eq!(
        v[0].action_taken,
        Action::Audit as i32,
        "agents can't block yet"
    );
    // Only masked samples leave: no whole value in what's reported.
    let shown = format!("{v:?}");
    assert!(!shown.contains("45-678"), "{shown}");
    // Not on a channel the rule doesn't name.
    assert!(s.evaluate("print", two.as_bytes()).is_empty());
    // The org's own classifier, on every channel; and only the rule's own
    // classifiers are reported with it.
    let mixed = format!("EMP-123456 {} {}", card(), ssn(3));
    let v = s.evaluate("usb", mixed.as_bytes());
    assert_eq!(rules_of(&v), ["emp"]);
    assert!(v[0].matches.iter().all(|m| m.detector == "employee_id"));
    assert_eq!(
        rules_of(&s.evaluate("email", mixed.as_bytes())),
        ["emp", "cards_email"]
    );
    // No rule for USB: not covered.
    let only_email = Policy {
        dlp_rules: vec![rule("cards_email", &["credit_card"], &["email"], 1)],
        ..Default::default()
    };
    let s = Scanner::new(&only_email);
    assert!(!s.covers("usb"));
    assert!(s.evaluate("usb", card().as_bytes()).is_empty());
    assert!(!Scanner::default().covers("usb"));
    // A classifier that doesn't compile is left out, not fatal.
    let mut broken = policy();
    broken.dlp_classifiers[0].pattern = "(".into();
    let s = Scanner::new(&broken);
    assert!(s.evaluate("usb", b"EMP-123456").is_empty());
    assert_eq!(rules_of(&s.evaluate("usb", two.as_bytes())), ["ssn_usb"]);
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("samara-dlp-{name}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn files_are_read_only_inside_the_volume_and_only_if_regular() {
    let s = Scanner::new(&policy());
    let root = tmp("vol");
    let outside = tmp("outside");
    let two = format!("{}\n{}", ssn(1), ssn(2));
    let doc = root.join("patients.txt");
    std::fs::write(&doc, &two).unwrap();
    let v = scan_file(&s, Place::at(&root), &doc, USB).unwrap();
    assert_eq!(rules_of(&v), ["ssn_usb"]);
    assert_eq!(v[0].resource, doc.display().to_string());
    assert_eq!(v[0].size, two.len() as u64);
    assert!(!v[0].truncated);
    // A directory isn't a file.
    std::fs::create_dir(root.join("dir")).unwrap();
    assert_eq!(
        scan_file(&s, Place::at(&root), &root.join("dir"), USB),
        Err(Skip::NotAFile)
    );
    assert_eq!(
        scan_file(&s, Place::at(&root), &root.join("gone"), USB),
        Err(Skip::Unreadable)
    );
    // Nothing outside the volume, however the path is spelt.
    let secret = outside.join("secret.txt");
    std::fs::write(&secret, &two).unwrap();
    assert_eq!(
        scan_file(&s, Place::at(&root), &secret, USB),
        Err(Skip::Outside)
    );
    let up = root
        .join("..")
        .join(outside.file_name().unwrap())
        .join("secret.txt");
    assert_eq!(
        scan_file(&s, Place::at(&root), &up, USB),
        Err(Skip::Outside)
    );
    #[cfg(unix)]
    {
        // A link on the volume to a file elsewhere isn't followed.
        let link = root.join("link.txt");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert_eq!(
            scan_file(&s, Place::at(&root), &link, USB),
            Err(Skip::NotAFile)
        );
        // Nor is a linked directory, to elsewhere or even within the volume.
        std::os::unix::fs::symlink(&outside, root.join("d")).unwrap();
        assert_eq!(
            scan_file(&s, Place::at(&root), &root.join("d/secret.txt"), USB),
            Err(Skip::Outside)
        );
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/inner.txt"), &two).unwrap();
        assert!(scan_file(&s, Place::at(&root), &root.join("sub/inner.txt"), USB).is_ok());
        std::os::unix::fs::symlink(root.join("sub"), root.join("alias")).unwrap();
        assert_eq!(
            scan_file(&s, Place::at(&root), &root.join("alias/inner.txt"), USB),
            Err(Skip::Outside)
        );
        // A pipe is refused without waiting for a writer.
        let fifo = root.join("pipe");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
        assert_eq!(rc, 0);
        assert_eq!(
            scan_file(&s, Place::at(&root), &fifo, USB),
            Err(Skip::NotAFile)
        );
        // And a file on another device than the volume's is refused.
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(&root).unwrap();
        let at = |device| Bounds {
            device,
            owner: meta.uid(),
        };
        let f = std::fs::File::open(&doc).unwrap();
        assert_eq!(checked(&f, Some(at(meta.dev()))), Ok(two.len() as u64));
        assert_eq!(checked(&f, Some(at(meta.dev() ^ 1))), Err(Skip::Outside));
    }
    #[cfg(windows)]
    {
        // A junction (no privilege needed to make one) isn't followed out,
        // nor within the volume.
        let junction = |link: &Path, target: &Path| {
            let ok = std::process::Command::new("cmd")
                .arg("/C")
                .arg("mklink")
                .arg("/J")
                .arg(link)
                .arg(target)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "mklink /J");
        };
        junction(&root.join("j"), &outside);
        assert_eq!(
            scan_file(
                &s,
                Place::at(&root),
                &root.join("j").join("secret.txt"),
                USB
            ),
            Err(Skip::Outside)
        );
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("sub").join("inner.txt"), &two).unwrap();
        assert!(
            scan_file(
                &s,
                Place::at(&root),
                &root.join("sub").join("inner.txt"),
                USB
            )
            .is_ok()
        );
        junction(&root.join("alias"), &root.join("sub"));
        assert_eq!(
            scan_file(
                &s,
                Place::at(&root),
                &root.join("alias").join("inner.txt"),
                USB
            ),
            Err(Skip::Outside)
        );
        // The junction itself isn't a file to read.
        assert_eq!(
            scan_file(&s, Place::at(&root), &root.join("j"), USB),
            Err(Skip::NotAFile)
        );
    }
    // A big file is read up to the limit, and says so.
    let big = root.join("big.txt");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&big).unwrap();
        f.write_all(two.as_bytes()).unwrap();
        f.set_len(MAX_READ + 10).unwrap();
        f.flush().unwrap();
    }
    let v = scan_file(&s, Place::at(&root), &big, USB).unwrap();
    assert_eq!(rules_of(&v), ["ssn_usb"]);
    assert!(v[0].truncated && v[0].size == MAX_READ + 10);
    let f = std::fs::File::open(&big).unwrap();
    assert_eq!(
        read_at_most(f, MAX_READ + 10).unwrap().len() as u64,
        MAX_READ
    );
    // A file cut short by the read says so, even when extraction kept all
    // it was given.
    let f = std::fs::File::open(&doc).unwrap();
    let v = scan_open(&s, f, two.len() as u64 + 1, &doc, USB).unwrap();
    assert!(v[0].truncated);
    let f = std::fs::File::open(&doc).unwrap();
    assert!(!scan_open(&s, f, two.len() as u64, &doc, USB).unwrap()[0].truncated);
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::remove_dir_all(&outside).unwrap();
}

struct Fixed(Arc<std::sync::Mutex<Vec<Root>>>);

impl Fixed {
    fn new(roots: Vec<Root>) -> (Self, Arc<std::sync::Mutex<Vec<Root>>>) {
        let shared = Arc::new(std::sync::Mutex::new(roots));
        (Self(shared.clone()), shared)
    }
}

impl Discover for Fixed {
    async fn roots(&mut self) -> Vec<Root> {
        self.0.lock().unwrap().clone()
    }
}

async fn next_finding(
    rx: &mut crate::collectors::EventQueue,
    within: Duration,
) -> Option<DlpViolation> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(ev)) => {
                if let Some(event::Kind::DlpViolation(v)) = ev.kind {
                    return Some(v);
                }
            }
            _ => return None,
        }
    }
}

fn canon(p: &Path) -> PathBuf {
    p.canonicalize().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn files_written_to_a_watched_volume_are_reported_once_policy_covers_it() {
    let root = canon(&tmp("watch"));
    let outside = tmp("watch-outside");
    let (sink, mut rx) = crate::collectors::queue(100);
    let no_usb = Policy {
        dlp_rules: vec![rule("cards_email", &["credit_card"], &["email"], 1)],
        ..Default::default()
    };
    let (scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&no_usb)));
    let (fixed, mounted) = Fixed::new(vec![Root::at(root.clone(), USB)]);
    // Made before watching starts, so the watch on it is in place.
    std::fs::create_dir_all(root.join(".Spotlight-V100")).unwrap();
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    let two = format!("{}\n{}", ssn(1), ssn(2));
    tokio::time::sleep(Duration::from_secs(1)).await;
    // No rule covers USB: the volume isn't watched.
    std::fs::write(root.join("early.txt"), &two).unwrap();
    assert!(
        next_finding(&mut rx, Duration::from_secs(4))
            .await
            .is_none()
    );

    scanner.send_replace(Arc::new(Scanner::new(&policy())));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let doc = root.join("patients.txt");
    std::fs::write(&doc, &two).unwrap();
    let v = next_finding(&mut rx, Duration::from_secs(20))
        .await
        .expect("finding for a file written to the volume");
    assert_eq!(rules_of(std::slice::from_ref(&v)), ["ssn_usb"]);
    assert_eq!(canon(Path::new(&v.resource)), doc);
    assert_eq!(v.channel, "usb");

    // Bookkeeping files and links out of the volume aren't reported.
    std::fs::write(root.join(".Spotlight-V100/store.txt"), &two).unwrap();
    #[cfg(unix)]
    {
        let secret = outside.join("secret.txt");
        std::fs::write(&secret, &two).unwrap();
        std::os::unix::fs::symlink(&secret, root.join("link.txt")).unwrap();
    }
    // And a file isn't reported again while its size and time haven't
    // changed (a permission change is an event, but not new content).
    let mut perms = std::fs::metadata(&doc).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&doc, perms).unwrap();
    assert!(
        next_finding(&mut rx, Duration::from_secs(5))
            .await
            .is_none()
    );

    // The volume is gone (unmounted): watching it stops, though the policy
    // still covers USB.
    mounted.lock().unwrap().clear();
    tokio::time::sleep(super::watch::DISCOVER_EVERY + Duration::from_secs(1)).await;
    std::fs::write(root.join("late.txt"), &two).unwrap();
    assert!(
        next_finding(&mut rx, Duration::from_secs(5))
            .await
            .is_none()
    );
    drop(scanner);

    task.abort();
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::remove_dir_all(&outside).unwrap();
}

/// A file whose open is held up (on Windows, a user's oplock on a file
/// they wrote) holds up no other file: it is given up on after
/// `OPEN_LIMIT` and reported unscanned, and the files after it are
/// scanned. However many are held up, at most `MAX_STUCK` opens wait;
/// the rest aren't opened, but reported. Once they let go, files are
/// scanned again.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_whose_open_is_held_up_holds_up_no_other() {
    use super::watch::tests::{STUCK, STUCK_MOST, STUCK_NOW};
    use super::watch::{MAX_STUCK, OPEN_LIMIT};
    use std::sync::atomic::Ordering;
    let root = canon(&tmp("stuck"));
    let (sink, mut rx) = crate::collectors::queue(1000);
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy())));
    let task = tokio::spawn(super::watch::run(
        sink,
        scanner_rx,
        Fixed::new(vec![Root::at(root.clone(), USB)]).0,
    ));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let two = format!("{}\n{}", ssn(1), ssn(2));
    // Findings by file, and files reported unscanned, until `until` says
    // enough or `within` is up.
    let mut found: Vec<String> = vec![];
    let mut unscanned = 0u64;
    let mut collect = async |within: Duration, until: &dyn Fn(&[String], u64) -> bool| {
        let deadline = tokio::time::Instant::now() + within;
        while !until(&found, unscanned) {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Some(v) = next_finding(&mut rx, left).await else {
                break;
            };
            assert_eq!(v.channel, "usb");
            if v.matches.is_empty() {
                assert_eq!(v.resource, root.display().to_string());
                unscanned += v.unscanned;
            } else {
                let name = Path::new(&v.resource).file_name().unwrap();
                found.push(name.to_string_lossy().into_owned());
            }
        }
        (found.clone(), unscanned)
    };
    let stuck = |name: &str| {
        let p = root.join(name);
        STUCK
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(p.clone());
        std::fs::write(&p, &two).unwrap();
    };

    // One held up, then one more: that one is scanned, the first
    // reported.
    stuck("stuck-0.txt");
    tokio::time::sleep(Duration::from_millis(500)).await;
    std::fs::write(root.join("later.txt"), &two).unwrap();
    let start = tokio::time::Instant::now();
    let (f, n) = collect(Duration::from_secs(30), &|f, n| !f.is_empty() && n >= 1).await;
    assert_eq!(
        f,
        ["later.txt"],
        "the file after the held-up one is scanned"
    );
    assert_eq!(n, 1, "the held-up file is reported unscanned");
    assert!(start.elapsed() < Duration::from_secs(20));
    assert_eq!(STUCK_NOW.load(Ordering::SeqCst), 1);

    // Many held up: at most MAX_STUCK wait, and every one is reported.
    const MANY: usize = 20;
    for i in 1..=MANY {
        stuck(&format!("stuck-{i}.txt"));
    }
    let total = 1 + MANY as u64;
    let wait = OPEN_LIMIT * MAX_STUCK as u32 + Duration::from_secs(20);
    let (f, n) = collect(wait, &|_, n| n >= total).await;
    assert_eq!(n, total, "every held-up file is reported unscanned");
    assert_eq!(f, ["later.txt"], "no held-up file is scanned");
    assert!(
        STUCK_MOST.load(Ordering::SeqCst) <= MAX_STUCK,
        "{} opens waited at once",
        STUCK_MOST.load(Ordering::SeqCst)
    );

    // They let go: files are scanned again.
    STUCK.lock().unwrap_or_else(|e| e.into_inner()).clear();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(STUCK_NOW.load(Ordering::SeqCst), 0);
    std::fs::write(root.join("after.txt"), &two).unwrap();
    let (f, _) = collect(Duration::from_secs(20), &|f, _| f.len() >= 2).await;
    assert_eq!(f, ["later.txt", "after.txt"]);
    task.abort();
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn files_written_too_fast_to_scan_are_reported_as_a_gap() {
    let root = canon(&tmp("flood"));
    let (sink, mut rx) = crate::collectors::queue(100);
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy())));
    // A small limit, so the flood overflows it however slowly this machine
    // writes files: they are handed on only after QUIET, and many more than
    // the limit are written in that time. (The real limit is checked in
    // watch.rs.)
    const LIMIT: usize = 20;
    let task = tokio::spawn(super::watch::run_with(
        sink,
        scanner_rx,
        Fixed::new(vec![Root::at(root.clone(), USB)]).0,
        LIMIT,
    ));
    tokio::time::sleep(Duration::from_secs(1)).await;
    // More files at once than wait to be scanned.
    for i in 0..LIMIT * 50 {
        std::fs::write(root.join(format!("f{i}")), b"x").unwrap();
    }
    let v = next_finding(&mut rx, Duration::from_secs(20))
        .await
        .expect("a gap report");
    assert!(v.unscanned > 0, "{v:?}");
    assert!(v.matches.is_empty());
    assert_eq!(v.channel, "usb");
    assert_eq!(v.resource, root.display().to_string());
    task.abort();
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn only_windows_links_are_refused_not_cloud_files() {
    const REPARSE: u32 = FILE_ATTRIBUTE_REPARSE_POINT;
    // Symbolic link, junction (mount point): refused.
    assert!(is_link(REPARSE, 0xA000_000C));
    assert!(is_link(REPARSE, 0xA000_0003));
    // OneDrive (a cloud tag, as seen on a real sync folder), deduplicated
    // and compressed files: read.
    assert!(!is_link(REPARSE, 0x9000_701A));
    assert!(!is_link(REPARSE, 0x8000_0013));
    assert!(!is_link(REPARSE, 0x8000_0017));
    // Not a reparse point at all, whatever the tag field holds.
    assert!(!is_link(0x20, 0xA000_000C));
    // Cloud-only placeholders, as seen on a real OneDrive folder, aren't
    // local; a file kept on the device is.
    assert_ne!(0x0040_1620 & NOT_LOCAL, 0);
    assert_eq!(0x0000_0420 & NOT_LOCAL, 0);
    // Each way of being cloud-only counts on its own: offline, recall on
    // open, recall on data access.
    for bit in [0x1000, 0x0004_0000, 0x0040_0000] {
        assert_ne!((0x420 | bit) & NOT_LOCAL, 0, "{bit:#x}");
    }
}

#[test]
fn files_in_a_home_are_walked_from_above_it() {
    let s = Scanner::new(&Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[CLOUD_SYNC], 2)],
        ..Default::default()
    });
    let homes = tmp("homes");
    let two = format!("{}\n{}", ssn(1), ssn(2));
    let dropbox = homes.join("alice").join("Dropbox");
    std::fs::create_dir_all(&dropbox).unwrap();
    std::fs::write(dropbox.join("a.txt"), &two).unwrap();
    let place = Place {
        anchor: &homes,
        root: &dropbox,
    };
    let v = scan_file(&s, place, &dropbox.join("a.txt"), CLOUD_SYNC).unwrap();
    assert_eq!(rules_of(&v), ["ssn"]);
    // The folder itself isn't a file; and a folder not under the anchor
    // isn't walked.
    assert_eq!(
        scan_file(&s, place, &dropbox, CLOUD_SYNC),
        Err(Skip::NotAFile)
    );
    let elsewhere = tmp("elsewhere");
    std::fs::write(elsewhere.join("a.txt"), &two).unwrap();
    let stray = Place {
        anchor: &homes,
        root: &elsewhere,
    };
    assert_eq!(
        scan_file(&s, stray, &elsewhere.join("a.txt"), CLOUD_SYNC),
        Err(Skip::Outside)
    );
    #[cfg(unix)]
    {
        // A home replaced by a link after the folder was found: the walk
        // from above it refuses the link.
        std::fs::create_dir_all(elsewhere.join("Dropbox")).unwrap();
        std::fs::write(elsewhere.join("Dropbox/b.txt"), &two).unwrap();
        std::os::unix::fs::symlink(&elsewhere, homes.join("mallory")).unwrap();
        let swapped = homes.join("mallory").join("Dropbox");
        let place = Place {
            anchor: &homes,
            root: &swapped,
        };
        assert_eq!(
            scan_file(&s, place, &swapped.join("b.txt"), CLOUD_SYNC),
            Err(Skip::Outside)
        );
    }
    std::fs::remove_dir_all(&homes).unwrap();
    std::fs::remove_dir_all(&elsewhere).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn files_saved_to_a_sync_folder_are_reported_as_cloud_sync() {
    let homes = canon(&tmp("sync"));
    let folder = homes.join("alice").join("OneDrive");
    std::fs::create_dir_all(&folder).unwrap();
    let (sink, mut rx) = crate::collectors::queue(100);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[CLOUD_SYNC], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    let (fixed, _) = Fixed::new(vec![Root {
        path: folder.clone(),
        anchor: homes.clone(),
        channel: CLOUD_SYNC,
        quiet: super::watch::QUIET,
        spool: Spool::None,
        mail: super::mail::Mail::None,
    }]);
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let doc = folder.join("export.csv");
    std::fs::write(&doc, format!("{}\n{}", ssn(1), ssn(2))).unwrap();
    let v = next_finding(&mut rx, Duration::from_secs(20))
        .await
        .expect("finding for a file saved to the sync folder");
    assert_eq!(v.channel, "cloud_sync");
    assert_eq!(canon(Path::new(&v.resource)), doc);
    // The sync client's own files aren't scanned.
    std::fs::write(
        folder.join("desktop.ini"),
        format!("{}\n{}", ssn(3), ssn(4)),
    )
    .unwrap();
    assert!(
        next_finding(&mut rx, Duration::from_secs(5))
            .await
            .is_none()
    );
    task.abort();
    std::fs::remove_dir_all(&homes).unwrap();
}

#[cfg(unix)]
#[test]
fn a_second_name_for_someone_else_s_file_is_refused() {
    use std::os::unix::fs::MetadataExt;
    let s = Scanner::new(&policy());
    let root = tmp("hardlink");
    let two = format!("{}\n{}", ssn(1), ssn(2));
    std::fs::write(root.join("mine.txt"), &two).unwrap();
    std::fs::hard_link(root.join("mine.txt"), root.join("also-mine.txt")).unwrap();
    std::fs::write(root.join("single.txt"), &two).unwrap();
    // A link to one's own file is read.
    let v = scan_file(&s, Place::at(&root), &root.join("also-mine.txt"), "usb").unwrap();
    assert_eq!(rules_of(&v), ["ssn_usb"]);
    // A link to a file owned by someone other than the folder's owner (on
    // macOS anyone can make one, even to a file they can't read) is not;
    // the same user's single-name file is.
    let meta = std::fs::metadata(&root).unwrap();
    let foreign = Bounds {
        device: meta.dev(),
        owner: meta.uid().wrapping_add(1),
    };
    let open = |name: &str| File::open(root.join(name)).unwrap();
    assert_eq!(
        checked(&open("also-mine.txt"), Some(foreign)).unwrap_err(),
        Skip::Outside
    );
    assert!(checked(&open("single.txt"), Some(foreign)).is_ok());
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn spooled_print_jobs_are_reported_named_from_their_attributes() {
    use super::print::tests::control;
    let spool = canon(&tmp("spool"));
    // Made before watching starts, so the watch on it is in place.
    std::fs::create_dir_all(spool.join("tmp")).unwrap();
    let (sink, mut rx) = crate::collectors::queue(100);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[PRINT], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    let (fixed, _) = Fixed::new(vec![Root {
        // Longer than other folders' (`watch::QUIET`), since CUPS writes
        // the attributes late.
        quiet: Duration::from_secs(6),
        spool: Spool::Cups,
        ..Root::at(spool.clone(), PRINT)
    }]);
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let two = format!("{}\n{}", ssn(1), ssn(2));
    // The job's attributes hold SSNs too, in its title: they aren't a
    // document, and aren't scanned. Nor is what the filters leave in tmp.
    let title = format!("Payroll {two}");
    std::fs::write(
        spool.join("c00007"),
        control(&[
            (0x45, "printer-uri", b"ipp://localhost/printers/Office"),
            (0x42, "job-originating-user-name", b"alice"),
            (0x42, "job-name", title.as_bytes()),
        ]),
    )
    .unwrap();
    std::fs::write(spool.join("tmp").join("d00007-001"), &two).unwrap();
    std::fs::write(spool.join("d00007-001"), &two).unwrap();
    assert!(
        next_finding(&mut rx, super::watch::QUIET * 2)
            .await
            .is_none(),
        "scanned before the spool's quiet time"
    );
    let v = next_finding(&mut rx, Duration::from_secs(20))
        .await
        .expect("a finding for the spooled document");
    assert_eq!(v.channel, "print");
    assert_eq!(rules_of(std::slice::from_ref(&v)), ["ssn"]);
    let named = format!("\"Payroll {}\u{FFFD}{}\" printed to Office", ssn(1), ssn(2));
    assert_eq!(v.resource, named);
    assert_eq!(v.process.unwrap().user, "alice");
    assert_eq!(v.size, two.len() as u64);
    assert!(
        next_finding(&mut rx, Duration::from_secs(5))
            .await
            .is_none()
    );
    // A job whose attributes aren't written yet still counts.
    std::fs::write(spool.join("d00008-001"), &two).unwrap();
    let v = next_finding(&mut rx, Duration::from_secs(20))
        .await
        .expect("a finding for a job with no attributes");
    assert_eq!(v.resource, "a job printed to a printer");
    task.abort();
    std::fs::remove_dir_all(&spool).unwrap();
}

#[tokio::test]
async fn the_print_spool_is_watched_only_where_there_is_one() {
    let roots = super::watch::Print.roots().await;
    #[cfg(target_os = "macos")]
    if Path::new(super::print::SPOOL).is_dir() {
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].channel, PRINT);
        assert_eq!(roots[0].quiet, super::print::QUIET);
        assert_eq!(roots[0].spool, Spool::Cups);
        return;
    }
    #[cfg(windows)]
    {
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].path, super::print::windows_spool());
        assert_eq!(roots[0].spool, Spool::Windows);
        return;
    }
    #[allow(unreachable_code)]
    {
        assert!(roots.is_empty());
    }
}

#[test]
fn only_the_first_64_kib_of_a_job_s_attributes_are_read() {
    use super::print::{MAX_CONTROL, tests::control};
    let job = |place, path: &Path| Spool::Cups.job(place, path);
    let spool = canon(&tmp("spool-big"));
    let place = super::Place {
        anchor: &spool,
        root: &spool,
    };
    let pad = vec![b'x'; usize::from(u16::MAX)];
    let write = |n: &str, attrs: &[(u8, &str, &[u8])]| {
        let b = control(attrs);
        std::fs::write(spool.join(n), &b).unwrap();
        b.len() as u64
    };
    let small = write(
        "c1",
        &[(0x41, "pad", &pad[..60_000]), (0x42, "job-name", b"seen")],
    );
    assert!(small < MAX_CONTROL);
    assert_eq!(job(place, &spool.join("c1")).unwrap().name, "seen");
    let big = write(
        "c2",
        &[
            (0x41, "pad", &pad),
            (0x41, "pad", &pad),
            (0x42, "job-name", b"past the limit"),
        ],
    );
    assert!(big > MAX_CONTROL);
    // Nothing past the limit is read, so the job says nothing.
    assert_eq!(job(place, &spool.join("c2")), None);
    assert!(job(place, &spool.join("c3")).is_none());
    std::fs::remove_dir_all(&spool).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn windows_print_jobs_are_held_from_the_first_write_and_named_from_their_shadow() {
    use super::print::tests::shadow;
    let spool = canon(&tmp("winspool"));
    let elsewhere = canon(&tmp("winspool-other"));
    let (sink, mut rx) = crate::collectors::queue(100);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[PRINT], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    let (fixed, _) = Fixed::new(vec![Root {
        quiet: Duration::from_secs(4),
        spool: Spool::Windows,
        ..Root::at(spool.clone(), PRINT)
    }]);
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let two = format!("{}\n{}", ssn(1), ssn(2));
    // The shadow file holds SSNs too, in the title: it isn't scanned.
    let title = format!("Payroll {two}");
    std::fs::write(spool.join("FP00003.SHD"), shadow("alice", &title, "Office")).unwrap();
    std::fs::write(spool.join("FP00003.SPL"), &two).unwrap();
    // Printed and deleted well before it is quiet: still scanned, through
    // the handle opened when it was written, and named from what the
    // shadow said then.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    std::fs::remove_file(spool.join("FP00003.SPL")).unwrap();
    std::fs::remove_file(spool.join("FP00003.SHD")).unwrap();
    let v = next_finding(&mut rx, Duration::from_secs(20))
        .await
        .expect("a finding for the deleted job");
    assert_eq!(v.channel, "print");
    let named = format!("\"Payroll {}\u{FFFD}{}\" printed to Office", ssn(1), ssn(2));
    assert_eq!(v.resource, named);
    assert_eq!(v.process.unwrap().user, "alice");
    assert!(
        next_finding(&mut rx, Duration::from_secs(6))
            .await
            .is_none()
    );
    // The shadow file filled in only after the job was held, or written
    // only after it: named from it as it was last, though deleted.
    std::fs::write(spool.join("FP00009.SHD"), b"").unwrap();
    std::fs::write(spool.join("FP00009.SPL"), &two).unwrap();
    std::fs::write(spool.join("00010.SPL"), &two).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    std::fs::write(spool.join("FP00009.SHD"), shadow("bob", "Later", "Office")).unwrap();
    std::fs::write(spool.join("00010.shd"), shadow("carol", "After", "Office")).unwrap();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    for f in ["FP00009.SPL", "FP00009.SHD", "00010.SPL", "00010.shd"] {
        std::fs::remove_file(spool.join(f)).unwrap();
    }
    let mut named = vec![];
    for _ in 0..2 {
        let v = next_finding(&mut rx, Duration::from_secs(20))
            .await
            .expect("a finding for a job whose shadow came later");
        named.push((v.resource, v.process.unwrap().user));
    }
    named.sort();
    assert_eq!(
        named,
        [
            (
                "\"After\" printed to Office".to_string(),
                "carol".to_string()
            ),
            ("\"Later\" printed to Office".to_string(), "bob".to_string()),
        ]
    );
    // A second name for a file elsewhere (a user's link to a file they
    // can't read) isn't read, nor is anything but a spool file.
    std::fs::write(elsewhere.join("secret.txt"), &two).unwrap();
    std::fs::hard_link(elsewhere.join("secret.txt"), spool.join("00004.SPL")).unwrap();
    std::fs::write(spool.join("00005.TMP"), &two).unwrap();
    std::fs::write(spool.join("00005.SHD"), &two).unwrap();
    assert!(
        next_finding(&mut rx, Duration::from_secs(10))
            .await
            .is_none()
    );
    // A job with no shadow file still counts.
    std::fs::write(spool.join("00006.spl"), &two).unwrap();
    let v = next_finding(&mut rx, Duration::from_secs(20))
        .await
        .expect("a finding for a job with no shadow file");
    assert_eq!(v.resource, "a job printed to a printer");
    task.abort();
    std::fs::remove_dir_all(&spool).unwrap();
    std::fs::remove_dir_all(&elsewhere).unwrap();
}

/// A shadow file written while its job is being held (after the hold
/// looked for it, before the hold was kept) still names the job, though
/// both are gone by the time it is scanned. The hold is made to take long
/// enough to write it in between.
#[tokio::test(flavor = "multi_thread")]
async fn a_shadow_written_while_its_job_is_being_held_still_names_it() {
    use super::print::tests::shadow;
    let spool = canon(&tmp("winspool-race"));
    *super::watch::tests::HOLD_DELAY
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some((spool.clone(), Duration::from_millis(1000)));
    let (sink, mut rx) = crate::collectors::queue(100);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[PRINT], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    let (fixed, _) = Fixed::new(vec![Root {
        quiet: Duration::from_secs(4),
        spool: Spool::Windows,
        ..Root::at(spool.clone(), PRINT)
    }]);
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let two = format!("{}\n{}", ssn(1), ssn(2));
    std::fs::write(spool.join("00011.SPL"), &two).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    std::fs::write(spool.join("00011.SHD"), shadow("alice", "Racing", "Office")).unwrap();
    tokio::time::sleep(Duration::from_millis(1600)).await;
    std::fs::remove_file(spool.join("00011.SPL")).unwrap();
    std::fs::remove_file(spool.join("00011.SHD")).unwrap();
    let v = next_finding(&mut rx, Duration::from_secs(20))
        .await
        .expect("a finding for the job");
    assert_eq!(v.resource, "\"Racing\" printed to Office");
    assert_eq!(v.process.unwrap().user, "alice");
    task.abort();
    std::fs::remove_dir_all(&spool).unwrap();
}

/// A job whose shadow file can't be read (the spooler keeps it locked for
/// a fast job's whole life) is named by what the spooler said while it was
/// held, if exactly one job can be the file; a readable shadow file still
/// comes first.
#[tokio::test(flavor = "multi_thread")]
async fn a_windows_job_with_no_shadow_is_named_by_the_spooler() {
    use super::print::tests::{SPOOLER, listed, shadow};
    use super::print::{Listing, SpoolerJob};
    let spool = canon(&tmp("winspool-api"));
    let set = |jobs: Vec<SpoolerJob>| {
        let mut s = SPOOLER.lock().unwrap_or_else(|e| e.into_inner());
        s.retain(|(r, ..)| r != &spool);
        s.push((
            spool.clone(),
            Listing {
                jobs,
                complete: true,
            },
            Duration::ZERO,
        ));
    };
    let (sink, mut rx) = crate::collectors::queue(100);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[PRINT], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    let (fixed, _) = Fixed::new(vec![Root {
        spool: Spool::Windows,
        ..Root::at(spool.clone(), PRINT)
    }]);
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let two = format!("{}\n{}", ssn(1), ssn(2));
    // Printed and deleted at once, from the pool, with no shadow file to
    // read: the one job being spooled is its.
    let print = |name: &str| {
        std::fs::write(spool.join(name), &two).unwrap();
        let p = spool.join(name);
        async move {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            std::fs::remove_file(p).unwrap();
        }
    };
    let mut next = async |what: &str| {
        let v = next_finding(&mut rx, Duration::from_secs(20))
            .await
            .unwrap_or_else(|| panic!("a finding for {what}"));
        (v.resource, v.process.unwrap_or_default().user)
    };
    set(vec![
        listed(41, "Other printed earlier", 999, false),
        listed(42, "Microsoft Word - Payroll.docx", 0, true),
    ]);
    print("FP00001.SPL").await;
    assert_eq!(
        next("a pooled job").await,
        (
            "\"Microsoft Word - Payroll.docx\" printed to Office".into(),
            "alice".into()
        )
    );
    // Not from the pool: the job its number is.
    print("00041.SPL").await;
    assert_eq!(
        next("a job by number").await.0,
        "\"Other printed earlier\" printed to Office"
    );
    // Two jobs being spooled at once: either could be the file, so it
    // isn't named.
    set(vec![
        listed(43, "Mine", 0, true),
        listed(44, "Theirs", 0, true),
    ]);
    print("FP00002.SPL").await;
    assert_eq!(
        next("an ambiguous job").await.0,
        "a job printed to a printer"
    );
    // A shadow file that can be read names the job.
    set(vec![listed(45, "The spooler's word", 0, true)]);
    std::fs::write(spool.join("FP00003.SHD"), shadow("bob", "Shadow", "Office")).unwrap();
    print("FP00003.SPL").await;
    assert_eq!(
        next("a job with a shadow").await,
        ("\"Shadow\" printed to Office".into(), "bob".into())
    );
    task.abort();
    SPOOLER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(r, ..)| r != &spool);
    std::fs::remove_dir_all(&spool).unwrap();
}

/// A spooler slow to answer holds up the job's hold for a time only: it is
/// still held, so scanned though deleted before it is quiet.
#[tokio::test(flavor = "multi_thread")]
async fn a_spooler_slow_to_answer_does_not_lose_the_job() {
    use super::print::Listing;
    use super::print::tests::{SPOOLER, listed};
    let spool = canon(&tmp("winspool-slow"));
    SPOOLER.lock().unwrap_or_else(|e| e.into_inner()).push((
        spool.clone(),
        Listing {
            jobs: vec![listed(1, "Too late", 0, true)],
            complete: true,
        },
        Duration::from_secs(4),
    ));
    let (sink, mut rx) = crate::collectors::queue(100);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[PRINT], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    let (fixed, _) = Fixed::new(vec![Root {
        spool: Spool::Windows,
        ..Root::at(spool.clone(), PRINT)
    }]);
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    tokio::time::sleep(Duration::from_secs(2)).await;
    std::fs::write(spool.join("FP00001.SPL"), format!("{}\n{}", ssn(1), ssn(2))).unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    std::fs::remove_file(spool.join("FP00001.SPL")).unwrap();
    let v = next_finding(&mut rx, Duration::from_secs(20))
        .await
        .expect("a finding for the job, though the spooler was slow");
    assert_eq!(v.resource, "a job printed to a printer");
    task.abort();
    SPOOLER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(r, ..)| r != &spool);
    std::fs::remove_dir_all(&spool).unwrap();
}

/// A job the spooler doesn't list yet when its spool file is first
/// written (it lists one a moment after creating its file) is asked about
/// again while it is held, and named; a job it never lists is asked about
/// `MAX_ASKS` times at most; and asking again keeps the rules of the
/// first question (a job submitted long before isn't the file's).
#[tokio::test(flavor = "multi_thread")]
async fn a_job_the_spooler_lists_late_is_still_named_by_it() {
    use super::print::tests::{QUESTIONS, SPOOLER, listed, questions};
    use super::print::{Listing, SpoolerJob};
    use super::watch::MAX_ASKS;
    let spool = canon(&tmp("winspool-late"));
    // The spooler lists `jobs`, but not for the first `unlisted` questions.
    let set = |jobs: Vec<SpoolerJob>, unlisted: usize| {
        let mut s = SPOOLER.lock().unwrap_or_else(|e| e.into_inner());
        s.retain(|(r, ..)| r != &spool);
        s.push((
            spool.clone(),
            Listing {
                jobs,
                complete: true,
            },
            Duration::ZERO,
        ));
        let mut q = QUESTIONS.lock().unwrap_or_else(|e| e.into_inner());
        q.retain(|(r, ..)| r != &spool);
        q.push((spool.clone(), unlisted, 0));
    };
    let (sink, mut rx) = crate::collectors::queue(100);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[PRINT], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    let (fixed, _) = Fixed::new(vec![Root {
        quiet: Duration::from_secs(4),
        spool: Spool::Windows,
        ..Root::at(spool.clone(), PRINT)
    }]);
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let two = format!("{}\n{}", ssn(1), ssn(2));
    let mut next = async |what: &str| {
        next_finding(&mut rx, Duration::from_secs(20))
            .await
            .unwrap_or_else(|| panic!("a finding for {what}"))
            .resource
    };

    // Not listed when first asked, listed after: named, though printed
    // and deleted before it is quiet.
    set(vec![listed(42, "Payroll", 0, true)], 1);
    std::fs::write(spool.join("FP00001.SPL"), &two).unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    std::fs::remove_file(spool.join("FP00001.SPL")).unwrap();
    assert_eq!(
        next("a job listed late").await,
        "\"Payroll\" printed to Office",
        "the spooler was asked: {:#?}",
        super::print::tests::asked_in(&spool)
    );
    assert!(questions(&spool) >= 2);

    // Never listed: asked about MAX_ASKS times, then not named.
    set(vec![], usize::MAX);
    std::fs::write(spool.join("FP00002.SPL"), &two).unwrap();
    assert_eq!(
        next("a job never listed").await,
        "a job printed to a printer"
    );
    assert_eq!(questions(&spool) as u32, MAX_ASKS);

    // Listed late, but submitted long before the file was written (a
    // user's decoy left spooling): asked again, still not the file's.
    let stale = SpoolerJob {
        submitted_ms: Some(samara_common::now_ms() as u64 - 60_000),
        ..listed(43, "Decoy", 0, true)
    };
    set(vec![stale], 1);
    std::fs::write(spool.join("FP00003.SPL"), &two).unwrap();
    assert_eq!(
        next("a job with a decoy").await,
        "a job printed to a printer"
    );
    assert!(questions(&spool) >= 2);
    task.abort();
    SPOOLER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(r, ..)| r != &spool);
    std::fs::remove_dir_all(&spool).unwrap();
}

/// Spool files written while too many files already wait aren't held open
/// either: held for nothing, they'd fill the files held for good, and no
/// job would be held again.
#[tokio::test(flavor = "multi_thread")]
async fn spool_files_that_overflow_are_not_held_for_good() {
    use super::print::tests::shadow;
    let spool = canon(&tmp("winspool-flood"));
    let (sink, mut rx) = crate::collectors::queue(1000);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[PRINT], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    const LIMIT: usize = 20;
    let task = tokio::spawn(super::watch::run_with(
        sink,
        scanner_rx,
        Fixed::new(vec![Root {
            quiet: Duration::from_secs(4),
            spool: Spool::Windows,
            ..Root::at(spool.clone(), PRINT)
        }])
        .0,
        LIMIT,
    ));
    tokio::time::sleep(Duration::from_secs(2)).await;
    // Far more spool files than wait to be scanned, or than are held, each
    // given time to be opened, and all before the first is quiet.
    // First what fills the files waiting: anything (here, names in the
    // spool that are never scanned, which wait all the same).
    let start = tokio::time::Instant::now();
    for i in 0..LIMIT {
        std::fs::write(spool.join(format!("{i}.TMP")), b"x").unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    for i in 0..400 {
        std::fs::write(spool.join(format!("{i}.SPL")), b"x").unwrap();
        // Batches smaller than the opens at once, so each is opened.
        if i % 4 == 3 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "too slow to overflow"
    );
    // Once they have been handled, a job printed and deleted at once is
    // still held, and reported.
    tokio::time::sleep(Duration::from_secs(8)).await;
    std::fs::write(
        spool.join("FP00001.SHD"),
        shadow("alice", "Payroll", "Office"),
    )
    .unwrap();
    std::fs::write(spool.join("FP00001.SPL"), format!("{}\n{}", ssn(1), ssn(2))).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    std::fs::remove_file(spool.join("FP00001.SPL")).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let v = loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let v = next_finding(&mut rx, left)
            .await
            .expect("a finding for the job printed after the flood");
        if !v.matches.is_empty() {
            break v;
        }
    };
    assert_eq!(v.resource, "\"Payroll\" printed to Office");
    task.abort();
    std::fs::remove_dir_all(&spool).unwrap();
}

/// A file a user planted in the spool can be made to hold up whoever opens
/// it (an oplock, broken only when its owner lets go): while it does, other
/// jobs are still held, and reported. Windows only (CI).
#[cfg(windows)]
#[allow(unsafe_code)]
#[tokio::test(flavor = "multi_thread")]
async fn an_open_held_up_by_an_oplock_holds_up_no_other_job() {
    use super::print::tests::shadow;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_ALWAYS, CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, WriteFile,
    };
    use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Ioctl::FSCTL_REQUEST_BATCH_OPLOCK;

    let spool = canon(&tmp("winspool-oplock"));
    let (sink, mut rx) = crate::collectors::queue(100);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[PRINT], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    let (fixed, _) = Fixed::new(vec![Root {
        quiet: Duration::from_secs(6),
        spool: Spool::Windows,
        ..Root::at(spool.clone(), PRINT)
    }]);
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    tokio::time::sleep(Duration::from_secs(2)).await;

    // A planted spool file under a batch oplock, then written, so the agent
    // opens it and waits.
    let wide: Vec<u16> = spool
        .join("FP00007.SPL")
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    // SAFETY: plain Win32 calls on a handle owned here; the OVERLAPPEDs are
    // leaked, so they outlive any I/O the kernel completes into them.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            CREATE_ALWAYS,
            FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(h, INVALID_HANDLE_VALUE);
    let oplock: &mut OVERLAPPED = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_REQUEST_BATCH_OPLOCK,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            oplock,
        )
    };
    assert!(
        ok == 0 && unsafe { GetLastError() } == ERROR_IO_PENDING,
        "no oplock"
    );
    let write: &mut OVERLAPPED = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
    let mut n = 0u32;
    unsafe {
        WriteFile(h, b"x".as_ptr(), 1, std::ptr::null_mut(), write);
        assert_ne!(GetOverlappedResult(h, write, &mut n, 1), 0);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Meanwhile a job is printed, and deleted before the oplock lets go.
    std::fs::write(
        spool.join("FP00008.SHD"),
        shadow("alice", "Payroll", "Office"),
    )
    .unwrap();
    std::fs::write(spool.join("FP00008.SPL"), format!("{}\n{}", ssn(1), ssn(2))).unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    std::fs::remove_file(spool.join("FP00008.SPL")).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Let go before the planted file is due, so the one scanning isn't
    // held up either (that wait, as on any channel, is a blind spot).
    unsafe { CloseHandle(h) };

    let v = next_finding(&mut rx, Duration::from_secs(20))
        .await
        .expect("a finding for the job printed while an open waited");
    assert_eq!(v.resource, "\"Payroll\" printed to Office");
    task.abort();
    std::fs::remove_dir_all(&spool).unwrap();
}

/// The Windows spooler itself, end to end: a printer is added (printing to
/// a file), a job printed through it, and the spooler deletes the job once
/// printed. Only where `SAMARA_PRINT_TEST=1` (CI's disposable Windows
/// runners, which are elevated): it adds a printer to the machine.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
async fn a_job_printed_through_the_windows_spooler_is_reported() {
    if std::env::var("SAMARA_PRINT_TEST").as_deref() != Ok("1") {
        return;
    }
    const PRINTER: &str = "SamaraPrintTest";
    let out = canon(&tmp("printed")).join("out.prn");
    let ps = |script: &str| {
        let s = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .unwrap();
        assert!(
            s.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&s.stderr)
        );
    };
    struct Remove(String);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &self.0])
                .output();
        }
    }
    ps(&format!(
        "Add-PrinterDriver -Name 'Generic / Text Only'; Add-PrinterPort -Name '{}'; \
         Add-Printer -Name {PRINTER} -DriverName 'Generic / Text Only' -PortName '{}'",
        out.display(),
        out.display()
    ));
    let _remove = Remove(format!(
        "Remove-Printer -Name {PRINTER}; Remove-PrinterPort -Name '{}'",
        out.display()
    ));
    let (sink, mut rx) = crate::collectors::queue(100);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[PRINT], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    let mut roots = super::watch::Print.roots().await;
    assert_eq!(roots.len(), 1);
    let (fixed, _) = Fixed::new(vec![roots.remove(0)]);
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    tokio::time::sleep(Duration::from_secs(3)).await;
    ps(&format!(
        "'{} printed' , '{} too' | Out-Printer -Name {PRINTER}",
        ssn(1),
        ssn(2)
    ));
    let v = next_finding(&mut rx, Duration::from_secs(60))
        .await
        .expect("a finding for the printed job");
    task.abort();
    assert_eq!(v.channel, "print");
    assert_eq!(rules_of(std::slice::from_ref(&v)), ["ssn"]);
    // Named by its title (PowerShell's print document's), the printer and
    // the user: from its shadow file, or (as the spooler keeps that locked
    // for a job that prints fast) from the spooler, asked while the job
    // was held.
    // Read before asserting: only this spool's questions.
    let asked = super::print::tests::asked_in(&super::print::windows_spool());
    assert_eq!(
        v.resource,
        format!("\"document\" printed to {PRINTER}"),
        "the job's real title; the spooler was asked: {asked:#?}"
    );
    assert!(!v.process.unwrap().user.is_empty());
    // It printed, and the spooler deleted it: what was scanned was held.
    assert!(out.exists());
    let left: Vec<_> = std::fs::read_dir(super::print::windows_spool())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".SPL"))
        .collect();
    eprintln!("spool files left: {}", left.len());
}

/// Sent mail: Apple Mail's messages scanned once each, Thunderbird's
/// mailboxes for what's appended (when first seen, the last message), and
/// each finding the home's owner's.
#[tokio::test(flavor = "multi_thread")]
async fn sent_mail_is_reported_as_email_once_per_message() {
    use super::mail::Mail;
    let homes = canon(&tmp("mailhomes"));
    let apple = homes.join("alice/Library/Mail/V10/acct/Sent Messages.mbox");
    let tb = homes.join("bob/Library/Thunderbird/Profiles/p.default/Mail/Local Folders");
    let messages = apple.join("U/Data/Messages");
    std::fs::create_dir_all(&messages).unwrap();
    std::fs::create_dir_all(&tb).unwrap();
    let (sink, mut rx) = crate::collectors::queue(100);
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[EMAIL], 2)],
        ..Default::default()
    };
    let (_scanner, scanner_rx) = watch::channel(Arc::new(Scanner::new(&policy)));
    let root = |path: &Path, mail| Root {
        anchor: homes.clone(),
        quiet: Duration::from_secs(1),
        mail,
        ..Root::at(path.to_path_buf(), EMAIL)
    };
    let (fixed, _) = Fixed::new(vec![
        root(&apple, Mail::Apple),
        root(&tb, Mail::Thunderbird),
    ]);
    let task = tokio::spawn(super::watch::run(sink, scanner_rx, fixed));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let two = format!("{}\n{}", ssn(1), ssn(2));
    let msg = |subject: &str, body: &str| {
        format!("From: a@example.com\nTo: b@example.com\nSubject: {subject}\n\n{body}\n")
    };
    // Apple Mail: a message, scanned once even when Mail rewrites its end.
    let emlx = messages.join("12.emlx");
    let body = msg("Payroll", &two);
    std::fs::write(&emlx, format!("{}\n{body}<?xml?><plist/>", body.len())).unwrap();
    // Mail's own files aren't messages.
    std::fs::write(apple.join("U/Info.plist"), &two).unwrap();
    let v = next_finding(&mut rx, Duration::from_secs(10))
        .await
        .expect("a finding for the sent message");
    assert_eq!(v.channel, "email");
    assert_eq!(v.process.unwrap().user, "alice");
    assert!(v.resource.ends_with("12.emlx"), "{}", v.resource);
    std::fs::write(
        &emlx,
        format!("{}\n{body}<?xml?><plist>flags</plist>", body.len()),
    )
    .unwrap();
    assert!(
        next_finding(&mut rx, Duration::from_secs(4))
            .await
            .is_none()
    );
    // Thunderbird: a mailbox first seen: only its last message.
    let sent = tb.join("Sent");
    let old = format!(
        "From - Mon\n{}From - Tue\n{}",
        msg("Old", &two),
        msg("Clean", "hi")
    );
    std::fs::write(&sent, &old).unwrap();
    assert!(
        next_finding(&mut rx, Duration::from_secs(4))
            .await
            .is_none()
    );
    // Then what's appended, each time.
    // An attachment, base64 as clients send them.
    let third = format!(
        "From - Wed\n{}--b\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n{}\n--b--\n",
        msg("Payroll", "").replace(
            "\n\n",
            "\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n"
        ),
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, two.as_bytes())
    );
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&sent)
        .unwrap();
    std::io::Write::write_all(&mut f, third.as_bytes()).unwrap();
    drop(f);
    let v = next_finding(&mut rx, Duration::from_secs(10))
        .await
        .expect("a finding for the appended message");
    assert_eq!(v.process.unwrap().user, "bob");
    assert_eq!(v.size, third.len() as u64);
    assert!(v.resource.ends_with("Sent"), "{}", v.resource);
    let fourth = format!("From - Thu\n{}", msg("Clean", "nothing"));
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&sent)
        .unwrap();
    std::io::Write::write_all(&mut f, fourth.as_bytes()).unwrap();
    drop(f);
    assert!(
        next_finding(&mut rx, Duration::from_secs(4))
            .await
            .is_none()
    );
    // Changed in place (flags), or compacted: nothing new.
    let all = std::fs::read(&sent).unwrap();
    let mut flagged = all.clone();
    flagged[0] = b'F';
    std::fs::write(&sent, &flagged).unwrap();
    assert!(
        next_finding(&mut rx, Duration::from_secs(4))
            .await
            .is_none()
    );
    std::fs::write(&sent, &all[old.len()..]).unwrap();
    assert!(
        next_finding(&mut rx, Duration::from_secs(4))
            .await
            .is_none()
    );
    // Appended after compacting: found.
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&sent)
        .unwrap();
    std::io::Write::write_all(&mut f, third.as_bytes()).unwrap();
    drop(f);
    assert!(
        next_finding(&mut rx, Duration::from_secs(10))
            .await
            .is_some()
    );
    // The folder's other files aren't sent mail.
    std::fs::write(tb.join("Inbox"), format!("From - x\n{}", msg("In", &two))).unwrap();
    std::fs::write(tb.join("Sent.msf"), &two).unwrap();
    assert!(
        next_finding(&mut rx, Duration::from_secs(4))
            .await
            .is_none()
    );
    task.abort();
    std::fs::remove_dir_all(&homes).unwrap();
}

/// A mailbox read from where its last scan ended: an offset past its end
/// (it shrank) reads nothing, and none reads its last message.
#[test]
fn a_mailbox_is_read_from_where_it_was_left() {
    let dir = tmp("appended");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("Sent");
    let two = format!("{}\n{}", ssn(1), ssn(2));
    let old = format!("From - Mon\nSubject: old\n\n{two}\n");
    let new = "From - Tue\nSubject: new\n\nnothing\n";
    std::fs::write(&path, format!("{old}{new}")).unwrap();
    let policy = Policy {
        dlp_rules: vec![rule("ssn", &["us_ssn"], &[EMAIL], 2)],
        ..Default::default()
    };
    let scanner = Scanner::new(&policy);
    let size = (old.len() + new.len()) as u64;
    let scan = |from| {
        let file = std::fs::File::open(&path).unwrap();
        scan_appended(&scanner, file, size, from, &path, EMAIL).unwrap()
    };
    assert!(scan(None).is_empty());
    assert!(scan(Some(old.len() as u64)).is_empty());
    assert!(scan(Some(size + 100)).is_empty());
    let all = scan(Some(0));
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].size, size);
    std::fs::remove_dir_all(&dir).unwrap();
}
