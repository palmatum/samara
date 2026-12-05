// SPDX-License-Identifier: AGPL-3.0-or-later
//! The browser DLP endpoint: bounded, validated input from any local user,
//! answers that don't reveal matches, findings in the connecting user's
//! name with only the page's origin.

use super::*;
use samara_proto::v1::{Action, DlpRule, Policy};

fn rule(id: &str, detectors: &[&str], channels: &[&str]) -> DlpRule {
    DlpRule {
        id: id.into(),
        name: id.into(),
        detectors: detectors.iter().map(|d| d.to_string()).collect(),
        min_matches: 1,
        action: Action::Alert as i32,
        channels: channels.iter().map(|c| c.to_string()).collect(),
        ..Default::default()
    }
}

fn scanner(channels: &[&str]) -> Arc<Scanner> {
    Arc::new(Scanner::new(&Policy {
        version: 1,
        dlp_rules: vec![rule("ssn", &["us_ssn"], channels)],
        ..Default::default()
    }))
}

// Built so the source holds no whole one.
fn ssn() -> String {
    format!("SSN: {}-{}-{}", "123", "45", "6789")
}

fn header(channel: &str, url: &str, name: &str, data: &[u8]) -> Header {
    Header {
        channel: channel.into(),
        url: url.into(),
        name: name.into(),
        size: data.len() as u64,
        len: data.len() as u64,
    }
}

fn violation(e: &Event) -> &DlpViolation {
    match &e.kind {
        Some(event::Kind::DlpViolation(v)) => v,
        _ => panic!("not a DLP event"),
    }
}

#[test]
fn findings_name_the_user_and_only_the_origin() {
    let s = scanner(&[]);
    let text = ssn();
    let h = header(
        PASTE,
        "https://Paste.Example/p/abc?token=secret#x",
        "",
        text.as_bytes(),
    );
    let found = findings(&s, &h, text.as_bytes(), "alice");
    assert_eq!(found.len(), 1);
    let v = violation(&found[0]);
    assert_eq!(v.channel, PASTE);
    assert_eq!(v.resource, "pasted into https://paste.example");
    assert!(!v.resource.contains("secret"));
    assert_eq!(v.process.as_ref().unwrap().user, "alice");
    assert_eq!(v.action_taken, Action::Audit as i32);
    assert_eq!(v.matches[0].rule_id, "ssn");
    // The sample is masked, never the whole value.
    assert!(!format!("{v:?}").contains(&ssn()[5..]));
    assert!(!format!("{v:?}").contains("123-45"));
    assert!(!v.truncated);

    // An upload: named, extracted, and cut when the whole was bigger.
    let mut h = header(
        UPLOAD,
        "https://drive.example/up",
        "pay\u{202e}.csv",
        text.as_bytes(),
    );
    h.size = 100 << 20;
    let found = findings(&s, &h, text.as_bytes(), "bob");
    let v = violation(&found[0]);
    assert_eq!(v.channel, UPLOAD);
    assert!(
        v.resource.ends_with(" uploaded to https://drive.example"),
        "{}",
        v.resource
    );
    assert!(!v.resource.contains('\u{202e}'), "names are made safe");
    assert_eq!(v.size, 100 << 20);
    assert!(v.truncated);

    // Nothing matched, nothing reported.
    let h = header(PASTE, "https://x.example/", "", b"hello");
    assert!(findings(&s, &h, b"hello", "alice").is_empty());
}

fn zip(entries: &[(&str, &[u8], zip::CompressionMethod)]) -> Vec<u8> {
    use std::io::Write;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for &(name, data, method) in entries {
        w.start_file(
            name,
            zip::write::SimpleFileOptions::default().compression_method(method),
        )
        .unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

#[test]
fn uploads_are_read_as_documents() {
    // An SSN inside a compressed zip entry is only seen once extracted.
    let s = scanner(&[]);
    let text = ssn();
    let doc = zip(&[(
        "notes.txt",
        text.as_bytes(),
        zip::CompressionMethod::Deflated,
    )]);
    assert!(!doc.windows(text.len()).any(|w| w == text.as_bytes()));
    let h = header(UPLOAD, "https://x.example/", "notes.zip", &doc);
    let e = findings(&s, &h, &doc, "alice");
    assert_eq!(e.len(), 1, "found inside the archive");
    let v = violation(&e[0]);
    assert!(!v.truncated);
    assert_eq!(v.skipped, 0);
    // An entry that can't be read is counted, and one cut off by the
    // extraction limits marks the finding truncated.
    let mut doc = zip(&[
        (
            "notes.txt",
            text.as_bytes(),
            zip::CompressionMethod::Deflated,
        ),
        (
            "big.txt",
            &vec![b'a'; 33 << 20],
            zip::CompressionMethod::Deflated,
        ),
    ]);
    // Make the second entry's method one nothing reads (99), in both its
    // local header and the central directory.
    let mut seen = 0;
    for sig in [&b"PK\x03\x04"[..], &b"PK\x01\x02"[..]] {
        let at: Vec<usize> = doc
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == sig)
            .map(|(i, _)| i)
            .collect();
        let off = if sig[2] == 3 { 8 } else { 10 };
        doc[at[1] + off] = 99;
        seen += 1;
    }
    assert_eq!(seen, 2);
    let h = header(UPLOAD, "https://x.example/", "notes.zip", &doc);
    let e = findings(&s, &h, &doc, "alice");
    assert_eq!(e.len(), 1);
    assert_eq!(violation(&e[0]).skipped, 1);
    let big = zip(&[
        (
            "notes.txt",
            text.as_bytes(),
            zip::CompressionMethod::Deflated,
        ),
        (
            "big.txt",
            &vec![b'a'; 33 << 20],
            zip::CompressionMethod::Deflated,
        ),
    ]);
    let h = header(UPLOAD, "https://x.example/", "notes.zip", &big);
    let e = findings(&s, &h, &big, "alice");
    assert_eq!(e.len(), 1);
    assert!(violation(&e[0]).truncated, "cut off by the text limit");
    // A paste is text: the same archive pasted isn't opened.
    let doc = zip(&[(
        "notes.txt",
        text.as_bytes(),
        zip::CompressionMethod::Deflated,
    )]);
    let h = header(PASTE, "https://x.example/", "", &doc);
    assert!(findings(&s, &h, &doc, "alice").is_empty());
}

#[test]
fn answers_read_back_as_sent() {
    for a in [Answer::Taken, Answer::NotCovered, Answer::Refused] {
        assert_eq!(Answer::from_byte(a as u8), Some(a));
    }
    for b in [0, 4, 255] {
        assert_eq!(Answer::from_byte(b), None);
    }
}

#[test]
fn origins_never_carry_more_than_scheme_and_host() {
    assert_eq!(
        origin("https://a.example:8443/x?y"),
        "https://a.example:8443"
    );
    assert_eq!(origin("http://user:pw@a.example/"), "http://a.example");
    for other in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/plain,hi",
        "",
        "nonsense",
    ] {
        assert_eq!(origin(other), "a page", "{other}");
    }
}

#[test]
fn headers_are_checked() {
    let ok = header(PASTE, "https://x.example/", "", b"abc");
    assert_eq!(check(&ok), Ok(()));
    let bad = [
        Header {
            channel: "usb".into(),
            ..ok.clone()
        },
        Header {
            url: "a".repeat(MAX_URL + 1),
            ..ok.clone()
        },
        Header {
            name: "x".into(),
            ..ok.clone()
        },
        Header {
            size: 2,
            ..ok.clone()
        },
        Header {
            channel: UPLOAD.into(),
            name: "n".repeat(MAX_NAME + 1),
            ..ok.clone()
        },
    ];
    for h in bad {
        assert!(check(&h).is_err(), "{h:?}");
    }
    // At the limits is fine.
    let at = Header {
        channel: UPLOAD.into(),
        url: "u".repeat(MAX_URL),
        name: "n".repeat(MAX_NAME),
        ..ok
    };
    assert_eq!(check(&at), Ok(()));
}

async fn read(bytes: &[u8]) -> Option<Result<(Header, Vec<u8>), Bad>> {
    read_message(&mut &bytes[..]).await.unwrap()
}

#[tokio::test]
async fn messages_round_trip_and_limits_hold() {
    let h = header(PASTE, "https://x.example/", "", b"abc");
    let msg = encode(&h, b"abc").unwrap();
    assert_eq!(read(&msg).await, Some(Ok((h.clone(), b"abc".to_vec()))));
    // Two in a row, then a clean end.
    let mut two = msg.clone();
    two.extend_from_slice(&msg);
    let mut r = &two[..];
    assert!(read_message(&mut r).await.unwrap().unwrap().is_ok());
    assert!(read_message(&mut r).await.unwrap().unwrap().is_ok());
    assert!(read_message(&mut r).await.unwrap().is_none());

    // A header over the limit isn't read, even a well-formed one.
    let mut long = h.clone();
    let base = serde_json::to_vec(&long).unwrap().len();
    long.url.push_str(&"a".repeat(MAX_HEADER + 1 - base));
    let j = serde_json::to_vec(&long).unwrap();
    assert_eq!(j.len(), MAX_HEADER + 1);
    let mut big = (j.len() as u32).to_le_bytes().to_vec();
    big.extend(j);
    big.extend_from_slice(b"abc");
    assert!(matches!(read(&big).await, Some(Err(Bad::Frame(_)))));
    // Nor is more content than the limit, by the sender either.
    let over = vec![0; MAX_DATA + 1];
    assert!(encode(&header(UPLOAD, "", "", &over), &over).is_err());
    let full = vec![0; MAX_DATA];
    assert!(encode(&header(UPLOAD, "", "", &full), &full).is_ok());
    // Content over the limit isn't read either.
    let over = Header {
        len: MAX_DATA as u64 + 1,
        size: MAX_DATA as u64 + 1,
        ..h.clone()
    };
    let j = serde_json::to_vec(&over).unwrap();
    let mut m = (j.len() as u32).to_le_bytes().to_vec();
    m.extend(j);
    assert!(matches!(read(&m).await, Some(Err(Bad::Frame(_)))));
    // Not JSON, or unknown fields.
    for j in [
        &b"nope"[..],
        br#"{"channel":"browser_paste","url":"","size":0,"len":0,"user":"root"}"#,
    ] {
        let mut m = (j.len() as u32).to_le_bytes().to_vec();
        m.extend_from_slice(j);
        assert!(
            matches!(read(&m).await, Some(Err(Bad::Frame(_)))),
            "{}",
            String::from_utf8_lossy(j)
        );
    }
    // Valid framing, invalid header.
    let wrong = Header {
        channel: "usb".into(),
        ..h.clone()
    };
    let j = serde_json::to_vec(&wrong).unwrap();
    let mut m = (j.len() as u32).to_le_bytes().to_vec();
    m.extend(j);
    m.extend_from_slice(b"abc");
    assert!(matches!(read(&m).await, Some(Err(Bad::Header(_)))));
    // Cut off: an error, not a message.
    assert!(read_message(&mut &msg[..msg.len() - 1]).await.is_err());
    // The sender's side refuses what the reader would.
    assert!(
        encode(
            &Header {
                len: 9,
                ..h.clone()
            },
            b"abc"
        )
        .is_err()
    );
    assert!(
        encode(
            &Header {
                url: "u".repeat(MAX_HEADER),
                ..h
            },
            b"abc"
        )
        .is_err()
    );
}

/// Serve one connection over an in-memory pipe; returns the answers and
/// the events.
async fn exchange(scanner: Arc<Scanner>, input: Vec<u8>) -> (Vec<u8>, Vec<Event>) {
    let (sink, mut queue) = crate::collectors::queue(16);
    let (_tx, rx) = watch::channel(scanner);
    let (jobs, waiting) = mpsc::channel(QUEUE);
    let worker = tokio::spawn(scan_jobs(waiting, sink));
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(serve_connection(server, "alice".into(), rx, jobs));
    client.write_all(&input).await.unwrap();
    client.shutdown().await.unwrap();
    let mut answers = vec![];
    client.read_to_end(&mut answers).await.unwrap();
    task.await.unwrap();
    worker.await.unwrap();
    let mut events = vec![];
    while let Some(e) = queue.try_recv() {
        events.push(e);
    }
    (answers, events)
}

#[tokio::test]
async fn the_answer_never_says_whether_anything_matched() {
    let text = ssn();
    let hit = encode(
        &header(PASTE, "https://x.example/", "", text.as_bytes()),
        text.as_bytes(),
    )
    .unwrap();
    let miss = encode(&header(PASTE, "https://x.example/", "", b"hello"), b"hello").unwrap();
    let (a, e) = exchange(scanner(&[]), hit).await;
    assert_eq!(a, vec![Answer::Taken as u8]);
    assert_eq!(e.len(), 1);
    assert_eq!(violation(&e[0]).process.as_ref().unwrap().user, "alice");
    let (a, e) = exchange(scanner(&[]), miss).await;
    assert_eq!(a, vec![Answer::Taken as u8]);
    assert!(e.is_empty());
}

#[tokio::test]
async fn uncovered_channels_are_not_scanned() {
    let text = ssn();
    let msg = encode(
        &header(PASTE, "https://x.example/", "", text.as_bytes()),
        text.as_bytes(),
    )
    .unwrap();
    // A rule on uploads only.
    let (a, e) = exchange(scanner(&[UPLOAD]), msg.clone()).await;
    assert_eq!(a, vec![Answer::NotCovered as u8]);
    assert!(e.is_empty());
    // No policy at all.
    let (a, e) = exchange(Arc::new(Scanner::default()), msg).await;
    assert_eq!(a, vec![Answer::NotCovered as u8]);
    assert!(e.is_empty());
}

#[tokio::test]
async fn a_malformed_message_ends_the_connection() {
    let text = ssn();
    let good = encode(
        &header(PASTE, "https://x.example/", "", text.as_bytes()),
        text.as_bytes(),
    )
    .unwrap();
    let bad = encode(
        &Header {
            channel: "usb".into(),
            ..header(PASTE, "", "", b"x")
        },
        b"x",
    )
    .unwrap();
    let mut input = bad.clone();
    input.extend(good.clone());
    let (a, e) = exchange(scanner(&[]), input).await;
    assert_eq!(a, vec![Answer::Refused as u8]);
    assert!(e.is_empty(), "nothing after the bad message is read");
    // A frame that can't be read is refused too.
    let mut input = ((MAX_HEADER + 1) as u32).to_le_bytes().to_vec();
    input.extend(good);
    let (a, e) = exchange(scanner(&[]), input).await;
    assert_eq!(a, vec![Answer::Refused as u8]);
    assert!(e.is_empty());
}

#[tokio::test]
async fn a_connection_carries_one_message() {
    // So a second message's answer can't be timed against the first's
    // scan.
    let text = ssn();
    let good = encode(
        &header(PASTE, "https://x.example/", "", text.as_bytes()),
        text.as_bytes(),
    )
    .unwrap();
    let mut input = good.clone();
    input.extend(good);
    let (a, e) = exchange(scanner(&[]), input).await;
    assert_eq!(a, vec![Answer::Taken as u8]);
    assert_eq!(e.len(), 1);
}

#[tokio::test]
async fn the_answer_never_waits_on_findings() {
    // A full DLP lane (the device offline, say) must not hold up the
    // answer, or the scanner: the findings are dropped instead.
    let (sink, _queue) = crate::collectors::queue(16);
    let filler = |i: usize| Event {
        id: i.to_string(),
        kind: Some(event::Kind::DlpViolation(DlpViolation::default())),
        ..Default::default()
    };
    let mut i = 0;
    while sink.try_send(filler(i)).is_ok() {
        i += 1;
    }
    let (_tx, rx) = watch::channel(scanner(&[]));
    let (jobs, waiting) = mpsc::channel(QUEUE);
    let worker = tokio::spawn(scan_jobs(waiting, sink));
    let text = ssn();
    let hit = encode(
        &header(PASTE, "https://x.example/", "", text.as_bytes()),
        text.as_bytes(),
    )
    .unwrap();
    for _ in 0..(QUEUE + 3) {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(serve_connection(
            server,
            "alice".into(),
            rx.clone(),
            jobs.clone(),
        ));
        client.write_all(&hit).await.unwrap();
        let mut b = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut b))
            .await
            .expect("answered at once")
            .unwrap();
        assert_eq!(b[0], Answer::Taken as u8);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the connection doesn't wait for room")
            .unwrap();
    }
    drop(jobs);
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("the scanner doesn't wait for room")
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_slow_sender_is_dropped() {
    let (_tx, rx) = watch::channel(scanner(&[]));
    let (jobs, _waiting) = mpsc::channel(QUEUE);
    let (mut client, server) = tokio::io::duplex(1024);
    let task = tokio::spawn(serve_connection(server, "alice".into(), rx, jobs));
    // Half a length, then nothing.
    let start = tokio::time::Instant::now();
    client.write_all(&[1, 0]).await.unwrap();
    task.await.unwrap();
    assert!(start.elapsed() <= DEADLINE + Duration::from_secs(1));
    let mut rest = vec![];
    client.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
}

#[cfg(unix)]
fn socket_dir(tag: &str) -> (std::path::PathBuf, u32) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = std::env::temp_dir().join(format!("samara-inbox-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let me = std::fs::metadata(&dir).unwrap().uid();
    (dir, me)
}

#[cfg(unix)]
async fn wait_for(path: &std::path::Path) {
    use std::os::unix::fs::FileTypeExt;
    for _ in 0..200 {
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no socket at {}", path.display());
}

#[cfg(unix)]
#[tokio::test]
async fn the_socket_serves_every_user_and_hosts_check_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, me) = socket_dir("serve");
    let path = dir.join(SOCKET);
    let (sink, mut queue) = crate::collectors::queue(16);
    let (_tx, rx) = watch::channel(scanner(&[]));

    // Something that isn't a socket is left alone: a file, or a link.
    std::fs::write(&path, "keep").unwrap();
    assert!(
        run_socket(path.clone(), me, sink.clone(), rx.clone())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep");
    std::fs::remove_file(&path).unwrap();
    let elsewhere = dir.join("elsewhere");
    std::fs::write(&elsewhere, "keep").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    assert!(
        run_socket(path.clone(), me, sink.clone(), rx.clone())
            .await
            .is_err()
    );
    assert!(
        std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::metadata(&elsewhere).unwrap().permissions().mode() & 0o777 & 0o002,
        0
    );
    std::fs::remove_file(&path).unwrap();
    // Nor in a directory that isn't the service's alone.
    assert!(
        run_socket(path.clone(), me + 1, sink.clone(), rx.clone())
            .await
            .is_err()
    );
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(
        run_socket(path.clone(), me, sink.clone(), rx.clone())
            .await
            .is_err()
    );
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(std::fs::symlink_metadata(&path).is_err());

    tokio::spawn(run_socket(path.clone(), me, sink, rx));
    wait_for(&path).await;
    let m = std::fs::metadata(&path).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o666);
    let text = ssn();
    let msg = encode(
        &header(PASTE, "https://x.example/", "", text.as_bytes()),
        text.as_bytes(),
    )
    .unwrap();
    let p = path.clone();
    let m2 = msg.clone();
    let answer = tokio::task::spawn_blocking(move || submit_socket(&p, me, &m2))
        .await
        .unwrap();
    assert_eq!(answer.unwrap(), Answer::Taken);
    let e = tokio::time::timeout(Duration::from_secs(5), queue.recv())
        .await
        .unwrap()
        .unwrap();
    // The user is the one the system says connected: this test's.
    let v = violation(&e);
    let mine = user_name(&me.to_string().parse().unwrap());
    assert!(!mine.is_empty());
    assert_eq!(v.process.as_ref().unwrap().user, mine);

    // A host refuses a socket that isn't the service's account's.
    let p = path.clone();
    let m2 = msg.clone();
    let wrong = tokio::task::spawn_blocking(move || submit_socket(&p, me + 1, &m2))
        .await
        .unwrap();
    assert!(
        wrong.is_err(),
        "the service's socket, but not the owner asked for"
    );
    // Or something that isn't a socket, or a link to the real one.
    let file = dir.join("file");
    std::fs::write(&file, "").unwrap();
    assert!(submit_socket(&file, me, b"").is_err());
    let link = dir.join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let m2 = msg.clone();
    let wrong = tokio::task::spawn_blocking(move || submit_socket(&link, me, &m2))
        .await
        .unwrap();
    assert!(wrong.is_err());

    // A socket that never answers doesn't hold the host up. (On a thread
    // of its own, so a host that waits forever fails rather than hangs.)
    let silent = dir.join("silent");
    let listener = std::os::unix::net::UnixListener::bind(&silent).unwrap();
    let held = std::thread::spawn(move || listener.accept().map(|(s, _)| s));
    let (done, finished) = std::sync::mpsc::channel();
    let m2 = msg.clone();
    std::thread::spawn(move || {
        let _ = done.send(submit_socket_within(
            &silent,
            me,
            &m2,
            Duration::from_millis(300),
        ));
    });
    let r = finished
        .recv_timeout(Duration::from_secs(5))
        .expect("the host waited on a silent socket");
    assert!(r.is_err());
    drop(held.join());

    // Restarted: the old socket is replaced.
    let (sink, _q) = crate::collectors::queue(16);
    let (_tx2, rx2) = watch::channel(scanner(&[]));
    let before = std::fs::symlink_metadata(&path).unwrap();
    tokio::spawn(run_socket(path.clone(), me, sink, rx2));
    for _ in 0..200 {
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(&path).is_ok_and(|m| m.ino() != before.ino()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    wait_for(&path).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn no_more_than_the_limit_are_served_at_once() {
    use std::io::Read;
    let (dir, me) = socket_dir("limit");
    let path = dir.join(SOCKET);
    let (sink, _queue) = crate::collectors::queue(16);
    let (_tx, rx) = watch::channel(scanner(&[]));
    tokio::spawn(run_socket(path.clone(), me, sink, rx));
    wait_for(&path).await;
    let p = path.clone();
    tokio::task::spawn_blocking(move || {
        // These send nothing, and hold their slots until the deadline.
        let held: Vec<_> = (0..MAX_CONNECTIONS)
            .map(|_| std::os::unix::net::UnixStream::connect(&p).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(200));
        // One more is closed at once rather than waiting its turn.
        let mut extra = std::os::unix::net::UnixStream::connect(&p).unwrap();
        extra
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut rest = vec![];
        extra
            .read_to_end(&mut rest)
            .expect("closed, not left waiting");
        assert!(rest.is_empty());
        drop(held);
    })
    .await
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
fn open_client(name: &str) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .access_mode(PIPE_ACCESS)
        .open(name)
        .unwrap()
}

#[cfg(windows)]
fn is_system() -> bool {
    process_user(std::process::id()).unwrap().to_string() == "S-1-5-18"
}

#[cfg(windows)]
#[tokio::test]
async fn the_pipe_takes_users_and_only_its_server_answers() {
    use std::os::windows::io::AsRawHandle;
    // The descriptor makes SYSTEM the owner and grants users no instance
    // creation; the host can read the owner.
    assert!(PIPE_SDDL.starts_with("O:SYD:P"));
    assert!(PIPE_SDDL.contains("(A;;0x12008b;;;AU)"));
    assert_eq!(PIPE_ACCESS & 0x4, 0, "FILE_CREATE_PIPE_INSTANCE");
    assert_ne!(PIPE_ACCESS & 0x2_0000, 0, "READ_CONTROL, to read the owner");

    // A pipe owned by anyone but SYSTEM is refused by hosts: here, one
    // this (non-SYSTEM) test creates with its own default owner.
    let name = format!(r"\\.\pipe\samara-browser-test-{}", std::process::id());
    let other = create_pipe_as(&name, "D:P(A;;GA;;;WD)", true).unwrap();
    let c = open_client(&name);
    assert_eq!(owned_by_system(c.as_raw_handle()), is_system());
    drop(c);
    // That instance is used up (its server never took the next client):
    // a host waits for another, and gives up at its deadline.
    let start = std::time::Instant::now();
    let e = submit_pipe_within(&name, b"x", Duration::from_millis(300)).unwrap_err();
    assert!(format!("{e:#}").contains("busy"), "{e:#}");
    assert!(start.elapsed() >= Duration::from_millis(250));
    assert!(start.elapsed() < Duration::from_secs(5));
    // An instance that frees up while it waits is the one it opens.
    let n2 = name.clone();
    let rt = tokio::runtime::Handle::current();
    let later = std::thread::spawn(move || {
        // A Tokio pipe needs the runtime's reactor.
        let _rt = rt.enter();
        std::thread::sleep(Duration::from_millis(300));
        create_pipe_as(&n2, "D:P(A;;GA;;;WD)", false).unwrap()
    });
    let r = submit_pipe_within(&name, b"x", Duration::from_secs(10));
    let second = later.join().unwrap();
    if !is_system() {
        let e = r.unwrap_err();
        assert!(format!("{e:#}").contains("isn't the agent's"), "{e:#}");
    }
    drop((second, other));

    if is_system() {
        // The service: its pipe is SYSTEM's, and only one may hold it.
        let first = create_pipe(true).unwrap();
        assert!(create_pipe(true).is_err());
        let c = open_client(PIPE);
        assert!(owned_by_system(c.as_raw_handle()));
        drop((c, first));
    } else {
        // Anyone else can't make SYSTEM the owner of a pipe they create.
        let e = create_pipe_as(&name, PIPE_SDDL, true).unwrap_err();
        assert!(format!("{e:#}").contains("creating the pipe"), "{e:#}");
        // A second first instance of a name is refused. (A fresh name: the
        // instances above may not be gone yet.)
        let fresh = format!("{name}-first");
        let first = create_pipe_as(&fresh, "D:P(A;;GA;;;WD)", true).unwrap();
        assert!(create_pipe_as(&fresh, "D:P(A;;GA;;;WD)", true).is_err());
        drop(first);
    }
}
