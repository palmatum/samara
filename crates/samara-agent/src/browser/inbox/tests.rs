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

    // A header over the limit isn't read.
    let mut big = ((MAX_HEADER + 1) as u32).to_le_bytes().to_vec();
    big.extend(vec![b' '; MAX_HEADER + 1]);
    assert!(matches!(read(&big).await, Some(Err(Bad::Frame(_)))));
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
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(serve_connection(server, "alice".into(), rx, sink));
    client.write_all(&input).await.unwrap();
    client.shutdown().await.unwrap();
    let mut answers = vec![];
    client.read_to_end(&mut answers).await.unwrap();
    task.await.unwrap();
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
    let mut input = good.clone();
    input.extend(bad);
    input.extend(good);
    let (a, e) = exchange(scanner(&[]), input).await;
    assert_eq!(a, vec![Answer::Taken as u8, Answer::Refused as u8]);
    assert_eq!(e.len(), 1, "nothing after the bad message is read");
}

#[tokio::test(start_paused = true)]
async fn a_slow_sender_is_dropped() {
    let (sink, _queue) = crate::collectors::queue(16);
    let (_tx, rx) = watch::channel(scanner(&[]));
    let (mut client, server) = tokio::io::duplex(1024);
    let task = tokio::spawn(serve_connection(server, "alice".into(), rx, sink));
    // Half a length, then nothing.
    client.write_all(&[1, 0]).await.unwrap();
    tokio::time::advance(DEADLINE + Duration::from_secs(1)).await;
    task.await.unwrap();
    let mut rest = vec![];
    client.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn the_socket_serves_every_user_and_hosts_check_its_owner() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = std::env::temp_dir().join(format!("samara-inbox-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(SOCKET);
    // Something that isn't a socket is left alone.
    std::fs::write(&path, "keep").unwrap();
    let (sink, mut queue) = crate::collectors::queue(16);
    let (_tx, rx) = watch::channel(scanner(&[]));
    assert!(
        run_socket(path.clone(), sink.clone(), rx.clone())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep");
    std::fs::remove_file(&path).unwrap();

    tokio::spawn(run_socket(path.clone(), sink, rx));
    for _ in 0..100 {
        if path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let m = std::fs::metadata(&path).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o666);
    let me = m.uid();
    let text = ssn();
    let msg = encode(
        &header(PASTE, "https://x.example/", "", text.as_bytes()),
        text.as_bytes(),
    )
    .unwrap();
    let p = path.clone();
    let answer = tokio::task::spawn_blocking(move || submit_socket(&p, me, &msg))
        .await
        .unwrap();
    assert_eq!(answer.unwrap(), Answer::Taken);
    let e = tokio::time::timeout(Duration::from_secs(5), queue.recv())
        .await
        .unwrap()
        .unwrap();
    // The user is the one the system says connected.
    let v = violation(&e);
    assert!(!v.process.as_ref().unwrap().user.is_empty());

    // A host refuses a socket that isn't the service's account's.
    let p = path.clone();
    let wrong = tokio::task::spawn_blocking(move || submit_socket(&p, me + 1, b""))
        .await
        .unwrap();
    assert!(wrong.is_err());
    // Or something that isn't a socket.
    let file = dir.join("file");
    std::fs::write(&file, "").unwrap();
    assert!(submit_socket(&file, me, b"").is_err());

    // Restarted: the old socket is replaced.
    let (sink, _q) = crate::collectors::queue(16);
    let (_tx2, rx2) = watch::channel(scanner(&[]));
    tokio::spawn(run_socket(path.clone(), sink, rx2));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(std::fs::symlink_metadata(&path).is_ok());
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
    drop((c, other));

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
        // A second first instance of a name is refused.
        let first = create_pipe_as(&name, "D:P(A;;GA;;;WD)", true).unwrap();
        assert!(create_pipe_as(&name, "D:P(A;;GA;;;WD)", true).is_err());
        drop(first);
    }
}
