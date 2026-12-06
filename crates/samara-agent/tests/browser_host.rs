// SPDX-License-Identifier: AGPL-3.0-or-later
//! The `samara-browser-host` binary as the browser runs it: the user who
//! starts it can't point it at files of their own. See docs/browser.md.

use std::io::Write;
use std::process::{Command, Stdio};

use samara_agent::browser::BrowserRules;
use samara_agent::state::{Compliance, Enrollment, Status, Store};

#[test]
fn the_host_reads_only_the_service_s_directory() {
    // A directory the user made, saying the device is compliant, with a
    // policy version no real agent has.
    // On Windows, named as the real one is under C:\ProgramData, and
    // pointed at with %ProgramData%, %ALLUSERSPROFILE% and %SystemDrive%
    // (made by an administrator here, so it would pass the owner checks:
    // only where it is found keeps it out).
    let parent = std::env::temp_dir().join(format!("samara-host-fake-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let program_data = parent.join("ProgramData");
    let dir = program_data.join("Samara");
    let fake = Store::new(dir.clone());
    fake.ensure_dir().unwrap();
    fake.save_enrollment(&Enrollment {
        agent_id: "a".into(),
        organization_id: "o".into(),
        organization_name: "Acme".into(),
        server_addr: "s:1".into(),
        server_name: "s".into(),
        enrolled_at_ms: 0,
    })
    .unwrap();
    fake.save_status(&Status {
        last_sync_ms: Some(samara_common::now_ms()),
        heartbeat_secs: 60,
        compliance: Some(Compliance {
            state: "compliant".into(),
            ..Compliance::default()
        }),
        ..Status::default()
    })
    .unwrap();
    fake.save_browser_rules(&BrowserRules {
        policy_version: 424_242,
        url_rules: vec![],
        dlp_channels: vec![],
    })
    .unwrap();

    let mut input = Vec::new();
    for body in [&br#"{"type":"state"}"#[..], br#"{"type":"rules"}"#] {
        input.extend((body.len() as u32).to_ne_bytes());
        input.extend_from_slice(body);
    }
    // As the browser starts it: the extension's origin as the argument.
    let mut child = Command::new(env!("CARGO_BIN_EXE_samara-browser-host"))
        .args([
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
            "--data-dir",
        ])
        .arg(&dir)
        .env("SAMARA_DATA_DIR", &dir)
        .env("ProgramData", &program_data)
        .env("ALLUSERSPROFILE", &program_data)
        .env("SystemDrive", &parent)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let mut rest = &out.stdout[..];
    let mut replies = Vec::new();
    while !rest.is_empty() {
        let n = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
        replies.push(serde_json::from_slice::<serde_json::Value>(&rest[4..4 + n]).unwrap());
        rest = &rest[4 + n..];
    }
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert_eq!(replies[0]["type"], "state");
    assert_ne!(
        replies[0]["policy_version"], 424_242,
        "read the user's files"
    );
    assert_ne!(
        replies[1]["policy_version"], 424_242,
        "read the user's files"
    );
    std::fs::remove_dir_all(parent).unwrap();
}
