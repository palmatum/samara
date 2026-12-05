// SPDX-License-Identifier: AGPL-3.0-or-later
//! Browser management: what's set, what's put back and reported, what's
//! removed (only the agent's own), and that nothing is touched without a
//! policy. The real backends are exercised on their platforms at the end.

use super::*;
use samara_proto::v1::{BrowserManagement, BrowserPolicy};

const ID: &str = "obefcpabjbpggpgcdomaniopjclhlppj";
const ID2: &str = "aaaabbbbccccddddeeeeffffgggghhhh";

/// A browser policy in memory. `fail` lists op kinds that fail (and
/// "save" for records), `blind` browsers whose policy can't be read.
#[derive(Default)]
struct Fake {
    state: Mutex<BTreeMap<Browser, Found>>,
    fail: Mutex<BTreeSet<&'static str>>,
    blind: Mutex<BTreeSet<Browser>>,
    log: Mutex<Vec<(Browser, Op)>>,
    reads: Mutex<Vec<Browser>>,
    records: Mutex<BTreeMap<&'static str, String>>,
    saves: Mutex<usize>,
}

fn kind(op: &Op) -> &'static str {
    match op {
        Op::Set(..) => "set",
        Op::Remove(_) => "remove",
        Op::AddForce(_) => "add_force",
        Op::RemoveForce(_) => "remove_force",
        Op::WriteHost(_) => "write_host",
        Op::RemoveHost => "remove_host",
    }
}

impl Fake {
    fn found(&self, b: Browser) -> Found {
        self.state
            .lock()
            .unwrap()
            .get(&b)
            .cloned()
            .unwrap_or_default()
    }
    fn edit(&self, b: Browser, f: impl FnOnce(&mut Found)) {
        f(self.state.lock().unwrap().entry(b).or_default());
    }
    fn ops(&self) -> Vec<(Browser, Op)> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
    fn fail(&self, k: &'static str) {
        self.fail.lock().unwrap().insert(k);
    }
    fn unfail(&self, k: &'static str) {
        self.fail.lock().unwrap().remove(k);
    }
    fn reads(&self) -> Vec<Browser> {
        std::mem::take(&mut *self.reads.lock().unwrap())
    }
    fn record<T: serde::de::DeserializeOwned>(&self, r: Record) -> Option<T> {
        let text = self.records.lock().unwrap().get(r.name()).cloned()?;
        Some(toml::from_str(&text).unwrap())
    }
}

impl Backend for Fake {
    async fn read(&self, b: Browser) -> Result<Found> {
        self.reads.lock().unwrap().push(b);
        anyhow::ensure!(!self.blind.lock().unwrap().contains(&b), "access denied");
        Ok(self.found(b))
    }
    async fn apply(&self, b: Browser, op: &Op) -> Result<()> {
        self.log.lock().unwrap().push((b, op.clone()));
        anyhow::ensure!(!self.fail.lock().unwrap().contains(kind(op)), "denied");
        self.edit(b, |f| match op {
            Op::Set(k, v) => {
                f.values.insert(k.clone(), *v);
            }
            Op::Remove(k) => {
                f.values.remove(k);
            }
            Op::AddForce(e) => f.force.push(e.clone()),
            Op::RemoveForce(e) => f.force.retain(|x| x != e),
            Op::WriteHost(m) => f.host = Some(m.clone()),
            Op::RemoveHost => f.host = None,
        });
        Ok(())
    }
    async fn load(&self, r: Record) -> Result<Option<String>> {
        Ok(self.records.lock().unwrap().get(r.name()).cloned())
    }
    async fn save(&self, r: Record, text: &str) -> Result<()> {
        anyhow::ensure!(!self.fail.lock().unwrap().contains("save"), "denied");
        self.records.lock().unwrap().insert(r.name(), text.into());
        *self.saves.lock().unwrap() += 1;
        Ok(())
    }
}

fn target(id: &str) -> Target {
    Target {
        extension_id: id.into(),
        update_url: CHROME_STORE.into(),
    }
}

fn chrome_only() -> Managed {
    Managed {
        policy_version: 1,
        chrome: Some(target(ID)),
        ..Managed::default()
    }
}

fn host() -> PathBuf {
    PathBuf::from("/opt/samara/samara-browser-host")
}

fn manifest() -> String {
    host_manifest(&host(), ID).unwrap()
}

async fn round(fake: &Fake, m: &Managed, ours: &mut Ours) -> Outcome {
    reconcile(fake, m, Some(&host()), ours).await
}

#[tokio::test]
async fn turning_on_sets_everything_once() {
    let fake = Fake::default();
    let mut ours = Ours::default();
    let out = round(&fake, &chrome_only(), &mut ours).await;
    assert_eq!(
        out,
        Outcome {
            on: true,
            ..Outcome::default()
        }
    );
    let f = fake.found(Browser::Chrome);
    assert_eq!(f.values["IncognitoModeAvailability"], Val::Int(1));
    assert_eq!(f.values["BrowserGuestModeEnabled"], Val::Bool(false));
    assert_eq!(f.values["NativeMessagingUserLevelHosts"], Val::Bool(false));
    assert_eq!(f.force, vec![format!("{ID};{CHROME_STORE}")]);
    assert_eq!(f.host, Some(manifest()));
    assert_eq!(ours.chrome.values.len(), 3);
    assert_eq!(ours.chrome.host, Some(manifest()));
    // Edge isn't managed: not even read.
    assert!(fake.ops().iter().all(|(b, _)| *b == Browser::Chrome));
    assert_eq!(ours.edge, Wrote::default());
    // In place: nothing more to do.
    let out = round(&fake, &chrome_only(), &mut ours).await;
    assert_eq!(
        out,
        Outcome {
            on: true,
            ..Outcome::default()
        }
    );
    assert!(fake.ops().is_empty());
}

#[tokio::test]
async fn edge_gets_its_own_private_window_policy() {
    let fake = Fake::default();
    let m = Managed {
        edge: Some(target(ID)),
        ..Managed::default()
    };
    round(&fake, &m, &mut Ours::default()).await;
    let f = fake.found(Browser::Edge);
    assert_eq!(f.values["InPrivateModeAvailability"], Val::Int(1));
    assert!(!f.values.contains_key("IncognitoModeAvailability"));
    assert_eq!(fake.found(Browser::Chrome), Found::default());
}

#[tokio::test]
async fn whatever_is_removed_or_changed_is_put_back_and_reported() {
    let fake = Fake::default();
    let mut ours = Ours::default();
    round(&fake, &chrome_only(), &mut ours).await;
    fake.edit(Browser::Chrome, |f| {
        f.values.remove("BrowserGuestModeEnabled");
        f.values
            .insert("IncognitoModeAvailability".into(), Val::Int(0));
        f.force.clear();
        f.host = Some("{\"path\":\"/tmp/evil\"}".into());
    });
    let out = round(&fake, &chrome_only(), &mut ours).await;
    assert_eq!(
        out.repairs,
        vec![
            "Chrome: IncognitoModeAvailability was changed",
            "Chrome: BrowserGuestModeEnabled was removed",
            "Chrome: the extension's install policy was removed",
            "Chrome: the agent's host registration was changed",
        ]
    );
    assert!(out.problems.is_empty());
    let f = fake.found(Browser::Chrome);
    assert_eq!(f.values["IncognitoModeAvailability"], Val::Int(1));
    assert_eq!(f.values["BrowserGuestModeEnabled"], Val::Bool(false));
    assert_eq!(f.force.len(), 1);
    assert_eq!(f.host, Some(manifest()));
    // The host removed outright reads as removed.
    fake.edit(Browser::Chrome, |f| f.host = None);
    let out = round(&fake, &chrome_only(), &mut ours).await;
    assert_eq!(
        out.repairs,
        vec!["Chrome: the agent's host registration was removed"]
    );
}

#[tokio::test]
async fn a_wrong_type_is_put_back() {
    let fake = Fake::default();
    let mut ours = Ours::default();
    round(&fake, &chrome_only(), &mut ours).await;
    // An integer 0 where the boolean false belongs: the browser may
    // ignore it.
    fake.edit(Browser::Chrome, |f| {
        f.values
            .insert("BrowserGuestModeEnabled".into(), Val::Int(0));
    });
    let out = round(&fake, &chrome_only(), &mut ours).await;
    assert_eq!(
        out.repairs,
        vec!["Chrome: BrowserGuestModeEnabled was changed"]
    );
    // The registry keeps DWORDs: 0 is false, 1 is 1.
    assert!(Val::Dword(0).matches(Val::Bool(false)));
    assert!(Val::Dword(1).matches(Val::Int(1)));
    assert!(!Val::Dword(2).matches(Val::Int(1)));
    assert!(!Val::Dword(1).matches(Val::Bool(false)));
    assert!(!Val::Int(0).matches(Val::Bool(false)));
}

#[tokio::test]
async fn what_was_already_there_is_left_and_not_counted_as_ours() {
    let fake = Fake::default();
    fake.edit(Browser::Chrome, |f| {
        f.values
            .insert("BrowserGuestModeEnabled".into(), Val::Bool(false));
        f.force
            .push("cccccccccccccccccccccccccccccccc;https://other/x".into());
    });
    let mut ours = Ours::default();
    let out = round(&fake, &chrome_only(), &mut ours).await;
    assert!(out.repairs.is_empty());
    assert!(!ours.chrome.values.contains("BrowserGuestModeEnabled"));
    // A value the agent didn't write going missing is set, not a repair.
    fake.edit(Browser::Chrome, |f| {
        f.values.remove("BrowserGuestModeEnabled");
    });
    let out = round(&fake, &chrome_only(), &mut ours).await;
    assert!(out.repairs.is_empty());
    assert!(ours.chrome.values.contains("BrowserGuestModeEnabled"));
    // Turning off removes only the agent's own.
    fake.ops();
    let out = round(&fake, &Managed::default(), &mut ours).await;
    assert_eq!(out, Outcome::default());
    let f = fake.found(Browser::Chrome);
    assert!(f.values.is_empty());
    assert_eq!(
        f.force,
        vec!["cccccccccccccccccccccccccccccccc;https://other/x"]
    );
    assert_eq!(f.host, None);
    assert_eq!(ours, Ours::default());
}

#[tokio::test]
async fn turning_off_leaves_what_someone_else_changed_since() {
    let fake = Fake::default();
    let mut ours = Ours::default();
    round(&fake, &chrome_only(), &mut ours).await;
    fake.edit(Browser::Chrome, |f| {
        f.values
            .insert("IncognitoModeAvailability".into(), Val::Int(2));
    });
    round(&fake, &Managed::default(), &mut ours).await;
    let f = fake.found(Browser::Chrome);
    assert_eq!(f.values.len(), 1);
    assert_eq!(f.values["IncognitoModeAvailability"], Val::Int(2));
    assert_eq!(ours, Ours::default());
    // And then nothing is read or written.
    fake.ops();
    round(&fake, &Managed::default(), &mut ours).await;
    assert!(fake.ops().is_empty());
}

#[tokio::test]
async fn turning_off_leaves_a_host_registration_that_isnt_the_agents() {
    let fake = Fake::default();
    let mut ours = Ours::default();
    round(&fake, &chrome_only(), &mut ours).await;
    fake.edit(Browser::Chrome, |f| {
        f.host = Some("registered at C:\\other.json".into())
    });
    round(&fake, &Managed::default(), &mut ours).await;
    assert_eq!(
        fake.found(Browser::Chrome).host.as_deref(),
        Some("registered at C:\\other.json")
    );
    assert_eq!(ours, Ours::default());
}

#[tokio::test]
async fn a_new_extension_or_url_replaces_the_old_entry() {
    let fake = Fake::default();
    let mut ours = Ours::default();
    round(&fake, &chrome_only(), &mut ours).await;
    let m = Managed {
        chrome: Some(Target {
            extension_id: ID2.into(),
            update_url: "https://updates.example.com/samara.xml".into(),
        }),
        ..Managed::default()
    };
    let out = round(&fake, &m, &mut ours).await;
    assert!(out.repairs.is_empty() && out.problems.is_empty(), "{out:?}");
    let entry = format!("{ID2};https://updates.example.com/samara.xml");
    assert_eq!(fake.found(Browser::Chrome).force, vec![entry.clone()]);
    assert_eq!(ours.chrome.force, BTreeSet::from([entry]));
    // The host now answers only the new extension.
    assert!(fake.found(Browser::Chrome).host.unwrap().contains(ID2));
}

#[tokio::test]
async fn failures_are_problems_and_not_recorded_as_ours() {
    let fake = Fake::default();
    fake.fail("set");
    fake.fail("write_host");
    let mut ours = Ours::default();
    let out = round(&fake, &chrome_only(), &mut ours).await;
    assert_eq!(out.problems.len(), 4, "{out:?}");
    assert!(out.problems[0].starts_with("Chrome: IncognitoModeAvailability can't be set"));
    assert!(out.problems[3].starts_with("Chrome: the host can't be registered"));
    assert!(ours.chrome.values.is_empty());
    assert!(ours.chrome.host.is_none());
    // The install policy went in regardless.
    assert_eq!(ours.chrome.force.len(), 1);
    fake.fail("add_force");
    fake.edit(Browser::Chrome, |f| f.force.clear());
    let out = round(&fake, &chrome_only(), &mut ours).await;
    assert!(
        out.problems
            .iter()
            .any(|p| p.contains("install policy can't be set"))
    );
    assert_eq!(
        out.repairs,
        vec!["Chrome: the extension's install policy was removed"]
    );
    // Kept as ours while it's missing: it's put back next time.
    assert_eq!(ours.chrome.force.len(), 1);
}

#[tokio::test]
async fn a_failed_removal_is_tried_again() {
    let fake = Fake::default();
    let mut ours = Ours::default();
    round(&fake, &chrome_only(), &mut ours).await;
    fake.fail("remove");
    fake.fail("remove_force");
    fake.fail("remove_host");
    let out = round(&fake, &Managed::default(), &mut ours).await;
    assert_eq!(out.problems.len(), 5, "{out:?}");
    assert_eq!(ours.chrome.values.len(), 3);
    assert_eq!(ours.chrome.force.len(), 1);
    assert!(ours.chrome.host.is_some());
    fake.fail.lock().unwrap().clear();
    let out = round(&fake, &Managed::default(), &mut ours).await;
    assert!(out.problems.is_empty());
    assert_eq!(ours, Ours::default());
    assert_eq!(fake.found(Browser::Chrome), Found::default());
}

#[tokio::test]
async fn an_earlier_entry_that_cant_be_removed_stays_ours() {
    let fake = Fake::default();
    let mut ours = Ours::default();
    round(&fake, &chrome_only(), &mut ours).await;
    fake.fail("remove_force");
    let m = Managed {
        chrome: Some(target(ID2)),
        ..Managed::default()
    };
    let out = round(&fake, &m, &mut ours).await;
    assert!(out.problems[0].contains("earlier extension entry can't be removed"));
    assert_eq!(ours.chrome.force.len(), 2);
    fake.fail.lock().unwrap().clear();
    round(&fake, &m, &mut ours).await;
    assert_eq!(ours.chrome.force.len(), 1);
    assert_eq!(fake.found(Browser::Chrome).force.len(), 1);
}

#[tokio::test]
async fn an_unreadable_policy_is_a_problem_and_nothing_is_written() {
    let fake = Fake::default();
    fake.blind.lock().unwrap().insert(Browser::Chrome);
    let mut ours = Ours::default();
    let out = round(&fake, &chrome_only(), &mut ours).await;
    assert_eq!(
        out.problems,
        vec!["Chrome: its policy can't be read: access denied"]
    );
    assert!(fake.ops().is_empty());
    // Turning off while it can't be read keeps the record for later.
    fake.blind.lock().unwrap().clear();
    round(&fake, &chrome_only(), &mut ours).await;
    fake.blind.lock().unwrap().insert(Browser::Chrome);
    round(&fake, &Managed::default(), &mut ours).await;
    assert_eq!(ours.chrome.values.len(), 3);
}

#[tokio::test]
async fn without_the_host_binary_the_policy_is_still_set() {
    let fake = Fake::default();
    let mut ours = Ours::default();
    let out = reconcile(&fake, &chrome_only(), None, &mut ours).await;
    assert_eq!(
        out.problems,
        vec!["Chrome: samara-browser-host isn't installed next to the agent"]
    );
    assert_eq!(ours.chrome.values.len(), 3);
    assert_eq!(ours.chrome.force.len(), 1);
    assert!(fake.found(Browser::Chrome).host.is_none());
}

#[tokio::test]
async fn refused_settings_are_problems() {
    let m = Managed {
        refused: vec![Refused {
            browser: Browser::Chrome,
            why: "Chrome: bad".into(),
        }],
        ..Managed::default()
    };
    let out = round(&Fake::default(), &m, &mut Ours::default()).await;
    assert_eq!(out.problems, vec!["Chrome: bad"]);
}

#[tokio::test]
async fn an_unmanaged_browser_isnt_even_read() {
    let fake = Fake::default();
    round(&fake, &chrome_only(), &mut Ours::default()).await;
    assert_eq!(fake.reads(), vec![Browser::Chrome]);
}

#[test]
fn the_host_manifest_answers_only_the_extension() {
    let m: serde_json::Value = serde_json::from_str(&manifest()).unwrap();
    assert_eq!(m["name"], HOST_NAME);
    assert_eq!(m["path"], "/opt/samara/samara-browser-host");
    assert_eq!(m["type"], "stdio");
    assert_eq!(
        m["allowed_origins"],
        serde_json::json!([format!("chrome-extension://{ID}/")])
    );
    // A path with quotes or backslashes stays one JSON string.
    let m = host_manifest(Path::new(r#"C:\Program Files\Sam"ara\h.exe"#), ID).unwrap();
    let v: serde_json::Value = serde_json::from_str(&m).unwrap();
    assert_eq!(v["path"], r#"C:\Program Files\Sam"ara\h.exe"#);
}

fn policy(chrome: Option<(&str, &str)>, edge: Option<(&str, &str)>) -> Policy {
    let mb = |(id, url): (&str, &str)| ManagedBrowser {
        extension_id: id.into(),
        update_url: url.into(),
    };
    Policy {
        version: 7,
        browser: Some(BrowserPolicy {
            url_rules: vec![],
            manage: Some(BrowserManagement {
                chrome: chrome.map(mb),
                edge: edge.map(mb),
            }),
        }),
        ..Policy::default()
    }
}

#[test]
fn the_setting_is_checked_again_on_the_agent() {
    let m = Managed::from_policy(&policy(
        Some((ID, "")),
        Some((ID2, "https://u.example/x.xml")),
    ));
    assert_eq!(m.policy_version, 7);
    assert_eq!(
        m.chrome.as_ref().unwrap().entry(),
        format!("{ID};{CHROME_STORE}")
    );
    assert_eq!(
        m.edge.as_ref().unwrap().entry(),
        format!("{ID2};https://u.example/x.xml")
    );
    assert!(m.refused.is_empty());
    assert_eq!(
        Managed::from_policy(&policy(None, Some((ID, ""))))
            .edge
            .unwrap()
            .update_url,
        EDGE_STORE
    );
    // No browser section, or no manage: off.
    assert!(!Managed::from_policy(&Policy::default()).is_on());
    assert!(!Managed::from_policy(&policy(None, None)).is_on());

    for bad_id in [
        "",
        "obefcpabjbpggpgcdomaniopjclhlpp",   // 31
        "obefcpabjbpggpgcdomaniopjclhlppjj", // 33
        "obefcpabjbpggpgcdomaniopjclhlppz",  // z isn't a-p
        "OBEFCPABJBPGGPGCDOMANIOPJCLHLPPJ",
        "obefcpabjbpggpgcdomaniopjclhlp;j",
    ] {
        let m = Managed::from_policy(&policy(Some((bad_id, "")), None));
        assert!(m.chrome.is_none(), "{bad_id}");
        assert_eq!(m.refused.len(), 1, "{bad_id}");
        assert_eq!(m.refused[0].browser, Browser::Chrome);
    }
    // One byte over the limit.
    let long = format!("https://u.example/{}", "a".repeat(MAX_UPDATE_URL - 17));
    assert_eq!(long.len(), MAX_UPDATE_URL + 1);
    for bad_url in [
        "http://u.example/x",
        "https://u.example/x;y",
        "https://u.example/x\"",
        "https://u.example/x\\y",
        "https://u.example/a b",
        "https://u.example/a\nb",
        "https://user@u.example/x",
        "https://u.example/x#f",
        "file:///etc/passwd",
        "https://",
        "not a url",
        long.as_str(),
    ] {
        let m = Managed::from_policy(&policy(None, Some((ID, bad_url))));
        assert!(m.edge.is_none(), "{bad_url}");
        assert!(
            m.refused[0].why.starts_with("Edge: the update URL"),
            "{bad_url}"
        );
    }
    // Exactly at the limit is fine.
    let at = format!("https://u.example/{}", "a".repeat(MAX_UPDATE_URL - 18));
    assert_eq!(at.len(), MAX_UPDATE_URL);
    assert!(
        Managed::from_policy(&policy(None, Some((ID, &at))))
            .edge
            .is_some()
    );
}

#[test]
fn health_reports_repairs_once_and_problems_while_they_last() {
    let h = Health::default();
    let state = |h: &Health| h.check().state();
    assert_eq!(state(&h), CheckState::NotApplicable);
    let c = h.check();
    assert_eq!(c.id, CHECK_ID);
    assert_eq!(c.severity(), Severity::High);
    h.update(Outcome {
        on: true,
        ..Outcome::default()
    });
    assert_eq!(state(&h), CheckState::Pass);
    h.update(Outcome {
        on: true,
        repairs: vec!["Chrome: X was removed".into()],
        problems: vec![],
    });
    // A clean round before the report doesn't hide the repair.
    h.update(Outcome {
        on: true,
        ..Outcome::default()
    });
    let c = h.check();
    assert_eq!(c.state(), CheckState::Fail);
    assert_eq!(c.detail, "Put back: Chrome: X was removed");
    assert_eq!(state(&h), CheckState::Pass);
    h.update(Outcome {
        on: true,
        repairs: vec![],
        problems: vec!["Chrome: can't".into()],
    });
    assert_eq!(state(&h), CheckState::Fail);
    assert_eq!(state(&h), CheckState::Fail);
    h.update(Outcome::default());
    assert_eq!(state(&h), CheckState::NotApplicable);
    // A failed removal while off still fails.
    h.update(Outcome {
        on: false,
        repairs: vec![],
        problems: vec!["Chrome: can't remove".into()],
    });
    assert_eq!(state(&h), CheckState::Fail);
    // Repairs are capped.
    h.update(Outcome {
        on: true,
        repairs: vec!["r".into(); 100],
        problems: vec![],
    });
    h.update(Outcome {
        on: true,
        repairs: vec!["r".into(); 100],
        problems: vec![],
    });
    assert_eq!(h.inner.lock().unwrap().repairs.len(), MAX_REPAIRS);
}

#[tokio::test]
async fn health_wakes_posture_only_on_a_change() {
    let h = Health::default();
    let woke = |h: &Health| {
        let h = h.clone();
        async move {
            tokio::time::timeout(Duration::from_millis(50), h.changed())
                .await
                .is_ok()
        }
    };
    let on = Outcome {
        on: true,
        ..Outcome::default()
    };
    h.update(on.clone());
    assert!(woke(&h).await);
    h.update(on.clone());
    assert!(!woke(&h).await);
    h.update(Outcome {
        on: true,
        repairs: vec!["x".into()],
        problems: vec![],
    });
    assert!(woke(&h).await);
    // Still unreported: another repair doesn't wake it again.
    h.update(Outcome {
        on: true,
        repairs: vec!["y".into()],
        problems: vec![],
    });
    assert!(!woke(&h).await);
    h.check();
    h.update(on);
    assert!(!woke(&h).await);
}

#[tokio::test]
async fn nothing_is_touched_until_a_policy_has_been_received() {
    let mut mgr = Manager::load(Fake::default()).await;
    assert!(mgr.tick(None, Some(&host())).await.is_none());
    assert!(mgr.backend.ops().is_empty());
    assert!(mgr.backend.reads().is_empty());
}

#[tokio::test]
async fn a_restart_without_the_server_keeps_management() {
    let mut mgr = Manager::load(Fake::default()).await;
    let out = mgr.tick(Some(chrome_only()), Some(&host())).await.unwrap();
    assert!(out.on);
    let fake = std::mem::take(&mut mgr.backend);
    assert_eq!(fake.record(Record::Managed), Some(chrome_only()));
    assert_eq!(
        fake.record::<Ours>(Record::Ours)
            .unwrap()
            .chrome
            .values
            .len(),
        3
    );
    fake.ops();

    // Restarted, no policy yet: the stored setting stands, and what was
    // removed meanwhile is put back.
    fake.edit(Browser::Chrome, |f| f.force.clear());
    let mut mgr = Manager::load(fake).await;
    let out = mgr.tick(None, Some(&host())).await.unwrap();
    assert!(out.on);
    assert_eq!(
        out.repairs,
        vec!["Chrome: the extension's install policy was removed"]
    );

    // A policy turning it off removes the agent's own.
    let out = mgr
        .tick(Some(Managed::default()), Some(&host()))
        .await
        .unwrap();
    assert!(!out.on);
    assert_eq!(mgr.backend.found(Browser::Chrome), Found::default());
    assert_eq!(
        mgr.backend.record(Record::Managed),
        Some(Managed::default())
    );
    assert_eq!(mgr.backend.record(Record::Ours), Some(Ours::default()));
}

#[tokio::test]
async fn records_are_written_only_when_they_change() {
    let mut mgr = Manager::load(Fake::default()).await;
    mgr.tick(Some(chrome_only()), Some(&host())).await.unwrap();
    // The setting and what was written.
    assert_eq!(*mgr.backend.saves.lock().unwrap(), 2);
    mgr.tick(Some(chrome_only()), Some(&host())).await.unwrap();
    mgr.tick(None, Some(&host())).await.unwrap();
    assert_eq!(*mgr.backend.saves.lock().unwrap(), 2);
}

#[tokio::test]
async fn a_record_that_cant_be_written_is_a_problem() {
    let mut mgr = Manager::load(Fake::default()).await;
    mgr.backend.fail("save");
    let out = mgr.tick(Some(chrome_only()), Some(&host())).await.unwrap();
    assert!(out.problems[0].starts_with("the record of what the agent set can't be written"));
    // Still remembered in memory, and written once it can be.
    mgr.backend.unfail("save");
    let out = mgr.tick(None, Some(&host())).await.unwrap();
    assert!(out.problems.is_empty(), "{out:?}");
    assert_eq!(
        mgr.backend
            .record::<Ours>(Record::Ours)
            .unwrap()
            .chrome
            .values
            .len(),
        3
    );
}

#[tokio::test]
async fn a_refused_setting_keeps_the_last_good_one() {
    let mut mgr = Manager::load(Fake::default()).await;
    mgr.tick(Some(chrome_only()), Some(&host())).await.unwrap();
    mgr.backend.ops();
    // The server sends one the agent refuses: Chrome stays managed as it
    // was, nothing is removed, and the refusal is a problem.
    let bad = Managed::from_policy(&policy(Some(("nope", "")), None));
    assert!(bad.chrome.is_none());
    let out = mgr.tick(Some(bad), Some(&host())).await.unwrap();
    assert!(out.on);
    assert_eq!(out.problems.len(), 1, "{out:?}");
    assert!(mgr.backend.ops().is_empty());
    let kept: Managed = mgr.backend.record(Record::Managed).unwrap();
    assert_eq!(kept.chrome, chrome_only().chrome);
    // Kept across a restart too.
    let fake = std::mem::take(&mut mgr.backend);
    let mut mgr = Manager::load(fake).await;
    let out = mgr.tick(None, Some(&host())).await.unwrap();
    assert!(out.on && mgr.backend.ops().is_empty());
    // A refused browser never managed before stays unmanaged.
    let mut mgr = Manager::load(Fake::default()).await;
    let bad = Managed::from_policy(&policy(None, Some((ID, "http://u.example/x"))));
    let out = mgr.tick(Some(bad), Some(&host())).await.unwrap();
    assert!(!out.on);
    assert!(mgr.backend.ops().is_empty());
    // A good setting afterwards takes over.
    let out = mgr
        .tick(Some(Managed::default()), Some(&host()))
        .await
        .unwrap();
    assert!(!out.on && out.problems.is_empty());
}

#[tokio::test]
async fn unreadable_or_garbled_records_count_as_missing() {
    let fake = Fake::default();
    fake.records
        .lock()
        .unwrap()
        .insert(Record::Managed.name(), "not = [toml".into());
    let mut mgr = Manager::load(fake).await;
    assert!(mgr.tick(None, Some(&host())).await.is_none());
}

#[test]
fn reg_output_is_parsed() {
    let out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\r\n    IncognitoModeAvailability    REG_DWORD    0x1\r\n    Some Name    REG_SZ    a;b c\r\n    Empty    REG_SZ    \r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Odd    REG_SZ    x\r\n";
    assert_eq!(
        parse_reg(out),
        vec![
            (
                "IncognitoModeAvailability".into(),
                "REG_DWORD".into(),
                "0x1".into()
            ),
            ("Some Name".into(), "REG_SZ".into(), "a;b c".into()),
            ("Empty".into(), "REG_SZ".into(), "".into()),
        ]
    );
    // The default value's name is localized; only its data matters.
    let out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\X\r\n    (Standard)    REG_SZ    C:\\ProgramData\\Samara\\chrome-host.json\r\n";
    assert_eq!(
        parse_reg(out)[0].2,
        "C:\\ProgramData\\Samara\\chrome-host.json"
    );
}

#[test]
fn plists_are_parsed() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>BrowserGuestModeEnabled</key>
	<false/>
	<key>Other</key>
	<dict><key>IncognitoModeAvailability</key><integer>9</integer></dict>
	<key>ExtensionInstallForcelist</key>
	<array>
		<string>a;https://x</string>
		<string>b;https://y</string>
	</array>
	<key>ExtensionInstallBlocklist</key>
	<array>
		<string>*</string>
	</array>
	<key>IncognitoModeAvailability</key>
	<integer>1</integer>
	<key>Neg</key>
	<integer>-1</integer>
	<key>On</key>
	<true/>
</dict>
</plist>
"#;
    let (values, force) = parse_plist(xml).unwrap();
    assert_eq!(force, vec!["a;https://x", "b;https://y"]);
    assert_eq!(values["IncognitoModeAvailability"], Val::Int(1));
    assert_eq!(values["BrowserGuestModeEnabled"], Val::Bool(false));
    assert_eq!(values["On"], Val::Bool(true));
    assert!(!values.contains_key("Neg"));
    assert_eq!(values.len(), 3);
    let (v, f) = parse_plist("<plist version=\"1.0\"><dict/></plist>").unwrap();
    assert!(v.is_empty() && f.is_empty());
    assert!(parse_plist("garbage").is_err());
    // An entity-expansion attempt is refused, not expanded.
    assert!(
        parse_plist(
            "<!DOCTYPE x [<!ENTITY a \"aaaa\">]><plist><dict><key>&a;</key><true/></dict></plist>"
        )
        .map(|(v, _)| v.is_empty())
        .unwrap_or(true)
    );
}

#[cfg(any(windows, target_os = "macos"))]
struct Dir(PathBuf);
#[cfg(any(windows, target_os = "macos"))]
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn store(name: &str) -> (Dir, crate::state::Store) {
    let dir = std::env::temp_dir().join(format!("samara-bm-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = crate::state::Store::new(dir.clone());
    store.ensure_dir().unwrap();
    (Dir(dir), store)
}

/// The real registry, under a scratch key in HKCU (CI's Windows runner).
#[cfg(windows)]
#[tokio::test]
async fn the_registry_backend_round_trips() {
    let (_d, store) = store("reg");
    let root = format!(r"HKCU\Software\SamaraTest-{}", std::process::id());
    let reg = Registry {
        root: root.clone(),
        store,
    };
    let mut ours = Ours::default();
    let out = reconcile(&reg, &chrome_only(), Some(&host()), &mut ours).await;
    let cleanup = || async {
        let _ = reg.reg(&["delete", &root, "/f"]).await;
    };
    assert!(out.problems.is_empty(), "{out:?}");
    let f = reg.read(Browser::Chrome).await.unwrap();
    assert_eq!(f.values["IncognitoModeAvailability"], Val::Dword(1));
    assert_eq!(f.values["BrowserGuestModeEnabled"], Val::Dword(0));
    assert_eq!(f.force, vec![format!("{ID};{CHROME_STORE}")]);
    assert_eq!(f.host, Some(manifest()));
    // In place.
    let out = reconcile(&reg, &chrome_only(), Some(&host()), &mut ours).await;
    assert_eq!(
        out,
        Outcome {
            on: true,
            ..Outcome::default()
        }
    );
    // Both views point at the manifest.
    for view in [View::Bit64, View::Bit32] {
        let p = reg.host_path(view, Browser::Chrome).await.unwrap().unwrap();
        assert_eq!(Path::new(&p), reg.store.path("chrome-host.json"));
    }
    // The 32-bit one removed is put back.
    reg.reg_ok_in(
        View::Bit32,
        &["delete", &reg.host_key(Browser::Chrome), "/f"],
    )
    .await
    .unwrap();
    let out = reconcile(&reg, &chrome_only(), Some(&host()), &mut ours).await;
    assert_eq!(out.repairs.len(), 1, "{out:?}");
    assert!(
        reg.host_path(View::Bit32, Browser::Chrome)
            .await
            .unwrap()
            .is_some()
    );
    // Someone else's entry at 1, and a value of another type at 2: ours
    // goes to the first number not taken by either.
    reg.apply(
        Browser::Chrome,
        &Op::RemoveForce(format!("{ID};{CHROME_STORE}")),
    )
    .await
    .unwrap();
    reg.reg_ok(&[
        "add",
        &reg.force_key(Browser::Chrome),
        "/v",
        "1",
        "/t",
        "REG_SZ",
        "/d",
        "x;https://o",
        "/f",
    ])
    .await
    .unwrap();
    reg.reg_ok(&[
        "add",
        &reg.force_key(Browser::Chrome),
        "/v",
        "2",
        "/t",
        "REG_DWORD",
        "/d",
        "5",
        "/f",
    ])
    .await
    .unwrap();
    let out = reconcile(&reg, &chrome_only(), Some(&host()), &mut ours).await;
    assert_eq!(out.repairs.len(), 1, "{out:?}");
    let entries = reg.force_entries(Browser::Chrome).await.unwrap();
    assert_eq!(entries[1], ("3".into(), format!("{ID};{CHROME_STORE}")));
    // An existing value is never overwritten.
    assert!(
        reg.reg_ok(&[
            "add",
            &reg.force_key(Browser::Chrome),
            "/v",
            "1",
            "/t",
            "REG_SZ",
            "/d",
            "y;https://o",
        ])
        .await
        .is_err()
    );
    // Records round-trip, as one hex line.
    reg.save(Record::Ours, "a = \"b;c\"\n[x]\n").await.unwrap();
    assert_eq!(
        reg.load(Record::Ours).await.unwrap().as_deref(),
        Some("a = \"b;c\"\n[x]\n")
    );
    assert_eq!(reg.load(Record::Managed).await.unwrap(), None);
    // Off: only ours goes.
    let out = reconcile(&reg, &Managed::default(), Some(&host()), &mut ours).await;
    assert!(out.problems.is_empty(), "{out:?}");
    let f = reg.read(Browser::Chrome).await.unwrap();
    assert!(f.values.is_empty());
    assert_eq!(f.force, vec!["x;https://o"]);
    assert_eq!(f.host, None);
    for view in [View::Bit64, View::Bit32] {
        assert!(
            reg.host_path(view, Browser::Chrome)
                .await
                .unwrap()
                .is_none()
        );
    }
    // Removing what's already gone is fine.
    reg.apply(Browser::Chrome, &Op::Remove("Nope".into()))
        .await
        .unwrap();
    reg.apply(Browser::Chrome, &Op::RemoveHost).await.unwrap();
    cleanup().await;
}

/// The real plutil, on files in a scratch directory.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn the_managed_preferences_backend_round_trips() {
    use std::os::unix::fs::PermissionsExt;
    let (d, store) = store("prefs");
    let mp = ManagedPrefs {
        prefs: d.0.join("Managed Preferences"),
        library: d.0.join("Library"),
        store,
    };
    // Something an MDM put there stays.
    std::fs::create_dir_all(&mp.prefs).unwrap();
    std::fs::write(
        mp.plist(Browser::Chrome),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>HomepageLocation</key><string>https://intranet</string></dict></plist>\n",
    )
    .unwrap();
    let mut ours = Ours::default();
    let m = Managed {
        chrome: Some(target(ID)),
        edge: Some(target(ID2)),
        ..Managed::default()
    };
    let out = reconcile(&mp, &m, Some(&host()), &mut ours).await;
    assert!(out.problems.is_empty(), "{out:?}");
    for b in Browser::ALL {
        let f = mp.read(b).await.unwrap();
        assert_eq!(f.values.len(), 3, "{b:?}");
        assert_eq!(f.values["BrowserGuestModeEnabled"], Val::Bool(false));
        assert_eq!(f.force.len(), 1);
        assert!(f.host.is_some());
        let mode = std::fs::metadata(mp.plist(b)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
    }
    let out = reconcile(&mp, &m, Some(&host()), &mut ours).await;
    assert_eq!(
        out,
        Outcome {
            on: true,
            ..Outcome::default()
        }
    );
    let text = std::fs::read_to_string(mp.plist(Browser::Chrome)).unwrap();
    assert!(text.contains("https://intranet"), "{text}");
    // Off: ours goes, the MDM's stays.
    let out = reconcile(&mp, &Managed::default(), Some(&host()), &mut ours).await;
    assert!(out.problems.is_empty(), "{out:?}");
    let f = mp.read(Browser::Chrome).await.unwrap();
    assert!(f.values.is_empty() && f.force.is_empty() && f.host.is_none());
    let text = std::fs::read_to_string(mp.plist(Browser::Chrome)).unwrap();
    assert!(text.contains("https://intranet"), "{text}");
    // A binary plist (as an MDM may write) reads too.
    let p = mp.plist(Browser::Edge);
    let path = p.to_str().unwrap();
    crate::posture::exec::run(
        Path::new("/usr/bin/plutil"),
        &[
            "-replace",
            "IncognitoModeAvailability",
            "-integer",
            "1",
            path,
        ],
        TOOL_TIMEOUT,
    )
    .await
    .unwrap();
    crate::posture::exec::run(
        Path::new("/usr/bin/plutil"),
        &["-convert", "binary1", path],
        TOOL_TIMEOUT,
    )
    .await
    .unwrap();
    let f = mp.read(Browser::Edge).await.unwrap();
    assert_eq!(f.values["IncognitoModeAvailability"], Val::Int(1));
    // Records are files in the data directory.
    mp.save(Record::Ours, "a = 1\n").await.unwrap();
    assert_eq!(
        mp.load(Record::Ours).await.unwrap().as_deref(),
        Some("a = 1\n")
    );
    assert_eq!(mp.load(Record::Managed).await.unwrap(), None);
}

/// Writes as root go only where nobody else could have redirected them.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn managed_preferences_refuse_symlinks_and_open_directories() {
    use std::os::unix::fs::PermissionsExt;
    let (d, store) = store("unsafe");
    let mp = ManagedPrefs {
        prefs: d.0.join("Managed Preferences"),
        library: d.0.join("Library"),
        store,
    };
    let elsewhere = d.0.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::create_dir_all(&mp.library).unwrap();
    std::fs::create_dir_all(&mp.prefs).unwrap();
    let write = Op::WriteHost(manifest());
    let set = Op::Set("BrowserGuestModeEnabled".into(), Val::Bool(false));

    // A directory on the way that's a symlink.
    std::os::unix::fs::symlink(&elsewhere, mp.library.join("Google")).unwrap();
    assert!(mp.apply(Browser::Chrome, &write).await.is_err());
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    std::fs::remove_file(mp.library.join("Google")).unwrap();

    // A world-writable one.
    let open = mp.library.join("Google");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(mp.apply(Browser::Chrome, &write).await.is_err());
    // Writable by everyone but not by the group.
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert!(mp.apply(Browser::Chrome, &write).await.is_err());
    // Group-writable by a group that isn't wheel or admin (staff, 20).
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o775)).unwrap();
    {
        use std::os::unix::fs::MetadataExt;
        let gid = std::fs::metadata(&open).unwrap().gid();
        if gid != 0 && gid != 80 {
            assert!(mp.apply(Browser::Chrome, &write).await.is_err());
        }
    }
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
    mp.apply(Browser::Chrome, &write).await.unwrap();

    // The plist itself a symlink: not read, not written through.
    let target = elsewhere.join("target.plist");
    std::fs::write(&target, "keep").unwrap();
    std::os::unix::fs::symlink(&target, mp.plist(Browser::Edge)).unwrap();
    assert!(mp.apply(Browser::Edge, &set).await.is_err());
    assert!(mp.read(Browser::Edge).await.is_err());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");

    // The base itself world-writable.
    std::fs::set_permissions(&mp.prefs, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(mp.apply(Browser::Chrome, &set).await.is_err());
    std::fs::set_permissions(&mp.prefs, std::fs::Permissions::from_mode(0o755)).unwrap();
    mp.apply(Browser::Chrome, &set).await.unwrap();
}

#[tokio::test]
async fn turning_off_touches_only_what_is_still_there() {
    let fake = Fake::default();
    let mut ours = Ours::default();
    round(&fake, &chrome_only(), &mut ours).await;
    fake.ops();
    // Someone removed the entry and the host meanwhile.
    fake.edit(Browser::Chrome, |f| {
        f.force.clear();
        f.host = None;
    });
    let out = round(&fake, &Managed::default(), &mut ours).await;
    assert!(out.problems.is_empty(), "{out:?}");
    let ops = fake.ops();
    assert!(
        ops.iter()
            .all(|(_, op)| !matches!(op, Op::RemoveForce(_) | Op::RemoveHost)),
        "{ops:?}"
    );
    assert_eq!(ours, Ours::default());
}
