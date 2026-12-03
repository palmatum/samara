// SPDX-License-Identifier: AGPL-3.0-or-later
//! Windows posture checks.
//!
//! A single Windows PowerShell invocation gathers every fact and prints one
//! JSON object, so we never parse localized console text. Each probe is
//! wrapped so that one failing cmdlet (e.g. no BitLocker module on Home
//! editions, no SecurityCenter2 on Server) only makes that check UNKNOWN.
//!
//! The script is a compile-time constant, passed via `-EncodedCommand`
//! (UTF-16LE base64), so nothing external is ever interpolated into it.
//! The parsers below are platform-independent and unit-tested everywhere.

use samara_proto::v1::{CheckState, PostureCheck, Severity};
use serde::Deserialize;
use serde_json::Value;

use super::{check, check_with_value, unknown};

pub const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Some PowerShell 5.1 setups serialise arrays as {"value":[...],"Count":n}.
Remove-TypeData System.Array -ErrorAction SilentlyContinue
function T([scriptblock]$b) {
  try { @{ ok = $true; value = (& $b) } } catch { @{ ok = $false; error = [string]$_.Exception.Message } }
}
function Sc2([string]$class) {
  Get-CimInstance -Namespace root/SecurityCenter2 -ClassName $class | ForEach-Object { @{ name = [string]$_.displayName; state = [int64]$_.productState } }
}
$sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$r = [ordered]@{
  firewall = T { Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { @{ name = [string]$_.Name; enabled = [string]$_.Enabled; inbound = [string]$_.DefaultInboundAction } } }
  fw_products = T { Sc2 FirewallProduct }
  bitlocker = T { $v = Get-BitLockerVolume -MountPoint $env:SystemDrive; @{ volume_status = [string]$v.VolumeStatus; protection_status = [string]$v.ProtectionStatus; percent = [double]$v.EncryptionPercentage } }
  defender = T { $s = Get-MpComputerStatus; @{ antivirus_enabled = [bool]$s.AntivirusEnabled; realtime = [bool]$s.RealTimeProtectionEnabled; signature_age_days = [int]$s.AntivirusSignatureAge; running_mode = [string]$s.AMRunningMode } }
  av_products = T { Sc2 AntiVirusProduct }
  secure_boot = T { [bool](Confirm-SecureBootUEFI) }
  tpm = T { $t = Get-Tpm; @{ present = [bool]$t.TpmPresent; ready = [bool]$t.TpmReady } }
  uac = T { $p = Get-ItemProperty -Path $sys; $v = { param($n) if ($null -eq $p.$n) { $null } else { [int]$p.$n } }; @{ lua = (& $v 'EnableLUA'); consent_admin = (& $v 'ConsentPromptBehaviorAdmin') } }
  os = T { $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; @{ version = ('{0}.{1}.{2}.{3}' -f $cv.CurrentMajorVersionNumber, $cv.CurrentMinorVersionNumber, $cv.CurrentBuild, $cv.UBR); display = [string]$cv.DisplayVersion } }
  updates = T {
    $h = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    $reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    @{ last_hotfix = [string]$h.HotFixID; days_since = $(if ($h) { [int]((Get-Date) - $h.InstalledOn).TotalDays } else { -1 }); reboot_pending = [bool]$reboot }
  }
  screen_lock = T {
    $m = (Get-ItemProperty -Path $sys -ErrorAction SilentlyContinue).InactivityTimeoutSecs
    $users = @(Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-5-21-[0-9-]+$' } | ForEach-Object {
      $pol = Get-ItemProperty "Registry::$($_.Name)\Software\Policies\Microsoft\Windows\Control Panel\Desktop" -ErrorAction SilentlyContinue
      $d = Get-ItemProperty "Registry::$($_.Name)\Control Panel\Desktop" -ErrorAction SilentlyContinue
      $get = { param($n) if ($null -ne $pol.$n) { [string]$pol.$n } else { [string]$d.$n } }
      @{ active = (& $get 'ScreenSaveActive'); secure = (& $get 'ScreenSaverIsSecure'); timeout = (& $get 'ScreenSaveTimeOut') }
    })
    @{ machine_inactivity_secs = $(if ($m) { [int]$m } else { 0 }); users = $users }
  }
}
$r | ConvertTo-Json -Depth 6 -Compress
"#;

/// Pull one probe out of the script output: `Ok(value)` or `Err(message)`.
fn probe<'a>(root: &'a Value, key: &str) -> Result<&'a Value, String> {
    let p = root
        .get(key)
        .ok_or_else(|| format!("{key}: missing from output"))?;
    if p.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(p.get("value").unwrap_or(&Value::Null))
    } else {
        Err(p
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("probe failed")
            .to_string())
    }
}

/// PowerShell unrolls single-element pipelines into a bare object and empty
/// ones into `$null`; normalise to a list.
fn many<T: for<'de> Deserialize<'de>>(v: &Value) -> Result<Vec<T>, String> {
    let items = match v {
        Value::Null => vec![],
        // PowerShell 5.1 serialises some empty CIM results as `{}`.
        Value::Object(o) if o.is_empty() => vec![],
        Value::Array(a) => a.clone(),
        // ETS-wrapped array: {"value": [...], "Count": n}
        Value::Object(o)
            if o.contains_key("Count") && o.get("value").is_some_and(Value::is_array) =>
        {
            o["value"].as_array().cloned().unwrap_or_default()
        }
        other => vec![other.clone()],
    };
    items
        .into_iter()
        .map(|i| serde_json::from_value(i).map_err(|e| e.to_string()))
        .collect()
}

fn one<T: for<'de> Deserialize<'de>>(v: &Value) -> Result<T, String> {
    serde_json::from_value(v.clone()).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
struct FirewallProfile {
    name: String,
    enabled: String,
    #[serde(default)]
    inbound: String,
}

pub fn firewall(root: &Value) -> PostureCheck {
    let (id, title, sev) = ("firewall", "Firewall", Severity::High);
    let profiles: Vec<FirewallProfile> = match probe(root, "firewall").and_then(many) {
        Ok(p) => p,
        Err(e) => return unknown(id, title, sev, &e),
    };
    if profiles.is_empty() {
        return unknown(id, title, sev, "no firewall profiles reported");
    }
    let off: Vec<&str> = profiles
        .iter()
        .filter(|p| !p.enabled.eq_ignore_ascii_case("true"))
        .map(|p| p.name.as_str())
        .collect();
    if off.is_empty() {
        let allow: Vec<&str> = profiles
            .iter()
            .filter(|p| p.inbound.eq_ignore_ascii_case("allow"))
            .map(|p| p.name.as_str())
            .collect();
        if !allow.is_empty() {
            let msg = format!(
                "Enabled, but allows all inbound connections: {}",
                allow.join(", ")
            );
            return check(id, title, sev, CheckState::Warn, &msg);
        }
        let names: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
        return check(
            id,
            title,
            sev,
            CheckState::Pass,
            &format!("Enabled: {}", names.join(", ")),
        );
    }
    // A third-party firewall commonly turns the built-in one off. That is
    // reported separately (`firewall_third_party`): Security Center entries
    // are self-registered and can outlive the product, so whether to accept
    // one instead of Windows Firewall is the org's decision, not ours.
    let mut detail = format!("Windows Firewall disabled: {}", off.join(", "));
    if let Some(p) = best_product(root, "fw_products").filter(|p| p.state & 0x1000 != 0) {
        detail.push_str(&format!("; third-party firewall registered: {}", p.name));
    }
    check(id, title, sev, CheckState::Fail, &detail)
}

/// A third-party firewall registered with Windows Security Center.
/// Advisory by default (low severity). An org that relies on one can
/// ignore `firewall` on Windows and require this check instead.
pub fn firewall_third_party(root: &Value) -> PostureCheck {
    let (id, title, sev) = (
        "firewall_third_party",
        "Third-party firewall",
        Severity::Low,
    );
    let products = match probe(root, "fw_products").and_then(many::<Sc2Product>) {
        Ok(p) => p,
        Err(e) => return unknown(id, title, sev, &e),
    };
    if let Some(p) = best(products) {
        return if p.state & 0x1000 != 0 {
            let msg = format!(
                "{} is enabled (as registered with Windows Security Center)",
                p.name
            );
            check(id, title, sev, CheckState::Pass, &msg)
        } else {
            check(
                id,
                title,
                sev,
                CheckState::Fail,
                &format!("{} is registered but disabled", p.name),
            )
        };
    }
    // None registered: irrelevant while Windows Firewall is on, a failure
    // otherwise (so requiring this check can't be passed by having neither).
    let windows_fw_on = matches!(firewall(root).state(), CheckState::Pass | CheckState::Warn);
    if windows_fw_on {
        check(
            id,
            title,
            sev,
            CheckState::NotApplicable,
            "None registered; Windows Firewall is in use",
        )
    } else {
        check(
            id,
            title,
            sev,
            CheckState::Fail,
            "No third-party firewall registered and Windows Firewall is off",
        )
    }
}

#[derive(Deserialize)]
struct BitLocker {
    volume_status: String,
    protection_status: String,
    #[serde(default)]
    percent: f64,
}

pub fn bitlocker(root: &Value) -> PostureCheck {
    let (id, title, sev) = (
        "disk_encryption",
        "Disk encryption (BitLocker)",
        Severity::High,
    );
    let v: BitLocker = match probe(root, "bitlocker").and_then(one) {
        Ok(v) => v,
        Err(e) => return unknown(id, title, sev, &e),
    };
    let detail = format!(
        "System drive: {}, protection {}, {:.0}% encrypted",
        v.volume_status, v.protection_status, v.percent
    );
    let state = match (v.volume_status.as_str(), v.protection_status.as_str()) {
        ("FullyEncrypted", "On") => CheckState::Pass,
        // Encrypted but protectors suspended (e.g. during an update), or
        // still encrypting: on the way, but not yet protected at rest.
        ("FullyEncrypted", _) | ("EncryptionInProgress", _) => CheckState::Warn,
        (
            "FullyDecrypted" | "DecryptionInProgress" | "EncryptionPaused" | "DecryptionPaused",
            _,
        ) => CheckState::Fail,
        _ => CheckState::Unknown,
    };
    check(id, title, sev, state, &detail)
}

#[derive(Deserialize)]
struct Defender {
    antivirus_enabled: bool,
    realtime: bool,
    signature_age_days: i64,
    #[serde(default)]
    running_mode: String,
}

#[derive(Deserialize)]
struct Sc2Product {
    name: String,
    state: i64,
}

/// Signatures older than this are flagged.
const MAX_SIGNATURE_AGE_DAYS: i64 = 7;

/// SecurityCenter2 productState (undocumented but stable): 0x1000 =
/// enabled, 0x10 = out of date. Prefer an enabled, up-to-date product.
/// Advisory only: stale entries from badly uninstalled products can linger.
fn best_product(root: &Value, key: &str) -> Option<Sc2Product> {
    best(probe(root, key).and_then(many).ok()?)
}

fn best(mut ps: Vec<Sc2Product>) -> Option<Sc2Product> {
    ps.sort_by_key(|p| (p.state & 0x1000 == 0, p.state & 0x10 != 0));
    ps.into_iter().next()
}

pub fn antivirus(root: &Value) -> PostureCheck {
    let (id, title, sev) = ("antivirus", "Antivirus", Severity::High);
    let defender = probe(root, "defender").and_then(one::<Defender>);
    // In passive mode (third-party AV alongside Defender for Endpoint)
    // real-time protection is off by design: judge the active product.
    if let Ok(d) = &defender
        && d.antivirus_enabled
        && (d.running_mode.is_empty() || d.running_mode == "Normal")
    {
        return if !d.realtime {
            check(
                id,
                title,
                sev,
                CheckState::Fail,
                "Microsoft Defender real-time protection is off",
            )
        } else if d.signature_age_days > MAX_SIGNATURE_AGE_DAYS {
            let msg = format!(
                "Microsoft Defender signatures are {} days old",
                d.signature_age_days
            );
            check(id, title, sev, CheckState::Warn, &msg)
        } else {
            check(
                id,
                title,
                sev,
                CheckState::Pass,
                "Microsoft Defender real-time protection is on",
            )
        };
    }
    let products = probe(root, "av_products").and_then(many::<Sc2Product>);
    match (&defender, &products) {
        (_, Ok(ps)) if !ps.is_empty() => match best_product(root, "av_products") {
            Some(p) if p.state & 0x1000 != 0 && p.state & 0x10 == 0 => check(
                id,
                title,
                sev,
                CheckState::Pass,
                &format!("{} is enabled", p.name),
            ),
            Some(p) if p.state & 0x1000 != 0 => check(
                id,
                title,
                sev,
                CheckState::Warn,
                &format!("{} is enabled but out of date", p.name),
            ),
            _ => check(
                id,
                title,
                sev,
                CheckState::Fail,
                "No antivirus product is enabled",
            ),
        },
        (Ok(_), _) => check(
            id,
            title,
            sev,
            CheckState::Fail,
            "Microsoft Defender antivirus is off",
        ),
        (Err(e), Ok(_)) => unknown(id, title, sev, e),
        (Err(e), Err(e2)) => unknown(id, title, sev, &format!("{e}; {e2}")),
    }
}

pub fn secure_boot(root: &Value) -> PostureCheck {
    let (id, title, sev) = ("secure_boot", "Secure Boot", Severity::Medium);
    match probe(root, "secure_boot").map(Value::as_bool) {
        Ok(Some(true)) => check(id, title, sev, CheckState::Pass, "Secure Boot is on"),
        Ok(Some(false)) => check(id, title, sev, CheckState::Fail, "Secure Boot is off"),
        Ok(None) => unknown(id, title, sev, "unexpected value"),
        // Thrown on legacy BIOS or without privileges.
        Err(e) => unknown(id, title, sev, &e),
    }
}

#[derive(Deserialize)]
struct Tpm {
    present: bool,
    ready: bool,
}

pub fn tpm(root: &Value) -> PostureCheck {
    let (id, title, sev) = ("tpm", "TPM", Severity::Medium);
    match probe(root, "tpm").and_then(one::<Tpm>) {
        Ok(Tpm {
            present: true,
            ready: true,
        }) => check(id, title, sev, CheckState::Pass, "TPM present and ready"),
        Ok(Tpm {
            present: true,
            ready: false,
        }) => check(
            id,
            title,
            sev,
            CheckState::Warn,
            "TPM present but not ready",
        ),
        Ok(_) => check(id, title, sev, CheckState::Fail, "No TPM found"),
        Err(e) => unknown(id, title, sev, &e),
    }
}

#[derive(Deserialize)]
struct Uac {
    /// `null` if the value is absent (the script doesn't guess a default).
    lua: Option<i64>,
    #[serde(default)]
    consent_admin: Option<i64>,
}

pub fn uac(root: &Value) -> PostureCheck {
    let (id, title, sev) = ("uac", "User Account Control", Severity::High);
    match probe(root, "uac").and_then(one::<Uac>) {
        Ok(Uac { lua: None, .. }) => unknown(id, title, sev, "EnableLUA is not set"),
        Ok(Uac { lua: Some(0), .. }) => check(
            id,
            title,
            sev,
            CheckState::Fail,
            "UAC is disabled (EnableLUA = 0)",
        ),
        // Absent ConsentPromptBehaviorAdmin means the Windows default (5).
        Ok(Uac {
            consent_admin: Some(0),
            ..
        }) => check(
            id,
            title,
            sev,
            CheckState::Warn,
            "UAC elevates administrators without prompting (ConsentPromptBehaviorAdmin = 0)",
        ),
        Ok(_) => check(id, title, sev, CheckState::Pass, "UAC is enabled"),
        Err(e) => unknown(id, title, sev, &e),
    }
}

#[derive(Deserialize)]
struct OsInfo {
    version: String,
    #[serde(default)]
    display: String,
}

/// Informational: the backend compares `value` with the org's minimum.
pub fn os_version(root: &Value) -> PostureCheck {
    let (id, title, sev) = ("os_version", "OS version", Severity::Medium);
    match probe(root, "os").and_then(one::<OsInfo>) {
        Ok(o) if super::is_dotted_version(&o.version) => {
            let detail = match o.display.as_str() {
                "" => format!("Windows {}", o.version),
                d => format!("Windows {} ({d})", o.version),
            };
            check_with_value(id, title, sev, CheckState::Pass, &detail, &o.version)
        }
        Ok(o) => unknown(
            id,
            title,
            sev,
            &format!("unexpected version {:?}", o.version),
        ),
        Err(e) => unknown(id, title, sev, &e),
    }
}

#[derive(Deserialize)]
struct Updates {
    #[serde(default)]
    last_hotfix: String,
    days_since: i64,
    reboot_pending: bool,
}

/// Last cumulative update within this many days passes; up to
/// [`MAX_UPDATE_AGE_FAIL_DAYS`] warns.
pub const MAX_UPDATE_AGE_DAYS: i64 = 35;
pub const MAX_UPDATE_AGE_FAIL_DAYS: i64 = 60;

/// `value` = days since the most recent update was installed.
pub fn os_updates(root: &Value) -> PostureCheck {
    let (id, title, sev) = ("os_updates", "OS updates", Severity::Medium);
    let u = match probe(root, "updates").and_then(one::<Updates>) {
        Ok(u) => u,
        Err(e) => return unknown(id, title, sev, &e),
    };
    if u.days_since < 0 {
        return unknown(id, title, sev, "no installed updates with a date found");
    }
    let days = u.days_since;
    let mut state = if days <= MAX_UPDATE_AGE_DAYS {
        CheckState::Pass
    } else if days <= MAX_UPDATE_AGE_FAIL_DAYS {
        CheckState::Warn
    } else {
        CheckState::Fail
    };
    let mut detail = format!("Last update {} installed {days} days ago", u.last_hotfix);
    if u.reboot_pending {
        detail.push_str("; restart required to finish installing updates");
        if state == CheckState::Pass {
            state = CheckState::Warn;
        }
    }
    check_with_value(id, title, sev, state, &detail, &days.to_string())
}

#[derive(Deserialize)]
struct LockUser {
    #[serde(default)]
    active: String,
    #[serde(default)]
    secure: String,
    #[serde(default)]
    timeout: String,
}

#[derive(Deserialize)]
struct Lock {
    machine_inactivity_secs: i64,
    #[serde(default)]
    users: Value,
}

/// Machine inactivity limit (`InactivityTimeoutSecs`) if set; otherwise the
/// password-protected screen saver of every loaded user profile (worst
/// case). `value` = idle seconds until locked, "0" = never.
pub fn screen_lock(root: &Value) -> PostureCheck {
    let (id, title, sev) = ("screen_lock", "Screen lock", Severity::Medium);
    let l = match probe(root, "screen_lock").and_then(one::<Lock>) {
        Ok(l) => l,
        Err(e) => return unknown(id, title, sev, &e),
    };
    let max = super::macos::MAX_LOCK_SECS;
    let judge = |secs: u64, detail: String| {
        let state = if secs > 0 && secs <= max {
            CheckState::Pass
        } else {
            CheckState::Fail
        };
        check_with_value(id, title, sev, state, &detail, &secs.to_string())
    };
    if l.machine_inactivity_secs > 0 {
        let secs = l.machine_inactivity_secs as u64;
        return judge(
            secs,
            format!("Machine inactivity limit locks after {secs}s"),
        );
    }
    let users: Vec<LockUser> = match many(&l.users) {
        Ok(u) => u,
        Err(e) => return unknown(id, title, sev, &e),
    };
    if users.is_empty() {
        return unknown(
            id,
            title,
            sev,
            "no machine inactivity limit and no signed-in users",
        );
    }
    let per_user: Vec<u64> = users
        .iter()
        .map(|u| {
            match (
                u.active.as_str(),
                u.secure.as_str(),
                u.timeout.parse::<u64>(),
            ) {
                ("1", "1", Ok(t)) => t,
                _ => 0,
            }
        })
        .collect();
    let worst = if per_user.contains(&0) {
        0
    } else {
        per_user.iter().copied().max().unwrap_or(0)
    };
    if worst == 0 {
        return judge(
            0,
            "A signed-in user has no password-protected screen saver".into(),
        );
    }
    judge(
        worst,
        format!("Password-protected screen saver after {worst}s"),
    )
}

/// Parse the script's stdout into checks. Unparseable output makes every
/// check UNKNOWN rather than failing the whole report.
pub fn parse(stdout: &str) -> Vec<PostureCheck> {
    // Skip anything PowerShell printed before the JSON (e.g. warnings).
    let json = stdout.find('{').map(|i| &stdout[i..]).unwrap_or("");
    let root: Value = serde_json::from_str(json.trim()).unwrap_or(Value::Null);
    vec![
        firewall(&root),
        firewall_third_party(&root),
        bitlocker(&root),
        antivirus(&root),
        secure_boot(&root),
        tpm(&root),
        uac(&root),
        os_version(&root),
        os_updates(&root),
        screen_lock(&root),
    ]
}

/// UTF-16LE + base64, as `-EncodedCommand` expects.
pub fn encode_command(script: &str) -> String {
    use base64::Engine;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(windows)]
pub async fn collect() -> Vec<PostureCheck> {
    let ps = super::exec::windows_root().join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let encoded = encode_command(SCRIPT);
    let args = [
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        encoded.as_str(),
    ];
    match super::exec::run(&ps, &args, super::WINDOWS_TIMEOUT).await {
        Ok(out) => parse(&out.stdout),
        Err(e) => {
            let msg = format!("{e:#}");
            parse("")
                .into_iter()
                .map(|c| unknown(&c.id, &c.title, c.severity(), &msg))
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn by_id(checks: &[PostureCheck], id: &str) -> CheckState {
        checks.iter().find(|c| c.id == id).unwrap().state()
    }

    const HEALTHY: &str = r#"{"fw_products":{"ok":true,"value":null},"firewall":{"ok":true,"value":[{"name":"Domain","enabled":"True"},{"name":"Private","enabled":"True"},{"name":"Public","enabled":"True"}]},"bitlocker":{"ok":true,"value":{"volume_status":"FullyEncrypted","protection_status":"On","percent":100.0}},"defender":{"ok":true,"value":{"antivirus_enabled":true,"realtime":true,"signature_age_days":0}},"av_products":{"ok":true,"value":{"name":"Windows Defender","state":397568}},"secure_boot":{"ok":true,"value":true},"tpm":{"ok":true,"value":{"present":true,"ready":true}},"uac":{"ok":true,"value":{"lua":1,"consent_admin":5}},"os":{"ok":true,"value":{"version":"10.0.26100.2314","display":"24H2"}},"updates":{"ok":true,"value":{"last_hotfix":"KB5046617","days_since":12,"reboot_pending":false}},"screen_lock":{"ok":true,"value":{"machine_inactivity_secs":900,"users":[]}}}"#;

    #[test]
    fn healthy_machine_passes_everything() {
        let checks = parse(HEALTHY);
        assert_eq!(checks.len(), 10);
        for c in &checks {
            // No third-party firewall: not applicable alongside Windows Firewall.
            let want = if c.id == "firewall_third_party" {
                CheckState::NotApplicable
            } else {
                CheckState::Pass
            };
            assert_eq!(c.state(), want, "{}: {}", c.id, c.detail);
        }
    }

    #[test]
    fn tolerates_preamble_before_json() {
        let checks = parse(&format!("WARNING: something\r\n{HEALTHY}\r\n"));
        assert_eq!(by_id(&checks, "firewall"), CheckState::Pass);
    }

    #[test]
    fn garbage_output_is_unknown_not_pass() {
        for out in ["", "not json", "{\"firewall\": 5}", "[]"] {
            for c in parse(out) {
                assert_eq!(c.state(), CheckState::Unknown, "{out:?} {}", c.id);
            }
        }
    }

    #[test]
    fn firewall_profiles() {
        let v: Value = serde_json::from_str(
            r#"{"firewall":{"ok":true,"value":[{"name":"Domain","enabled":"True"},{"name":"Public","enabled":"False"}]}}"#,
        )
        .unwrap();
        let c = firewall(&v);
        assert_eq!(c.state(), CheckState::Fail);
        assert_eq!(c.detail, "Windows Firewall disabled: Public");
        // Single profile: PowerShell emits a bare object, not an array.
        let v: Value = serde_json::from_str(
            r#"{"firewall":{"ok":true,"value":{"name":"Public","enabled":"True"}}}"#,
        )
        .unwrap();
        assert_eq!(firewall(&v).state(), CheckState::Pass);
        // GPO "NotConfigured" is not "on".
        let v: Value = serde_json::from_str(
            r#"{"firewall":{"ok":true,"value":{"name":"Public","enabled":"NotConfigured"}}}"#,
        )
        .unwrap();
        assert_eq!(firewall(&v).state(), CheckState::Fail);
        let v: Value = serde_json::from_str(r#"{"firewall":{"ok":true,"value":null}}"#).unwrap();
        assert_eq!(firewall(&v).state(), CheckState::Unknown);
    }

    fn bl(vs: &str, ps: &str) -> CheckState {
        let v = serde_json::json!({"bitlocker": {"ok": true, "value": {"volume_status": vs, "protection_status": ps, "percent": 50.0}}});
        bitlocker(&v).state()
    }

    #[test]
    fn bitlocker_states() {
        assert_eq!(bl("FullyEncrypted", "On"), CheckState::Pass);
        assert_eq!(bl("FullyEncrypted", "Off"), CheckState::Warn); // suspended
        assert_eq!(bl("EncryptionInProgress", "Off"), CheckState::Warn);
        assert_eq!(bl("FullyDecrypted", "Off"), CheckState::Fail);
        assert_eq!(bl("DecryptionInProgress", "Off"), CheckState::Fail);
        assert_eq!(bl("SomethingNew", "On"), CheckState::Unknown);
        let v = serde_json::json!({"bitlocker": {"ok": false, "error": "The term 'Get-BitLockerVolume' is not recognized"}});
        let c = bitlocker(&v);
        assert_eq!(c.state(), CheckState::Unknown);
        assert!(c.detail.contains("not recognized"));
    }

    fn av(defender: Value, products: Value) -> PostureCheck {
        antivirus(&serde_json::json!({"defender": defender, "av_products": products}))
    }

    #[test]
    fn antivirus_states() {
        let d = |en: bool, rt: bool, age: i64| serde_json::json!({"ok": true, "value": {"antivirus_enabled": en, "realtime": rt, "signature_age_days": age}});
        let none = serde_json::json!({"ok": true, "value": null});
        let err = serde_json::json!({"ok": false, "error": "Invalid namespace"});
        assert_eq!(av(d(true, true, 1), none.clone()).state(), CheckState::Pass);
        assert_eq!(
            av(d(true, false, 1), none.clone()).state(),
            CheckState::Fail
        );
        assert_eq!(
            av(d(true, true, 30), none.clone()).state(),
            CheckState::Warn
        );
        assert_eq!(
            av(d(false, false, 0), none.clone()).state(),
            CheckState::Fail
        );
        assert_eq!(
            av(d(false, false, 0), err.clone()).state(),
            CheckState::Fail
        );
        // Third-party AV took over from Defender.
        let third = |state: i64| serde_json::json!({"ok": true, "value": [{"name": "Windows Defender", "state": 393472}, {"name": "Acme AV", "state": state}]});
        let c = av(d(false, false, 0), third(266240)); // 0x41000: enabled, up to date
        assert_eq!(c.state(), CheckState::Pass);
        assert_eq!(c.detail, "Acme AV is enabled");
        assert_eq!(
            av(d(false, false, 0), third(266256)).state(),
            CheckState::Warn
        ); // 0x41010
        assert_eq!(
            av(d(false, false, 0), third(262144)).state(),
            CheckState::Fail
        ); // disabled
        // Defender in passive mode next to a third-party AV: judge the AV.
        let passive = serde_json::json!({"ok": true, "value": {"antivirus_enabled": true, "realtime": false, "signature_age_days": 0, "running_mode": "Passive Mode"}});
        assert_eq!(av(passive.clone(), third(266240)).state(), CheckState::Pass);
        assert_eq!(av(passive, none.clone()).state(), CheckState::Fail);
        // Two enabled products, the first out of date: the current one wins.
        let two = serde_json::json!({"ok": true, "value": [{"name": "Old AV", "state": 266256}, {"name": "Acme AV", "state": 266240}]});
        assert_eq!(av(d(false, false, 0), two).detail, "Acme AV is enabled");
        // Defender cmdlets broken and no SecurityCenter2 (Server SKUs).
        let derr = serde_json::json!({"ok": false, "error": "Get-MpComputerStatus failed"});
        assert_eq!(av(derr.clone(), err).state(), CheckState::Unknown);
        assert_eq!(av(derr, none).state(), CheckState::Unknown);
    }

    #[test]
    fn boot_tpm_uac() {
        let j = |k: &str, v: Value| serde_json::json!({k: {"ok": true, "value": v}});
        assert_eq!(
            secure_boot(&j("secure_boot", true.into())).state(),
            CheckState::Pass
        );
        assert_eq!(
            secure_boot(&j("secure_boot", false.into())).state(),
            CheckState::Fail
        );
        let unsupported = serde_json::json!({"secure_boot": {"ok": false, "error": "Cmdlet not supported on this platform"}});
        assert_eq!(secure_boot(&unsupported).state(), CheckState::Unknown);
        let t = |p: bool, r: bool| {
            tpm(&j("tpm", serde_json::json!({"present": p, "ready": r}))).state()
        };
        assert_eq!(t(true, true), CheckState::Pass);
        assert_eq!(t(true, false), CheckState::Warn);
        assert_eq!(t(false, false), CheckState::Fail);
        let u = |lua: i64, consent: i64| {
            uac(&j(
                "uac",
                serde_json::json!({"lua": lua, "consent_admin": consent}),
            ))
            .state()
        };
        assert_eq!(u(1, 5), CheckState::Pass);
        assert_eq!(u(0, 5), CheckState::Fail);
        assert_eq!(u(1, 0), CheckState::Warn); // silent elevation
        assert_eq!(uac(&j("uac", 1.into())).state(), CheckState::Unknown);
        // Absent values: EnableLUA unknown (no guessing), consent default.
        let absent = |v: Value| uac(&j("uac", v)).state();
        assert_eq!(
            absent(serde_json::json!({"lua": null, "consent_admin": 5})),
            CheckState::Unknown
        );
        assert_eq!(
            absent(serde_json::json!({"lua": 1, "consent_admin": null})),
            CheckState::Pass
        );
    }

    #[test]
    fn firewall_third_party_and_inbound() {
        let fw = |enabled: &str, inbound: &str| serde_json::json!({"ok": true, "value": [{"name": "Domain", "enabled": "True", "inbound": "Block"}, {"name": "Public", "enabled": enabled, "inbound": inbound}]});
        let v = serde_json::json!({"firewall": fw("True", "Allow")});
        assert_eq!(firewall(&v).state(), CheckState::Warn);
        let v = serde_json::json!({"firewall": fw("True", "NotConfigured")});
        assert_eq!(firewall(&v).state(), CheckState::Pass);
        // Windows Firewall off, but an enabled third-party firewall is registered.
        let products = |state: i64| serde_json::json!({"ok": true, "value": {"name": "Acme Firewall", "state": state}});
        let v =
            serde_json::json!({"firewall": fw("False", "Block"), "fw_products": products(266240)});
        // Windows Firewall itself still fails; the org decides whether the
        // registered product is acceptable via `firewall_third_party`.
        let c = firewall(&v);
        assert_eq!(c.state(), CheckState::Fail);
        assert!(c.detail.contains("Acme Firewall"));
        assert_eq!(firewall_third_party(&v).state(), CheckState::Pass);
        let v =
            serde_json::json!({"firewall": fw("False", "Block"), "fw_products": products(262144)});
        assert_eq!(firewall(&v).state(), CheckState::Fail);
        assert_eq!(firewall_third_party(&v).state(), CheckState::Fail);
        let v = serde_json::json!({"firewall": fw("False", "Block"), "fw_products": {"ok": false, "error": "Invalid namespace"}});
        assert_eq!(firewall(&v).state(), CheckState::Fail);
        assert_eq!(firewall_third_party(&v).state(), CheckState::Unknown);
        // None registered: n/a while Windows Firewall is on, else FAIL.
        let none = serde_json::json!({"ok": true, "value": {}});
        let v = serde_json::json!({"firewall": fw("True", "Block"), "fw_products": none});
        assert_eq!(firewall_third_party(&v).state(), CheckState::NotApplicable);
        let v = serde_json::json!({"firewall": fw("False", "Block"), "fw_products": none});
        assert_eq!(firewall_third_party(&v).state(), CheckState::Fail);
    }

    #[test]
    fn ets_wrapped_arrays_are_unwrapped() {
        let v = serde_json::json!({"firewall": {"ok": true, "value": {"value": [{"name": "Public", "enabled": "True"}], "Count": 1}}});
        assert_eq!(firewall(&v).state(), CheckState::Pass);
    }

    #[test]
    fn os_version_and_updates() {
        let checks = parse(HEALTHY);
        let v = checks.iter().find(|c| c.id == "os_version").unwrap();
        assert_eq!(
            (v.value.as_str(), v.detail.as_str()),
            ("10.0.26100.2314", "Windows 10.0.26100.2314 (24H2)")
        );
        let bad =
            serde_json::json!({"os": {"ok": true, "value": {"version": "10.0..", "display": ""}}});
        assert_eq!(os_version(&bad).state(), CheckState::Unknown);

        let up = |days: i64, reboot: bool| {
            os_updates(
                &serde_json::json!({"updates": {"ok": true, "value": {"last_hotfix": "KB1", "days_since": days, "reboot_pending": reboot}}}),
            )
        };
        assert_eq!(up(10, false).state(), CheckState::Pass);
        assert_eq!(up(10, false).value, "10");
        assert_eq!(up(10, true).state(), CheckState::Warn);
        assert_eq!(up(45, false).state(), CheckState::Warn);
        assert_eq!(up(90, false).state(), CheckState::Fail);
        assert_eq!(up(-1, false).state(), CheckState::Unknown);
    }

    #[test]
    fn screen_lock_states() {
        let lock = |machine: i64, users: Value| {
            screen_lock(
                &serde_json::json!({"screen_lock": {"ok": true, "value": {"machine_inactivity_secs": machine, "users": users}}}),
            )
        };
        let user = |active: &str, secure: &str, timeout: &str| serde_json::json!({"active": active, "secure": secure, "timeout": timeout});
        assert_eq!(lock(600, Value::Null).state(), CheckState::Pass);
        assert_eq!(lock(3600, Value::Null).state(), CheckState::Fail);
        assert_eq!(lock(3600, Value::Null).value, "3600");
        assert_eq!(lock(0, Value::Null).state(), CheckState::Unknown);
        assert_eq!(lock(0, user("1", "1", "600")).state(), CheckState::Pass); // single user: bare object
        let c = lock(
            0,
            serde_json::json!([user("1", "1", "600"), user("1", "0", "600")]),
        );
        assert_eq!((c.state(), c.value.as_str()), (CheckState::Fail, "0"));
        assert_eq!(
            lock(0, serde_json::json!([user("1", "1", "1200")])).state(),
            CheckState::Fail
        );
        assert_eq!(
            lock(0, serde_json::json!([user("", "", "")])).state(),
            CheckState::Fail
        );
    }

    /// Shapes captured from Windows 11 and PowerShell 5.1:
    /// `fw_products` as `{}`, string "True" booleans, users with no screen
    /// saver configured. Every check must yield a definite state.
    #[test]
    fn real_windows_11_output() {
        let out = r#"{"firewall":{"value":[{"name":"Domain","inbound":"Block","enabled":"True"},{"name":"Private","inbound":"Block","enabled":"True"},{"name":"Public","inbound":"Block","enabled":"True"}],"ok":true},"fw_products":{"value":{},"ok":true},"bitlocker":{"value":{"volume_status":"FullyDecrypted","protection_status":"Off","percent":0},"ok":true},"defender":{"value":{"running_mode":"Normal","antivirus_enabled":true,"signature_age_days":0,"realtime":true},"ok":true},"av_products":{"value":{"state":397568,"name":"Windows Defender"},"ok":true},"secure_boot":{"value":true,"ok":true},"tpm":{"value":{"present":true,"ready":true},"ok":true},"uac":{"value":{"consent_admin":5,"lua":1},"ok":true},"os":{"value":{"version":"10.0.26100.4061","display":"24H2"},"ok":true},"updates":{"value":{"days_since":13,"last_hotfix":"KB5058411","reboot_pending":false},"ok":true},"screen_lock":{"value":{"users":[{"secure":"","active":"1","timeout":""}],"machine_inactivity_secs":0},"ok":true}}"#;
        let checks = parse(out);
        use CheckState::*;
        for (id, want) in [
            ("firewall", Pass),
            ("firewall_third_party", NotApplicable),
            ("disk_encryption", Fail),
            ("antivirus", Pass),
            ("secure_boot", Pass),
            ("tpm", Pass),
            ("uac", Pass),
            ("os_version", Pass),
            ("os_updates", Pass),
            ("screen_lock", Fail),
        ] {
            assert_eq!(by_id(&checks, id), want, "{id}");
        }
        assert!(many::<Value>(&serde_json::json!({})).unwrap().is_empty());
    }

    #[test]
    fn encoded_command_is_utf16le_base64() {
        // Reference value: [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Get-Date"))
        assert_eq!(encode_command("Get-Date"), "RwBlAHQALQBEAGEAdABlAA==");
    }
}
