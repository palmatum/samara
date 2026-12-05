// SPDX-License-Identifier: AGPL-3.0-or-later
// Browser test for the web console (boundary B4). Drives headless Chrome
// over the DevTools protocol against the fixture in
// crates/samara-e2e/tests/console_browser.rs, whose endpoint-controlled
// strings are all XSS payloads. Fails if any payload runs, if a payload is
// rendered as markup, if the CSP reports a violation, or if the token ends
// up in storage or cookies. Usage:
//   node scripts/console-browser-test.mjs <fixture.json> [screenshot.png]
// Needs Node 22+ (built-in WebSocket) and Chrome (CHROME=/path to override).
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, rmSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [fixturePath, shot] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let fx;
for (let i = 0; i < 300 && !fx; i++) {
  try { fx = JSON.parse(readFileSync(fixturePath, "utf8")); } catch { await sleep(200); }
}
if (!fx) throw new Error("fixture never appeared at " + fixturePath);

const profile = mkdtempSync(join(tmpdir(), "samara-chrome-"));
const chrome = spawn(process.env.CHROME || "google-chrome", [
  "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
  `--user-data-dir=${profile}`, "--remote-debugging-port=0", "about:blank",
], { stdio: ["ignore", "ignore", "pipe"] });
const chromeExited = new Promise((r) => chrome.once("exit", r));
// Never hang CI: give up after two minutes whatever happens.
setTimeout(() => {
  console.error("FAIL timed out");
  chrome.kill();
  rmSync(fixturePath, { force: true });
  process.exit(1);
}, 120_000).unref();
let browser;
let nextId = 1;
const pending = new Map();
const events = [];
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = nextId++;
  pending.set(id, { resolve, reject });
  browser.send(JSON.stringify({ id, method, params, sessionId }));
});

const failures = [];
// Tags the console itself creates. Anything else in the page is injected markup.
const ALLOWED_TAGS = ["header", "strong", "span", "label", "select", "option", "button", "main",
  "section", "h1", "h2", "p", "form", "input", "div", "table", "thead", "tbody", "tr", "th",
  "td", "footer", "small", "script", "a", "textarea", "code", "nav", "fieldset", "legend", "h3",
  // The static enrollment instructions.
  "h4", "ol", "li",
  // The folded-away admin token form when SSO is offered.
  "details", "summary"];
const check = (ok, what) => { if (!ok) failures.push(what); console.log((ok ? "ok   " : "FAIL ") + what); };
try {
  const wsUrl = await new Promise((resolve, reject) => {
    let buf = "";
    chrome.stderr.on("data", (d) => {
      buf += d;
      const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) resolve(m[1]);
    });
    chrome.on("exit", () => reject(new Error("chrome exited: " + buf)));
  });
  browser = new WebSocket(wsUrl);
  await new Promise((r) => browser.addEventListener("open", r));
  browser.addEventListener("message", (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
    } else if (msg.method) {
      events.push(msg);
    }
  });
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  const s = (m, p) => send(m, p, sessionId);
  await s("Page.enable"); await s("Runtime.enable"); await s("Log.enable"); await s("Network.enable");
  await s("Emulation.setDeviceMetricsOverride", { width: 1280, height: 1000, deviceScaleFactor: 1, mobile: false });
  const evaluate = async (expression) =>
    (await s("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result.value;

  await s("Page.navigate", { url: fx.url });
  await sleep(1000);
  // Sign in like a user would.
  await evaluate(`document.getElementById("token").value = ${JSON.stringify(fx.token)};
    document.getElementById("login-form").requestSubmit(); true`);
  await sleep(1500);
  // Open the device detail, which renders the hostile check titles/details.
  await evaluate(`document.querySelector("#agents tbody tr").click(); true`);
  await sleep(1500);

  check(await evaluate(`document.getElementById("dashboard").hidden === false`), "signed in, dashboard shown");
  // Tabs: one panel at a time, starting with the devices.
  const shownPanels = () => evaluate(`[...document.querySelectorAll("[role=tabpanel]")]
    .filter((p) => !p.hidden).map((p) => p.id).join()`);
  check(await shownPanels() === "tab-devices", "devices tab shown first, alone");
  check(await evaluate(`document.getElementById("tabbtn-devices").ariaSelected === "true"
    && document.getElementById("tabbtn-alerts").ariaSelected === "false"`), "selected tab marked for assistive tech");
  check(/^[1-9]\d*$/.test(await evaluate(`document.getElementById("alerts-count").textContent`)),
    "alerts tab shows the open alert count");
  check(await evaluate(`window.__xss === undefined`), "no payload executed");
  const tags = await evaluate(`[...new Set([...document.body.querySelectorAll("*")].map((e) => e.localName))]`);
  const foreign = tags.filter((t) => !ALLOWED_TAGS.includes(t));
  check(foreign.length === 0, "no payload rendered as markup" + (foreign.length ? ": " + foreign : ""));
  // The page's one link is its own single sign-on link; any other is a payload.
  check(await evaluate(`(() => { const a = document.querySelectorAll("a");
    return a.length === 1 && a[0].parentElement.id === "sso"
      && a[0].getAttribute("href") === "/auth/login"; })()`), "only link is the sign-on link");
  check(await evaluate(`document.getElementById("sso").hidden`), "no sign-on link without SSO");
  check(await evaluate(`document.getElementById("token-login").open`), "token form unfolded without SSO");
  check(await evaluate(`document.querySelectorAll("script:not([src])").length === 0`), "no inline scripts");
  // Each payload is shown literally (as text) in every place it was planted.
  // Checked per column, so a column that isn't rendered can't hide behind
  // another one showing the same payloads.
  const textOf = (sel) => evaluate(`[...document.querySelectorAll(${JSON.stringify(sel)})]
    .map((e) => e.textContent).join("\\n")`);
  for (const [where, sel] of [
    ["org picker", "#org"],
    ["device host", "#agents tbody td:nth-child(1)"],
    ["device OS", "#agents tbody td:nth-child(3)"],
    ["device agent version", "#agents tbody td:nth-child(4)"],
    ["detail title", "#detail-title"],
    ["detail meta", "#detail-meta"],
    ["check title", "#checks tbody td:nth-child(1)"],
    ["check detail", "#checks tbody td:nth-child(5)"],
    ["alert host", "#alerts tbody td:nth-child(2)"],
    ["alert title", "#alerts tbody td:nth-child(4)"],
    ["alert detail", "#alerts tbody td:nth-child(6)"],
    ["DLP finding file and user", "#dlp-findings tbody td:nth-child(4)"],
    ["DLP finding samples", "#dlp-findings tbody td:nth-child(7)"],
  ]) {
    const text = await textOf(sel);
    const missing = fx.payloads.filter((p) => !text.includes(p));
    check(missing.length === 0, `payloads shown as text in ${where}` + (missing.length ? ": missing " + missing : ""));
  }
  check(await evaluate(`document.querySelectorAll("#checks tbody tr").length >= 3`), "device checks rendered");
  check(await evaluate(`document.querySelectorAll("#alerts tbody tr").length >= 1`), "alerts rendered");
  check(await evaluate(`document.querySelectorAll("input[type=password]").length === 0`),
    "token field is not a password field (no password-manager save)");
  check(await evaluate(`localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ""`),
    "token not in storage or cookies");
  check(await evaluate(`!location.href.includes(${JSON.stringify(fx.token)})`), "token not in URL");
  const violations = events.filter((e) =>
    (e.method === "Log.entryAdded" && /Content Security Policy|Refused to/i.test(e.params.entry.text)) ||
    (e.method === "Runtime.consoleAPICalled" && e.params.type === "error") ||
    e.method === "Runtime.exceptionThrown");
  check(violations.length === 0, "no CSP violations or script errors" +
    (violations.length ? ": " + JSON.stringify(violations.map((v) => v.params)).slice(0, 500) : ""));
  // Trusted Types: HTML sinks throw at runtime, whatever the code looks like.
  check(await evaluate(`(() => { try { document.createElement("div")["inner" + "HTML"] = "<b>x</b>"; return false; }
    catch (e) { return e instanceof TypeError; } })()`), "Trusted Types block HTML sinks");

  // Admin actions (an admin token acts as owner). Each goes through the UI,
  // and what comes back (including server error text) stays inert.
  const text = (id) => evaluate(`document.getElementById(${JSON.stringify(id)}).textContent`);
  const click = (sel) => evaluate(`(() => { const b = document.querySelector(${JSON.stringify(sel)});
    if (!b || b.hidden || b.disabled) return false; b.click(); return true; })()`);

  // The device's sign-ins, every agent-supplied field a payload.
  const siFirst = `document.querySelector("#sign-ins tbody tr")`;
  check(await evaluate(`${siFirst}.children[1].textContent === "Failed sign-in"
    && ${siFirst}.children[3].textContent === "ssh"
    && [2, 4, 5].every((i) => ${JSON.stringify(fx.payloads)}.every((p) => ${siFirst}.children[i].textContent.includes(p)))`),
    "device sign-ins listed, as text");
  check(await evaluate(`window.__xss === undefined`), "no payload executed by sign-ins");

  // Per-device exceptions. The failing checks (hostile titles) are offered
  // as options, shown as text; the reason is a payload too.
  const exOptions = () => evaluate(`[...document.getElementById("ex-check").options].map((o) => o.value).join()`);
  check(await evaluate(`!document.getElementById("ex-controls").hidden
    && document.getElementById("exceptions").tBodies[0].textContent === "None."`), "exception controls shown, none yet");
  check(await exOptions() === "firewall,disk_encryption,screen_lock,antivirus", "failing required checks offered");
  const optText = await textOf("#ex-check option");
  check(fx.payloads.every((p) => optText.includes(p)), "check titles shown as text in the exception picker");
  await evaluate(`document.getElementById("ex-check").value = "disk_encryption"; true`);
  check(await click("#ex-add"), "accept button shown");
  await sleep(500);
  check(await text("action-status") === "Say why this failure is accepted."
    && await evaluate(`document.getElementById("exceptions").tBodies[0].textContent === "None."`),
    "no exception without a reason");
  await evaluate(`document.getElementById("ex-reason").value = ${JSON.stringify(fx.payloads[0])};
    document.getElementById("ex-days").value = "30"; true`);
  await click("#ex-add");
  await sleep(1500);
  const exRow = `document.querySelector("#exceptions tbody tr")`;
  check(await text("action-status") === "Accepted disk_encryption on this device."
    && await evaluate(`${exRow}.children[0].textContent === "disk_encryption"
      && ${exRow}.children[1].textContent === ${JSON.stringify(fx.payloads[0])}
      && ${exRow}.children[5].textContent === "In force"
      && ${exRow}.children[4].textContent !== "Until revoked"`), "exception listed, reason shown as text");
  check(await evaluate(`[...document.querySelectorAll("#checks tbody tr")].some((r) =>
      r.children[1].textContent === "Accepted" && r.children[4].textContent.includes("accepted on this device"))`),
    "accepted check shown as Accepted with why");
  check(await exOptions() === "firewall,screen_lock,antivirus" && await evaluate(`document.getElementById("ex-reason").value === ""`),
    "accepted check no longer offered; reason cleared");
  check(await evaluate(`window.__xss === undefined`), "no payload executed by exceptions");
  check(await click("#exceptions tbody button.danger"), "exception revoke button shown");
  await sleep(1500);
  check(await text("action-status") === "Exception revoked: disk_encryption counts again on this device."
    && await evaluate(`${exRow}.children[5].textContent.startsWith("Revoked by admin-token")
      && !${exRow}.querySelector("button")`), "exception revoked, kept on record");
  check(await exOptions() === "firewall,disk_encryption,screen_lock,antivirus", "revoked check offered again");
  check(await evaluate(`!document.getElementById("new-org").hidden
    && !document.getElementById("enroll-controls").hidden
    && !document.getElementById("compliance").hidden
    && !document.getElementById("detections").hidden
    && !document.getElementById("tabbtn-policies").hidden
    && !document.getElementById("revoke-agent").hidden`), "owner sees every admin control");
  const tabTo = async (name) => {
    const ok = await click("#tabbtn-" + name);
    check(ok && await shownPanels() === "tab-" + name, name + " tab shows its panel alone");
  };
  await tabTo("alerts");
  // Arrow keys move along the tabs.
  await evaluate(`document.getElementById("tabbtn-alerts").dispatchEvent(new KeyboardEvent("keydown",
    { key: "ArrowRight", bubbles: true })); true`);
  check(await shownPanels() === "tab-dlp", "arrow key moves to the next tab");
  await tabTo("dlp");
  check(await evaluate(`(() => { const r = document.querySelector("#dlp-findings tbody tr");
    return r.children[2].textContent === "USB" && r.children[4].textContent === "phi"
      && r.children[5].textContent.includes("us_ssn \u00d73")
      && r.children[5].textContent.includes("PHI / PII")
      && r.children[3].textContent.includes("Partly scanned")
      && r.querySelectorAll(".sample").length === 4; })()`), "DLP finding listed with its classifiers and samples");
  await tabTo("alerts");

  const buttons = (label) => evaluate(`[...document.querySelectorAll("#alerts tbody button")]
    .filter((b) => b.textContent === ${JSON.stringify(label)}).length`);
  const clickLabel = (label) => evaluate(`(() => { const b = [...document.querySelectorAll("#alerts tbody button")]
    .find((b) => b.textContent === ${JSON.stringify(label)} && !b.disabled);
    if (!b) return false; b.click(); return true; })()`);
  const unacked = await buttons("Acknowledge");
  check(await clickLabel("Acknowledge"), "acknowledge button shown");
  await sleep(1500);
  check(await text("action-status") === "Alert acknowledged.", "alert acknowledged");
  check(await evaluate(`[...document.querySelectorAll("#alerts tbody td span")].some((t) => t.textContent === "Acknowledged")`)
    && await buttons("Acknowledge") === unacked - 1, "acknowledged alert has no button");
  // Only the detection alert can be resolved by hand, not posture alerts.
  check(await buttons("Resolve") === 1, "resolve shown only for the detection alert");
  check(await evaluate(`[...document.querySelectorAll("#alerts tbody td")].some((t) => t.textContent === "Detection")`),
    "detection alert labelled");
  check(await clickLabel("Resolve"), "resolve button shown");
  await sleep(1500);
  check(await text("action-status") === "Alert resolved." && await buttons("Resolve") === 0,
    "detection alert resolved");

  await tabTo("enrollment");
  await evaluate(`document.getElementById("enroll-uses").value = "2"; true`);
  check(await click("#enroll-create"), "enrollment button shown");
  await sleep(1500);
  const enrollUrl = await evaluate(`document.getElementById("enroll-url").value`);
  check(/^https:\/\/[^/]+\/enroll\/[^?]+\?ca=/.test(enrollUrl) &&
    !(await evaluate(`document.getElementById("enroll-result").hidden`)), "enrollment URL shown once");
  check(await evaluate(`document.getElementById("enroll-url").readOnly`), "enrollment URL is read-only");
  check(!(await evaluate(`document.body.innerText`)).includes(enrollUrl.split("/enroll/")[1]),
    "enrollment token not rendered as page text");
  check(await evaluate(`[...document.querySelectorAll("#tokens tbody td")].some((t) => t.textContent === "0 / 2")`),
    "new token listed with its use limit");
  // Revoke the token just created (its row is the one with "0 / 2").
  const newRow = `[...document.querySelectorAll("#tokens tbody tr")]
    .find((r) => r.children[2] && r.children[2].textContent === "0 / 2")`;
  check(await evaluate(`(() => { const b = (${newRow})?.querySelector("button.danger");
    if (!b) return false; b.click(); return true; })()`), "token revoke button shown");
  await sleep(1500);
  check(await text("action-status") === "Enrollment token revoked." &&
    await evaluate(`(${newRow})?.children[3].textContent === "Revoked"`), "new token revoked");

  // Enrollment says where devices connect, with steps to follow.
  const port = new URL(enrollUrl).port;
  check(await text("enroll-address") === "https://localhost:" + port &&
    (await text("enroll-result")).includes("enroll -"), "enrollment shows the agent address and steps");

  // Settings: the agent address, limited to names the certificate covers.
  await tabTo("settings");
  check(await text("set-default") === "https://localhost:" + port && await text("set-names") === "localhost" &&
    await evaluate(`document.getElementById("set-agent-url").placeholder`) === "https://localhost:" + port,
    "settings show the server's address and certificate names");
  const setValueS = (id, v) => evaluate(`document.getElementById(${JSON.stringify(id)}).value = ${JSON.stringify(v)}; true`);
  for (const bad of ["https://agents.example.com", "http://localhost:" + port, fx.payloads[0]]) {
    await setValueS("set-agent-url", bad);
    await click("#set-save");
    await sleep(1000);
    check((await text("action-status")).startsWith("Failed: HTTP 422"), "agent address refused: " + bad.slice(0, 40));
  }
  await setValueS("set-agent-url", "HTTPS://LOCALHOST:" + port + "/");
  await click("#set-save");
  await sleep(1500);
  check(await text("set-msg") === "Saved. New enrollment URLs use https://localhost:" + port + "." &&
    await evaluate(`document.getElementById("set-agent-url").value`) === "https://localhost:" + port &&
    await text("enroll-address") === "https://localhost:" + port, "agent address saved, normalized");
  await setValueS("set-agent-url", "");
  await click("#set-save");
  await sleep(1500);
  check(await text("set-msg") === "Saved. New enrollment URLs use the server's address.", "agent address cleared");

  // Policies: forms for normal use, JSON for experts. Both send the same PUTs.
  await tabTo("policies");
  await sleep(500);
  const value = (id) => evaluate(`document.getElementById(${JSON.stringify(id)}).value`);
  const setValue = (id, v, ev) => evaluate(`(() => { const e = document.getElementById(${JSON.stringify(id)});
    e.value = ${JSON.stringify(v)}; ${ev ? `e.dispatchEvent(new Event(${JSON.stringify(ev)}));` : ""} return true; })()`);
  const modeOf = (label) => evaluate(`document.querySelector("#comp-checks select[aria-label=" +
    JSON.stringify(${JSON.stringify(label)}) + "]")?.value`);
  check(await evaluate(`document.querySelectorAll("#comp-checks tbody tr").length === 13
    && document.getElementById("compliance-json").hidden`), "compliance form lists every check");
  check(await click("#compliance-mode"), "compliance JSON mode offered");
  check(await evaluate(`!document.getElementById("compliance-json").hidden
    && document.getElementById("compliance-form").hidden`), "compliance JSON editor shown instead of the form");
  check((await value("compliance-json")).includes('"rules"'), "compliance rules loaded");
  await setValue("compliance-json", "{nope");
  await click("#compliance-save");
  await sleep(500);
  check((await text("compliance-msg")).startsWith("Not valid JSON"), "invalid JSON refused locally");
  // The server's rejection names the bad field: a payload, shown as text.
  await setValue("compliance-json", JSON.stringify({ rules: [], [fx.payloads[0]]: 1 }));
  await click("#compliance-save");
  await sleep(1500);
  const refusal = await text("action-status");
  check(refusal.startsWith("Failed: HTTP 422") && refusal.includes(fx.payloads[0]),
    "server rejection shown as text");
  check(await text("compliance-msg") === "", "earlier message cleared on save");
  // And the form refuses what it can't show, staying in JSON mode.
  await click("#compliance-mode");
  check((await text("compliance-msg")).startsWith("Can't switch: policy: unknown field") &&
    await evaluate(`document.getElementById("compliance-form").hidden`), "form refuses a policy it can't show");
  await setValue("compliance-json", JSON.stringify({ rules: [{ check: "firewall", mode: "ignore" }] }));
  await click("#compliance-save");
  await sleep(1500);
  const saved = await text("compliance-msg");
  check(saved.startsWith("Saved as version"), "compliance rules saved" + (saved.startsWith("Saved") ? "" : ": " + saved + " / " + await text("action-status")));
  check(await click("#compliance-mode") && await modeOf("Firewall, all platforms") === "ignore",
    "saved rule shown in the form");
  // Now through the form only.
  await evaluate(`(() => { const s = document.querySelector("#comp-checks select[aria-label=" +
    JSON.stringify("Disk encryption (BitLocker, FileVault), macOS") + "]");
    s.value = "advisory"; s.dispatchEvent(new Event("change")); return true; })()`);
  await setValue("comp-lock", "10", "input");
  await setValue("comp-min-macos", "14.6", "input");
  check((await text("compliance-msg")).startsWith("Unsaved changes"), "form edits marked unsaved");
  await click("#compliance-save");
  await sleep(1500);
  check((await text("compliance-msg")).startsWith("Saved as version"), "compliance form saved");
  check(await value("comp-lock") === "10" && await modeOf("Disk encryption (BitLocker, FileVault), macOS") === "advisory",
    "form shows the saved policy after reload");
  await click("#compliance-mode");
  const cj = JSON.parse(await value("compliance-json"));
  check(cj.max_screen_lock_secs === 600 && cj.min_os_version.macos === "14.6" &&
    cj.rules.some((r) => r.check === "disk_encryption" && r.platform === "macos" && r.mode === "advisory") &&
    cj.rules.some((r) => r.check === "firewall" && !r.platform && r.mode === "ignore") && cj.rules.length === 2,
    "form built the policy the server saved");
  await click("#compliance-mode");

  check((await textOf("#det-builtin tbody td")).includes("shadow_copy_deletion") &&
    await evaluate(`[...document.querySelectorAll("#det-builtin tbody tr")].some((r) =>
      r.textContent.includes("shadow_copy_deletion") && r.children[2].textContent === "critical")`),
    "built-in detection rules listed");
  check(await evaluate(`(() => { const r = [...document.querySelectorAll("#det-builtin tbody tr")]
    .find((r) => r.textContent.includes("certutil_download")); const box = r && r.querySelector("input");
    if (!box || !box.checked) return false; box.click(); return !box.checked; })()`), "built-in rule turned off");
  // A rule through the form. Its title is a payload: shown as text everywhere.
  check(await click("#det-add") && !(await evaluate(`document.getElementById("det-editor").hidden`)),
    "rule editor opens");
  await setValue("det-title", fx.payloads[1], "input");
  check(await value("det-id") === "script_window_xss_2_script", "rule ID made from the title");
  await setValue("det-p-executable", "a*b");
  await click("#det-apply");
  check((await text("det-editor-msg")).includes("in the middle") &&
    await evaluate(`document.querySelectorAll("#det-rules tbody td.empty").length === 1`),
    "bad pattern refused in the editor");
  check((await text("detections-msg")) !== "" && !(await click("#det-add")), "add disabled while editing");
  await click("#detections-save");
  check((await text("detections-msg")).startsWith("Add or cancel"), "save waits for the open rule");
  await setValue("det-p-executable", "*/ncat\n*\\ncat.exe");
  await click("#det-apply");
  const ruleRow = `document.querySelector("#det-rules tbody tr")`;
  check(await evaluate(`document.getElementById("det-editor").hidden
    && ${ruleRow}.children[0].textContent === ${JSON.stringify(fx.payloads[1])}`), "rule added, title shown as text");
  check((await text("detections-msg")).startsWith("Unsaved changes"), "new rule marked unsaved");
  await click("#detections-save");
  await sleep(1500);
  const savedD = await text("detections-msg");
  check(savedD === "Saved as version 1.", "detection rules saved from the form" + (savedD ? ": " + savedD : ""));
  check(await evaluate(`${ruleRow}.children[0].textContent === ${JSON.stringify(fx.payloads[1])}
    && ${ruleRow}.children[3].textContent === "Process starts: executable */ncat or *\\\\ncat.exe"`),
    "saved rule reloaded from the server, as text");
  // Edit it into a file rule.
  check(await evaluate(`(() => { const b = [...${ruleRow}.querySelectorAll("button")].find((b) => b.textContent === "Edit");
    if (!b) return false; b.click(); return true; })()`), "edit button shown");
  check(await value("det-title") === fx.payloads[1] && await value("det-id") === "script_window_xss_2_script",
    "editor opens with the rule");
  await setValue("det-kind", "file", "change");
  check(await evaluate(`document.getElementById("det-process").hidden && !document.getElementById("det-file").hidden`),
    "file fields replace process fields");
  await setValue("det-f-path", "*.pem");
  await evaluate(`document.getElementById("det-f-op-delete").click(); true`);
  await click("#det-apply");
  await click("#detections-save");
  await sleep(1500);
  check(await text("detections-msg") === "Saved as version 2.", "edited rule saved");
  check(await click("#detections-mode"), "detection JSON mode offered");
  const dj = JSON.parse(await value("detections-json"));
  check(JSON.stringify(dj) === JSON.stringify({ disabled_builtin: ["certutil_download"], rules: [{
    id: "script_window_xss_2_script", title: fx.payloads[1], severity: "medium",
    file: { path: ["*.pem"], operation: ["delete"] } }] }), "form built the detection policy the server saved");
  await setValue("detections-json", JSON.stringify({ rules: [{ id: "x", title: "t", severity: "high", process: { executable: ["a*b"] } }] }));
  await click("#detections-save");
  await sleep(1500);
  check((await text("action-status")).startsWith("Failed: HTTP 422"), "invalid detection rule refused");
  await setValue("detections-json", JSON.stringify({ disabled_builtin: ["certutil_download"], rules: [{ id: "ncat", title: "Netcat",
    severity: "medium", process: { executable: ["*/ncat"] } }] }));
  await click("#detections-save");
  await sleep(1500);
  check(await text("detections-msg") === "Saved as version 3.", "detection rules saved as JSON");
  check(await click("#detections-mode") &&
    await evaluate(`${ruleRow}.children[1].textContent === "ncat"`), "JSON edits shown in the form");
  // Sign-in rules: the built-in one on repeated failures, and one of our own.
  check(await evaluate(`[...document.querySelectorAll("#det-builtin tbody tr")].some((r) =>
      r.textContent.includes("failed_sign_ins") && r.children[3].textContent ===
      "Sign-ins: Failed sign-in or Failed switch; 5 within 10 minutes on one device")`), "built-in sign-in rule listed");
  await click("#det-add");
  await setValue("det-title", "Root over SSH", "input");
  await setValue("det-kind", "sign_in", "change");
  check(await evaluate(`document.getElementById("det-process").hidden && document.getElementById("det-file").hidden
    && !document.getElementById("det-sign-in").hidden`), "sign-in fields replace the others");
  await evaluate(`document.getElementById("det-s-kind-logon").click(); true`);
  await setValue("det-s-user", "root");
  await setValue("det-s-method", "ssh");
  await setValue("det-s-at-least", "3");
  await click("#det-apply");
  check((await text("det-editor-msg")).startsWith("Give both a count"), "a count without a window refused");
  await setValue("det-s-within", "5");
  await click("#det-apply");
  await click("#detections-save");
  await sleep(1500);
  check(await text("detections-msg") === "Saved as version 4.", "sign-in rule saved");
  const siRow = `[...document.querySelectorAll("#det-rules tbody tr")].find((r) => r.children[1].textContent === "root_over_ssh")`;
  check(await evaluate(`${siRow}.children[3].textContent ===
    "Sign-ins: Signed in; user root; via ssh; 3 within 5 minutes on one device"`), "sign-in rule reloaded and described");
  check(await evaluate(`(() => { const b = [...${siRow}.querySelectorAll("button")].find((b) => b.textContent === "Edit");
    b.click(); return document.getElementById("det-kind").value === "sign_in"
      && document.getElementById("det-s-kind-logon").checked && !document.getElementById("det-s-kind-lock").checked
      && document.getElementById("det-s-user").value === "root" && document.getElementById("det-s-within").value === "5"; })()`),
    "sign-in rule opens in the editor");
  await click("#det-cancel");

  // Baselines: loading one fills the forms (nothing saved) for review.
  check(await evaluate(`!document.getElementById("baselines").hidden
    && [...document.getElementById("baseline").options].map((o) => o.textContent).length === 2`), "baselines offered");
  await setValue("baseline", "1", "change");
  check((await text("baseline-desc")).startsWith("HIPAA Security Rule (45 CFR Part 164"), "framework named");
  const ruleIds0 = () => evaluate(`[...document.querySelectorAll("#det-rules tbody tr")].map((r) => r.children[1].textContent)`);
  const reqState = (id) => evaluate(`[...document.querySelectorAll("#fw-reqs tbody tr")]
    .find((r) => r.children[0].firstChild.textContent === ${JSON.stringify(id)})?.children[3].textContent`);
  check(await evaluate(`[...document.querySelectorAll("#fw-reqs tbody tr")].some((r) =>
    r.children[0].textContent === "164.312(a)(2)(iv)Encryption and decryption"
    && r.children[2].textContent.includes("Disk encryption"))`), "requirements listed with the CFR section, title and what covers it");
  // The org saved a 10 minute lock earlier, but doesn't require the check.
  check((await reqState("164.312(a)(2)(iii)")).startsWith("Partly"), "requirement the org's policy half covers shown as partly in place");
  check(await reqState("164.312(c)(1)") === "Not set up", "requirement the org's policy lacks shown as not set up");
  const versionsBefore = [await text("compliance-msg"), await text("detections-msg")];
  // Requirements can be added one item at a time, or all at once.
  const addBtn = (label) => click(`#fw-reqs button[aria-label=${JSON.stringify(label)}]`);
  check(!(await evaluate(`!!document.querySelector("#fw-reqs button[aria-label='Add Screen lock time limit']")`)),
    "no Add button for an item already in place");
  check(await addBtn("Add Screen lock"), "Add button for a missing check");
  check(await reqState("164.312(a)(2)(iii)") === "In place" && await modeOf("Screen lock, Windows") === "required"
    && await modeOf("Screen lock, macOS") === "required", "one check added on its own");
  check((await text("baseline-msg")).startsWith("Added Screen lock.") && (await text("compliance-msg")).startsWith("Unsaved"),
    "adding says what changed, unsaved");
  check(await modeOf("Secure Boot, Windows") !== "required", "nothing else added");
  // A looser setting is tightened to the baseline's; a stricter one is kept.
  await setValue("comp-lock", "20", "input");
  check(await addBtn("Add Screen lock time limit") && await value("comp-lock") === "10", "a looser setting tightened");
  // The view can lag the form (edited, no event yet): adding reads the form
  // as it is and still never weakens it.
  await setValue("comp-lock", "30", "input");
  await setValue("comp-lock", "5");
  check(await addBtn("Add Screen lock time limit") && await value("comp-lock") === "5", "a stricter setting kept");
  const tpm = `document.querySelector("#comp-checks select[aria-label='TPM, Windows']")`;
  const setTpm = (v, ev) => evaluate(`${tpm}.value = ${JSON.stringify(v)};
    ${ev ? `${tpm}.dispatchEvent(new Event("change"));` : ""} true`);
  const tpmOffered = () => evaluate(`!!document.querySelector("#fw-reqs button[aria-label='Add TPM']")`);
  // With no rule the server's default applies, which is at least advisory.
  check(await modeOf("TPM, Windows") === "" && !(await tpmOffered()), "a check left to its default meets an advisory baseline");
  await setTpm("ignore", true);
  check(await tpmOffered(), "an ignored check offered");
  await setTpm("");
  check(await addBtn("Add TPM") && await modeOf("TPM, Windows") === ""
    && (await text("baseline-msg")).startsWith("Nothing to add"), "the default isn't replaced by an advisory rule");
  await setTpm("ignore", true);
  await setTpm("required");
  check(await addBtn("Add all for 164.312(a)(2)(iv)"), "Add all button for a requirement");
  check(await reqState("164.312(a)(2)(iv)") === "In place" && await modeOf("TPM, Windows") === "required"
    && await value("comp-lock") === "5", "adding never weakens a stricter check or setting");
  check(await reqState("164.312(c)(1)") === "Not set up" && await addBtn("Add all for 164.312(c)(1)")
    && await reqState("164.312(c)(1)") === "In place", "a whole requirement added at once");
  check((await text("detections-msg")).startsWith("Unsaved")
    && (await ruleIds0()).includes("backup_catalog_deleted"), "its detection rule added, unsaved");
  check(await evaluate(`(async () => (await (await fetch("/api/v1/orgs/" + ${JSON.stringify(fx.org)} + "/detections",
    { headers: { Authorization: "Bearer " + ${JSON.stringify(fx.token)} } })).json()).policy.rules.length)()`) === 2,
    "adding saves nothing");
  // Data loss rules from a baseline are added the same way.
  const dlpIds = () => evaluate(`[...document.querySelectorAll("#dlp-rules tbody tr")].map((r) => r.children[0].children[0].textContent)`);
  check(await reqState("164.310(d)(1)") !== "In place" && await addBtn("Add ePHI leaving devices"), "Add button for a data loss rule");
  check((await dlpIds()).includes("dlp_ephi") && (await text("dlp-msg")).startsWith("Unsaved")
    && (await text("baseline-msg")).startsWith("Added ePHI leaving devices."), "data loss rule added, unsaved");
  check(await addBtn("Add ePHI leaving devices") === false, "and no longer offered");
  check(await click("#baseline-load"), "load baseline button shown");
  check((await text("baseline-msg")).startsWith("Loaded HIPAA") &&
    (await text("baseline-msg")).includes("15 detection rules added (4 already present), 3 data loss rules added (1 already present)"),
    "baseline loaded into the forms");
  check(await evaluate(`[...document.querySelectorAll("#dlp-rules tbody tr")].find((r) =>
    r.children[0].children[0].textContent === "dlp_secrets")?.children[0].textContent.includes("Supports 164.")`),
    "data loss rules show the controls they support");
  // A data loss rule with the baseline's id but a lower severity isn't the baseline's.
  const editDlp = (id, sev) => evaluate(`(() => { const r = [...document.querySelectorAll("#dlp-rules tbody tr")]
    .find((r) => r.children[0].children[0].textContent === ${JSON.stringify(id)});
    const b = r && [...r.querySelectorAll("button")].find((b) => b.textContent === "Edit");
    if (!b) return false; b.click(); document.getElementById("dlp-r-severity").value = ${JSON.stringify(sev)};
    document.getElementById("dlp-rule-apply").click(); return document.getElementById("dlp-rule-editor").hidden; })()`);
  check(await editDlp("dlp_secrets", "low") && (await reqState("164.312(a)(1)")).startsWith("Partly"),
    "an edited baseline data loss rule doesn't count as in place");
  // Adding it then keeps the organization's own rule with that id.
  const dlpCount = (await dlpIds()).length;
  check(await addBtn("Add Keys and tokens leaving devices") && (await dlpIds()).length === dlpCount
    && (await text("baseline-msg")).includes("Kept your own rule for Keys and tokens leaving devices"),
    "adding a data loss rule keeps the org's own rule with the same id");
  check(await editDlp("dlp_secrets", "high") && await reqState("164.312(a)(1)") === "In place", "and restoring it does");
  check(await modeOf("Secure Boot, Windows") === "required" && await value("comp-lock") === "10" &&
    await evaluate(`document.getElementById("comp-unknown").checked`), "baseline compliance settings in the form");
  check(await evaluate(`[...document.querySelectorAll("#fw-reqs tbody tr")].every((r) => r.children[3].textContent === "In place")`),
    "every requirement in place once the ruleset is loaded");
  // Weakening one check in the form shows at once.
  const sb = `document.querySelector("#comp-checks select[aria-label=" + JSON.stringify("Secure Boot, Windows") + "]")`;
  await evaluate(`${sb}.value = "advisory"; ${sb}.dispatchEvent(new Event("change")); true`);
  check((await reqState("164.312(c)(1)")).startsWith("Partly"), "a weakened check makes its requirement partly in place");
  await evaluate(`${sb}.value = "required"; ${sb}.dispatchEvent(new Event("change")); true`);
  check(await reqState("164.312(c)(1)") === "In place", "and restoring it puts it back in place");
  // A general required rule doesn't stand in for a per-platform one: only the
  // latter makes an unreported check count against the device.
  const sbAll = `document.querySelector("#comp-checks select[aria-label=" + JSON.stringify("Secure Boot, all platforms") + "]")`;
  await evaluate(`${sbAll}.value = "required"; ${sbAll}.dispatchEvent(new Event("change"));
    ${sb}.value = ""; ${sb}.dispatchEvent(new Event("change")); true`);
  check((await reqState("164.312(c)(1)")).startsWith("Partly"), "a general rule doesn't count for a per-platform one");
  await evaluate(`${sbAll}.value = ""; ${sbAll}.dispatchEvent(new Event("change"));
    ${sb}.value = "required"; ${sb}.dispatchEvent(new Event("change")); true`);
  check(await reqState("164.312(c)(1)") === "In place", "per-platform rule restored");
  // A rule with the baseline's id but different patterns isn't the baseline's rule.
  const editRule = (id) => evaluate(`(() => { const r = [...document.querySelectorAll("#det-rules tbody tr")]
    .find((r) => r.children[1].textContent === ${JSON.stringify(id)});
    const b = r && [...r.querySelectorAll("button")].find((b) => b.textContent === "Edit");
    if (!b) return false; b.click(); return true; })()`);
  const killPats = await (editRule("samara_agent_killed").then(() => value("det-p-command_line")));
  await setValue("det-p-command_line", "*never-matches*");
  await click("#det-apply");
  check((await reqState("164.312(b)")).startsWith("Partly"), "an edited baseline rule doesn't count as in place");
  await editRule("samara_agent_killed");
  await setValue("det-p-command_line", killPats);
  await click("#det-apply");
  check(await reqState("164.312(b)") === "In place", "and restoring its patterns does");
  // Settings count too, not just checks.
  await setValue("comp-lock", "", "input");
  check((await reqState("164.312(a)(2)(iii)")).startsWith("Partly"), "clearing the screen lock makes automatic logoff partly in place");
  await setValue("comp-lock", "10", "input");
  check(await reqState("164.312(a)(2)(iii)") === "In place", "and setting it again puts it back");
  const ruleIds = () => evaluate(`[...document.querySelectorAll("#det-rules tbody tr")].map((r) => r.children[1].textContent)`);
  const ids = await ruleIds();
  check(ids[0] === "ncat" && ids.includes("samara_agent_killed") && ids.length === 21,
    "baseline rules added after the org's own");
  check(await evaluate(`[...document.querySelectorAll("#det-rules tbody tr")].find((r) =>
    r.children[1].textContent === "samara_agent_killed").children[0].textContent.includes("Supports 164.")`),
    "rules show the controls they support");
  check((await text("compliance-msg")).startsWith("Unsaved") && (await text("detections-msg")).startsWith("Unsaved")
    && versionsBefore.every((v) => v.startsWith("Saved") || v.startsWith("Version")), "baseline not saved by loading");
  check(await evaluate(`(async () => (await (await fetch("/api/v1/orgs/" + ${JSON.stringify(fx.org)} + "/detections",
    { headers: { Authorization: "Bearer " + ${JSON.stringify(fx.token)} } })).json()).policy.rules.length)()`) === 2,
    "server still has the org's own rules only");
  await click("#compliance-save");
  await sleep(1500);
  await click("#detections-save");
  await sleep(1500);
  check((await text("compliance-msg")).startsWith("Saved as version") && await text("detections-msg") === "Saved as version 5.",
    "baseline saved");
  check((await ruleIds()).length === 21 && await modeOf("Secure Boot, Windows") === "required", "saved baseline reloads");
  await click("#dlp-save");
  await sleep(1500);
  check((await text("dlp-msg")).startsWith("Saved as version") && (await dlpIds()).length === 5, "baseline data loss rules saved");
  check(await evaluate(`[...document.querySelectorAll("#fw-reqs tbody tr")].every((r) => r.children[3].textContent === "In place")`),
    "saved policy has every requirement in place");

  await tabTo("devices");
  await evaluate(`window.confirm = () => true; true`);
  check(await click("#revoke-agent"), "revoke device button shown");
  await sleep(1500);
  check(await text("action-status") === "Device revoked." &&
    await evaluate(`document.getElementById("revoke-agent").hidden`), "device revoked");

  // An unsaved draft and an open rule editor, which the org switch below must drop.
  // DLP rules: names from the policy are text; the form edits rules and
  // classifiers and keeps the rest of the agent policy as it was.
  await tabTo("policies");
  await sleep(500);
  const dlpText = await textOf("#dlp-rules tbody, #dlp-classifiers tbody");
  check(fx.payloads.slice(0, 3).every((p) => dlpText.includes(p)), "DLP rule and classifier names and patterns shown as text");
  check(await click("#dlp-cls-add"), "add classifier offered");
  await setValue("dlp-c-name", "Badge number", "input");
  check(await value("dlp-c-id") === "badge_number", "classifier ID made from the name");
  await setValue("dlp-c-pattern", "BADGE-(?P<v>\\d{5})");
  await click("#dlp-cls-apply");
  check(await evaluate(`document.getElementById("dlp-cls-editor").hidden
    && document.querySelectorAll("#dlp-classifiers tbody tr").length === 2`), "classifier added");
  check(await click("#dlp-rule-add"), "add rule offered");
  await setValue("dlp-r-name", "Badges out", "input");
  await click("#dlp-rule-apply");
  check(await text("dlp-rule-msg") === "Pick at least one classifier.", "rule without classifiers refused");
  check(await evaluate(`document.querySelectorAll("#dlp-r-classifiers input").length > 20`), "built-in classifiers offered");
  check(await evaluate(`(() => { const b = document.querySelector("#dlp-r-classifiers input[value=badge_number]");
    if (!b) return false; b.click(); return true; })()`), "own classifier offered in the rule");
  await click("#dlp-rule-apply");
  await click("#dlp-save");
  await sleep(1500);
  const dlpMsg = await text("dlp-msg");
  check(dlpMsg.startsWith("Saved as version"), "DLP rules saved" + (dlpMsg.startsWith("Saved") ? "" : ": " + dlpMsg + " / " + await text("action-status")));
  await click("#dlp-mode");
  const dlpSaved = JSON.parse(await value("dlp-json"));
  check(dlpSaved.collectors.join() === "process" && dlpSaved.posture_interval_secs === 600
    && dlpSaved.dlp_rules.length === 6 && dlpSaved.dlp_rules[5].detectors.join() === "badge_number"
    && dlpSaved.dlp_rules[0].name === fx.payloads[0],
    "DLP form saved its rule and kept the rest of the agent policy");
  dlpSaved.dlp_classifiers[1].pattern = "x*";
  await setValue("dlp-json", JSON.stringify(dlpSaved));
  await click("#dlp-save");
  await sleep(1500);
  const dlpRefusal = await text("action-status");
  check(dlpRefusal.startsWith("Failed: HTTP 422") && dlpRefusal.includes("matches empty text"),
    "server refusal of a classifier shown");
  await click("#dlp-load");
  await sleep(500);
  check(!(await value("dlp-json")).includes("x*"), "reload discards the refused edit");
  await click("#dlp-mode");
  check(await evaluate(`!document.getElementById("dlp-form").hidden`), "back to the DLP form");
  check(await evaluate(`window.__xss === undefined`), "no payload executed by DLP views");

  // Browser rules: their own tab, saved alone; names, patterns and
  // messages are text; the server's refusal is shown; saving the DLP rules
  // keeps them.
  await tabTo("browser");
  await sleep(500);
  const urlText = await textOf("#url-rules tbody");
  check([0, 1, 3].every((i) => urlText.includes(fx.payloads[i])), "URL rule name, pattern and message shown as text");
  check(urlText.includes("While not compliant"), "compliance condition shown");
  const urlRows = () => evaluate(`document.querySelectorAll("#url-rules tbody tr").length`);
  check(await click("#url-rule-add"), "add URL rule offered");
  await setValue("url-r-name", "Paste sites", "input");
  check(await value("url-r-id") === "paste_sites", "URL rule ID made from the name");
  await click("#url-rule-apply");
  check(await text("url-rule-msg") === "The pattern is 1-1,000 characters.", "URL rule without a pattern refused");
  await setValue("url-r-pattern", "*.paste.example");
  await click("#url-rule-apply");
  await click("#url-save");
  await sleep(1500);
  const urlRefusal = await text("action-status");
  check(urlRefusal.startsWith("Failed: HTTP 422") && urlRefusal.includes("not a host name"),
    "server refusal of a wildcard domain shown");
  await click("#url-load");
  await sleep(500);
  check(await urlRows() === 1, "reload discards the refused rule");
  await click("#url-rule-add");
  await setValue("url-r-name", "Paste sites", "input");
  await setValue("url-r-pattern", "Paste.Example");
  await setValue("url-r-when", "not_compliant");
  await click("#url-rule-apply");
  await click("#url-save");
  await sleep(1500);
  const urlMsg = await text("url-msg");
  check(urlMsg.startsWith("Saved as policy version"), "URL rules saved" + (urlMsg.startsWith("Saved") ? "" : ": " + urlMsg + " / " + await text("action-status")));
  check(await urlRows() === 2 && (await textOf("#url-rules tbody tr:nth-child(2)")).includes("paste.example"),
    "saved rule reloads in the form the browser matches");

  // Managed browsers: off by default; saved with the rules; the server's
  // refusal is shown; the store's URL reads back as empty.
  const disabled = (id) => evaluate(`document.getElementById(${JSON.stringify(id)}).disabled`);
  const ticked = (id) => evaluate(`document.getElementById(${JSON.stringify(id)}).checked`);
  check(!(await ticked("manage-chrome")) && !(await ticked("manage-edge")) && await disabled("manage-chrome-id"),
    "no browser managed by default");
  await click("#manage-chrome");
  check(!(await disabled("manage-chrome-id")), "managing Chrome opens its fields");
  await setValue("manage-chrome-id", "not-an-id", "input");
  await click("#url-save");
  await sleep(1500);
  const manageRefusal = await text("action-status");
  check(manageRefusal.startsWith("Failed: HTTP 422") && manageRefusal.includes("Chrome: an extension ID is 32 letters a-p"),
    "server refusal of a bad extension ID shown");
  await setValue("manage-chrome-id", "obefcpabjbpggpgcdomaniopjclhlppj", "input");
  await click("#manage-edge");
  await setValue("manage-edge-id", "aaaabbbbccccddddeeeeffffgggghhhh", "input");
  await setValue("manage-edge-url", "https://updates.example/samara.xml", "input");
  await click("#url-save");
  await sleep(1500);
  check((await text("url-msg")).startsWith("Saved as policy version"), "managed browsers saved");
  const browserDoc = () => evaluate(`(async () => (await (await fetch("/api/v1/orgs/" + ${JSON.stringify(fx.org)} + "/browser",
    { headers: { Authorization: "Bearer " + ${JSON.stringify(fx.token)} } })).json()))()`);
  const doc = await browserDoc();
  check(doc.manage.chrome.extension_id === "obefcpabjbpggpgcdomaniopjclhlppj"
    && doc.manage.chrome.update_url === "https://clients2.google.com/service/update2/crx"
    && doc.manage.edge.update_url === "https://updates.example/samara.xml" && doc.url_rules.length === 2,
    "managed browsers stored, with the store's URL for an empty one");
  await click("#url-load");
  await sleep(500);
  check(await ticked("manage-chrome") && await value("manage-chrome-url") === ""
    && await value("manage-edge-url") === "https://updates.example/samara.xml",
    "managed browsers reload");
  await click("#manage-edge");
  check(await disabled("manage-edge-id"), "turning Edge off closes its fields");
  await click("#url-save");
  await sleep(1500);
  check(!(await browserDoc()).manage.edge, "turning Edge off saved");

  await tabTo("policies");
  await click("#dlp-save");
  await sleep(1500);
  const kept = await browserDoc();
  check(kept.url_rules.length === 2 && kept.manage.chrome, "saving the DLP rules keeps the browser rules");
  check(await evaluate(`window.__xss === undefined`), "no payload executed by the browser tab");

  await click("#det-add");
  await setValue("det-title", "Draft rule", "input");
  await setValue("comp-lock", "3", "input");
  await setValue("det-p-executable", " padded");
  await click("#det-apply");
  check((await text("det-editor-msg")).includes("starts or ends with a space"), "pattern with an outer space refused, not trimmed");
  const orgName = fx.payloads[0] + " " + fx.payloads[2]; // names are capped at 100
  await evaluate(`document.getElementById("new-org-name").value = ${JSON.stringify(orgName)}; true`);
  check(await click("#new-org-create"), "new organization button shown");
  await sleep(1500);
  check(await text("action-status") === "Organization created." &&
    await evaluate(`document.getElementById("org").selectedOptions[0].textContent === ${JSON.stringify(orgName)}`),
    "new organization created and selected");
  await sleep(1000);
  check(await evaluate(`document.getElementById("det-editor").hidden && document.getElementById("det-title").value === ""
    && document.querySelectorAll("#det-rules tbody td.empty").length === 1
    && document.getElementById("comp-lock").value === ""
    && document.querySelectorAll("#comp-checks tbody tr").length === 13`), "org switch drops the draft and shows the new org's policies");
  // Back to the first organization: its audit log has every action above.
  await evaluate(`const o = document.getElementById("org"); o.value = ${JSON.stringify(fx.org)};
    o.dispatchEvent(new Event("change")); true`);
  await sleep(1500);
  await tabTo("audit");
  const actions = await evaluate(`[...document.querySelectorAll("#audit tbody td:nth-child(3)")].map((t) => t.textContent)`);
  for (const a of ["POST /orgs/{org}/alerts/{id}/acknowledge", "POST /orgs/{org}/enrollment-tokens",
    "POST /orgs/{org}/enrollment-tokens/{id}/revoke", "PUT /orgs/{org}/compliance",
    "POST /orgs/{org}/agents/{id}/revoke", "POST /orgs/{org}/alerts/{id}/resolve",
    "PUT /orgs/{org}/detections", "PUT /orgs/{org}/settings", "PUT /orgs/{org}/policy"]) {
    check(actions.includes(a), "audit log shows " + a);
  }
  check(await evaluate(`document.getElementById("enroll-url").value === ""
    && document.getElementById("enroll-result").hidden`), "enrollment URL forgotten on org change");
  check(await evaluate(`window.__xss === undefined`), "no payload executed by admin actions");
  const tags2 = await evaluate(`[...new Set([...document.body.querySelectorAll("*")].map((e) => e.localName))]`);
  check(tags2.every((t) => ALLOWED_TAGS.includes(t)), "admin actions render no markup");

  // A device's exceptions on screen, with a reason typed, to check
  // sign-out forgets them too.
  await tabTo("devices");
  await evaluate(`(() => { const sel = document.getElementById("org");
    sel.value = [...sel.options].find((o) => o.textContent !== ${JSON.stringify(orgName)}).value;
    sel.dispatchEvent(new Event("change")); return true; })()`);
  await sleep(1500);
  await evaluate(`document.querySelector("#agents tbody tr").click(); true`);
  await sleep(1500);
  await evaluate(`document.getElementById("ex-reason").value = "half-typed"; true`);
  // (The device was revoked above, so no new exceptions can be added.)
  check(await evaluate(`document.querySelectorAll("#exceptions tr td, #ex-check option").length > 0
    && document.getElementById("ex-controls").hidden`), "revoked device: exceptions listed, none can be added");

  // A fresh enrollment URL on screen, to check sign-out forgets it.
  await tabTo("enrollment");
  await click("#enroll-create");
  await sleep(1500);
  check((await evaluate(`document.getElementById("enroll-url").value`)).includes("/enroll/"),
    "second enrollment URL shown");

  // Signing out forgets the token and everything shown, and stops polling.
  await evaluate(`document.getElementById("logout").click(); true`);
  check(await evaluate(`document.getElementById("login").hidden === false`), "sign out returns to login");
  check(await evaluate(`document.querySelectorAll("#agents tr td, #alerts tr td, #checks tr td, #tokens tr td, #audit tr td, #org option, #dlp-findings tr td, #dlp-rules tr td").length === 0
    && document.getElementById("tiles").childElementCount === 0
    && document.getElementById("enroll-url").value === ""
    && document.getElementById("compliance-json").value === ""
    && document.getElementById("detections-json").value === ""
    && document.querySelectorAll("#det-builtin tr td, #det-rules tr td, #comp-checks tr td, #fw-reqs tr td, #baseline option").length === 0
    && ["det-title", "det-p-executable", "comp-lock", "comp-min-windows"].every((id) => document.getElementById(id).value === "")
    && document.getElementById("alerts-count").textContent === ""
    && ["set-agent-url"].every((id) => document.getElementById(id).value === "")
    && ["set-names", "set-default", "set-msg", "enroll-address"].every((id) => document.getElementById(id).textContent === "")
    && document.getElementById("set-save").hidden
    && document.querySelectorAll("#exceptions tr td, #ex-check option, #sign-ins tr td").length === 0
    && document.getElementById("ex-reason").value === ""
    && document.getElementById("ex-controls").hidden
    && document.getElementById("tabbtn-policies").hidden`), "sign out clears the dashboard");
  const before = events.filter((e) => e.method === "Network.requestWillBeSent").length;
  await sleep(6000);
  const after = events.filter((e) => e.method === "Network.requestWillBeSent").length;
  check(after === before, `no polling after sign out (${after - before} requests)`);

  // Race: a response that arrives after sign-out must not render or re-arm
  // polling. Hold the device list request, sign out, then let it through.
  await s("Fetch.enable", { patterns: [{ urlPattern: "*/agents", requestStage: "Response" }] });
  await evaluate(`document.getElementById("token").value = ${JSON.stringify(fx.token)};
    document.getElementById("login-form").requestSubmit(); true`);
  let paused;
  for (let i = 0; i < 50 && !paused; i++) {
    paused = events.find((e) => e.method === "Fetch.requestPaused");
    if (!paused) await sleep(100);
  }
  check(!!paused, "held a device list request in flight");
  await evaluate(`document.getElementById("logout").click(); true`);
  if (paused) await s("Fetch.continueRequest", { requestId: paused.params.requestId });
  await s("Fetch.disable");
  await sleep(1000);
  const held = events.filter((e) => e.method === "Network.requestWillBeSent").length;
  await sleep(6000);
  check(await evaluate(`document.querySelectorAll("#agents tr td, #alerts tr td, #org option").length === 0
    && document.getElementById("tiles").childElementCount === 0
    && document.getElementById("dashboard").hidden`), "late response after sign out is dropped");
  check(events.filter((e) => e.method === "Network.requestWillBeSent").length === held,
    "late response does not restart polling");

  // With single sign-on, a session that ends leaves SSO as the way back in
  // and the admin token folded away. The fixture has no identity provider,
  // so /auth/session is answered as if signed in; the console's next call
  // has no session cookie and gets 401, which is how an expired session looks.
  await s("Fetch.enable", { patterns: [{ urlPattern: "*/auth/session", requestStage: "Request" }] });
  await s("Page.reload");
  let faked = false;
  for (let i = 0; i < 50 && !faked; i++) {
    const p = events.find((e) => e.method === "Fetch.requestPaused" && e.params.request.url.endsWith("/auth/session"));
    if (p) {
      faked = true;
      const body = JSON.stringify({ signed_in: true, sso: true, email: "owner@example.com",
        role: "owner", orgs: null, csrf: "x".repeat(43), idle_seconds_left: 1800 });
      await s("Fetch.fulfillRequest", { requestId: p.params.requestId, responseCode: 200,
        responseHeaders: [{ name: "Content-Type", value: "application/json" }],
        body: Buffer.from(body).toString("base64") });
    } else await sleep(100);
  }
  await s("Fetch.disable");
  await sleep(1500);
  check(faked, "answered /auth/session as a signed-in SSO session");
  check(await evaluate(`document.getElementById("login").hidden === false
    && document.getElementById("dashboard").hidden
    && /Session ended/.test(document.getElementById("login-error").textContent)`), "ended SSO session returns to login");
  check(await evaluate(`document.getElementById("sso").hidden === false
    && !document.getElementById("token-login").open`), "ended SSO session offers SSO first, token folded away");

  if (shot) {
    await evaluate(`document.getElementById("token").value = ${JSON.stringify(fx.token)};
      document.getElementById("login-form").requestSubmit(); true`);
    await sleep(1500);
    await evaluate(`document.querySelector("#agents tbody tr").click(); true`);
    await sleep(1500);
    const { data } = await s("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(shot, Buffer.from(data, "base64"));
    await evaluate(`document.getElementById("tabbtn-policies").click(); true`);
    await sleep(1000);
    const policies = await s("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(shot.replace(/(\.png)?$/, "-policies.png"), Buffer.from(policies.data, "base64"));
  }
} finally {
  browser?.close();
  chrome.kill();
  await chromeExited;
  rmSync(fixturePath, { force: true }); // tells the fixture to stop
  // Chrome's helper processes can still be writing to the profile briefly.
  for (let i = 0; i < 20; i++) {
    try { rmSync(profile, { recursive: true, force: true }); break; } catch { await sleep(250); }
  }
}
if (failures.length) {
  console.error(`${failures.length} check(s) failed`);
  process.exit(1);
}
console.log("console browser test passed");
