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
  "td", "footer", "small", "script", "a"];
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
  check(await evaluate(`window.__xss === undefined`), "no payload executed");
  const tags = await evaluate(`[...new Set([...document.body.querySelectorAll("*")].map((e) => e.localName))]`);
  const foreign = tags.filter((t) => !ALLOWED_TAGS.includes(t));
  check(foreign.length === 0, "no payload rendered as markup" + (foreign.length ? ": " + foreign : ""));
  // The page's one link is its own single sign-on link; any other is a payload.
  check(await evaluate(`(() => { const a = document.querySelectorAll("a");
    return a.length === 1 && a[0].parentElement.id === "sso"
      && a[0].getAttribute("href") === "/auth/login"; })()`), "only link is the sign-on link");
  check(await evaluate(`document.getElementById("sso").hidden`), "no sign-on link without SSO");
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
    ["alert title", "#alerts tbody td:nth-child(3)"],
    ["alert detail", "#alerts tbody td:nth-child(5)"],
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

  // Signing out forgets the token and everything shown, and stops polling.
  await evaluate(`document.getElementById("logout").click(); true`);
  check(await evaluate(`document.getElementById("login").hidden === false`), "sign out returns to login");
  check(await evaluate(`document.querySelectorAll("#agents tr td, #alerts tr td, #checks tr td, #org option").length === 0
    && document.getElementById("tiles").childElementCount === 0`), "sign out clears the dashboard");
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

  if (shot) {
    await evaluate(`document.getElementById("token").value = ${JSON.stringify(fx.token)};
      document.getElementById("login-form").requestSubmit(); true`);
    await sleep(1500);
    await evaluate(`document.querySelector("#agents tbody tr").click(); true`);
    await sleep(1500);
    const { data } = await s("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
    writeFileSync(shot, Buffer.from(data, "base64"));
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
