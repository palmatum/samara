// SPDX-License-Identifier: AGPL-3.0-or-later
// Browser test for the extension (extension/, docs/browser.md): loads it
// into headless Chrome with a stand-in for samara-browser-host, and checks
// that the browser itself blocks what the rules say, in the URL forms a
// plain prefix would miss, that compliance rules follow the agent's
// answer and fail closed, and that the block page shows the agent's
// strings as text. Usage:
//   node scripts/extension-browser-test.mjs
// Needs Node 22+ and Chrome (CHROME=/path to override). Linux and macOS.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const extDir = resolve(here, "../extension");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const failures = [];
const check = (ok, what) => { if (!ok) failures.push(what); console.log((ok ? "ok   " : "FAIL ") + what); };

// The extension's ID follows from its public key.
const key = JSON.parse(readFileSync(join(extDir, "manifest.json"), "utf8")).key;
const extId = [...createHash("sha256").update(Buffer.from(key, "base64")).digest("hex").slice(0, 32)]
  .map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");

// A page for every host; /frame holds a frame from a blocked site, and
// /object an object. Every request is noted, to show what got through.
const hits = [];
const server = createServer((req, res) => {
  const host = (req.headers.host || "").split(":")[0];
  hits.push({ host, url: req.url });
  res.setHeader("content-type", "text/html");
  if (req.url === "/frame") {
    res.end(`<title>framer</title><iframe src="http://paste.example.test:${port}/in-frame"></iframe>`);
  } else if (req.url === "/object") {
    res.end(`<title>objects</title><object data="http://paste.example.test:${port}/in-object"></object>` +
      `<embed type="text/html" src="http://paste.example.test:${port}/in-embed">`);
  } else if (req.url === "/sw.js") {
    // A service worker that serves every page from itself.
    res.setHeader("content-type", "text/javascript");
    res.end(`self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(clients.claim()));
self.addEventListener("fetch", (e) => {
  if (e.request.mode === "navigate") e.respondWith(new Response("<title>from the worker</title>", { headers: { "content-type": "text/html" } }));
});`);
  } else if (req.url === "/sw-page") {
    res.end(`<title>app</title><script>navigator.serviceWorker.register("/sw.js")</script>`);
  } else {
    res.end(`<title>real page</title><p>real page on ${host}</p>`);
  }
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;

// The stand-in host answers from a file the test rewrites.
const work = mkdtempSync(join(tmpdir(), "samara-ext-"));
const profile = join(work, "profile");
const answers = join(work, "answers.json");
const hostScript = join(work, "host.mjs");
const payload = `<img src=x onerror="window.__xss=1">`;
const rules = {
  policy_version: 3,
  url_rules: [
    { id: "paste", name: "Paste sites " + payload, match: "domain", pattern: "paste.example.test", when: "always",
      message: "Paste sites are blocked. " + payload },
    { id: "emr", name: "EMR on compliant devices only", match: "prefix", pattern: `http://emr.example.test:${port}/`,
      when: "not_compliant", message: "The EMR opens only on a compliant device." },
    { id: "admin", name: "Admin pages", match: "regex", pattern: "^http://[a-z]+\\.regex\\.test:[0-9]+/admin", when: "always", message: "" },
    { id: "path", name: "Admin path", match: "prefix", pattern: `http://site.test:${port}/admin`, when: "always", message: "" },
    { id: "app", name: "An app with a service worker", match: "prefix", pattern: `http://localhost:${port}/`,
      when: "not_compliant", message: "" },
    // The browser refuses characters other than ASCII in an expression.
    { id: "idn", name: "Not ASCII", match: "regex", pattern: "^http://bücher\\.test/", when: "always", message: "" },
    // Over the browser's memory limit for one expression.
    { id: "huge", name: "Too big", match: "regex", pattern: "(abcdefghij){1,1000}(klmnopqrst){1,1000}", when: "always", message: "" },
  ],
};
const compliant = { type: "state", compliant: true, reason: null, failing: [], policy_version: 3 };
const noncompliant = {
  type: "state", compliant: false, reason: "This device doesn't meet the organization's requirements.",
  failing: [{ title: "Disk encryption " + payload, detail: "Turn on FileVault." }], policy_version: 3,
};
const answer = (state, mode = "ok", r = rules) => writeFileSync(answers, JSON.stringify({ mode, state, rules: r }));
answer(compliant);
writeFileSync(hostScript, `#!${process.execPath}
import { readFileSync } from "node:fs";
const a = JSON.parse(readFileSync(${JSON.stringify(answers)}, "utf8"));
let buf = Buffer.alloc(0);
const reply = (m) => {
  const b = Buffer.from(typeof m === "string" ? m : JSON.stringify(m));
  const n = Buffer.alloc(4); n.writeUInt32LE(b.length);
  process.stdout.write(Buffer.concat([n, b]));
};
process.stdin.on("data", (d) => {
  buf = Buffer.concat([buf, d]);
  while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32LE(0)) {
    const req = JSON.parse(buf.subarray(4, 4 + buf.readUInt32LE(0)));
    buf = buf.subarray(4 + buf.readUInt32LE(0));
    if (a.mode === "exit") process.exit(1);
    if (a.mode === "garbage") { reply({ type: "state", compliant: "yes" }); continue; }
    if (req.type === "state") reply(a.state);
    else if (req.type === "rules") {
      // Two pages, as the agent sends large sets.
      const from = req.from || 0;
      reply({ type: "rules", policy_version: a.rules.policy_version, from,
        url_rules: a.rules.url_rules.slice(from, from + 2), next: from + 2 < a.rules.url_rules.length ? from + 2 : null });
    } else reply({ type: "error", error: "unknown request" });
  }
});
`);
chmodSync(hostScript, 0o755);
// The profile's own directory for native messaging hosts (Linux); macOS
// reads ~/Library/... instead, so this test runs on Linux.
mkdirSync(join(profile, "NativeMessagingHosts"), { recursive: true });
writeFileSync(join(profile, "NativeMessagingHosts", "samara.browser_host.json"), JSON.stringify({
  name: "samara.browser_host", description: "test stand-in", path: hostScript, type: "stdio",
  allowed_origins: [`chrome-extension://${extId}/`],
}));

const chrome = spawn(process.env.CHROME || "google-chrome", [
  "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
  `--user-data-dir=${profile}`, "--remote-debugging-pipe", "--enable-unsafe-extension-debugging",
  "--host-resolver-rules=MAP *.test 127.0.0.1", "about:blank",
], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
const chromeExited = new Promise((r) => chrome.once("exit", r));
const cleanup = async () => {
  chrome.kill();
  server.close();
  await Promise.race([chromeExited, sleep(5000)]);
  // Chrome's helper processes can still be writing to the profile.
  for (let i = 0; i < 20; i++) {
    try {
      rmSync(work, { recursive: true, force: true });
      return;
    } catch {
      await sleep(250);
    }
  }
  console.log("note: could not remove " + work);
};
setTimeout(() => {
  console.error("FAIL timed out");
  cleanup().finally(() => process.exit(1));
}, 150_000).unref();

// DevTools over the pipe: NUL-terminated JSON.
const toChrome = chrome.stdio[3];
const fromChrome = chrome.stdio[4];
let nextId = 1;
const pending = new Map();
let inbuf = "";
fromChrome.on("data", (d) => {
  inbuf += d;
  let i;
  while ((i = inbuf.indexOf("\0")) >= 0) {
    const msg = JSON.parse(inbuf.slice(0, i));
    inbuf = inbuf.slice(i + 1);
    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
    }
  }
});
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = nextId++;
  pending.set(id, { resolve, reject });
  toChrome.write(JSON.stringify({ id, method, params, sessionId }) + "\0");
});
const evaluate = async (session, expression) => {
  const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, session);
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
};

try {
  const { id } = await send("Extensions.loadUnpacked", { path: extDir });
  check(id === extId, `the extension's ID comes from its key (${id})`);

  // The service worker, to run a refresh at once instead of waiting.
  let worker;
  for (let i = 0; i < 100 && !worker; i++) {
    const { targetInfos } = await send("Target.getTargets");
    worker = targetInfos.find((t) => t.type === "service_worker" && t.url.startsWith(`chrome-extension://${extId}/`));
    if (!worker) await sleep(100);
  }
  const { sessionId: sw } = await send("Target.attachToTarget", { targetId: worker.targetId, flatten: true });
  const refresh = () => evaluate(sw, "samaraRefresh().then(() => chrome.declarativeNetRequest.getDynamicRules()).then((r) => r.length)");

  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId: page } = await send("Target.attachToTarget", { targetId, flatten: true });
  const open = async (url) => {
    await send("Page.navigate", { url }, page);
    // Wait for the navigation to land somewhere and finish loading.
    for (let i = 0; i < 100; i++) {
      await sleep(100);
      try {
        const s = await evaluate(page, "document.readyState + ' ' + location.href");
        if (s.startsWith("complete ") && !s.endsWith(" about:blank")) break;
      } catch { /* mid-navigation */ }
    }
    return evaluate(page, "location.href");
  };
  const blockedBy = (href, rule) => href === `chrome-extension://${extId}/blocked.html?rule=${rule}`;

  // Two browser rules for each of ours: one for pages, one for the rest.
  check(await refresh() === 6, "compliant: three rules in force (not the compliance ones, nor the two the browser can't take)");
  const { problems } = await evaluate(sw, "chrome.storage.local.get('problems')");
  check(JSON.stringify(problems.map((p) => p.id).sort()) === '["huge","idn"]', "the expressions the browser can't take are reported");

  for (const host of ["paste.example.test", "www.paste.example.test", "paste.example.test.", "user:pw@paste.example.test"]) {
    check(blockedBy(await open(`http://${host}:${port}/x`), "paste"), `domain rule blocks http://${host}`);
  }
  for (const host of ["notpaste.example.test", "paste.example.test.evil.test"]) {
    check(!(await open(`http://${host}:${port}/`)).startsWith("chrome-extension:"), `domain rule leaves http://${host} alone`);
  }
  check(blockedBy(await open(`http://www.regex.test:${port}/admin/x`), "admin"), "regex rule blocks");
  check(!(await open(`http://www.regex.test:${port}/public`)).startsWith("chrome-extension:"), "regex rule leaves other paths alone");

  for (const path of ["/admin", "/admin/x", "/%61dmin", "/%41DMIN", "//admin", "/./admin", "/x/../admin"]) {
    check(blockedBy(await open(`http://site.test:${port}${path}`), "path"), `prefix rule blocks the path ${path}`);
  }
  check(!(await open(`http://site.test:${port}/public`)).startsWith("chrome-extension:"), "prefix rule leaves other paths alone");

  // Requests other than pages to a blocked site are refused: API calls,
  // beacons and sockets from another site's page, objects and embeds.
  await open(`http://ok.test:${port}/`);
  await evaluate(page, `Promise.allSettled([
    fetch("http://paste.example.test:${port}/api-fetch", { mode: "no-cors", method: "POST", body: "secret" }),
    new Promise((r) => { const x = new XMLHttpRequest(); x.onloadend = r; x.open("GET", "http://paste.example.test:${port}/api-xhr"); x.send(); }),
    Promise.resolve(navigator.sendBeacon("http://paste.example.test:${port}/api-beacon", "secret")),
    new Promise((r) => { const w = new WebSocket("ws://paste.example.test:${port}/api-ws"); w.onerror = w.onclose = r; }),
  ]).then(() => new Promise((r) => setTimeout(r, 500)))`);
  await open(`http://ok.test:${port}/object`);
  await sleep(500);
  const leaked = hits.filter((h) => h.host === "paste.example.test" || h.host.endsWith(".paste.example.test"));
  check(leaked.length === 0, "nothing reaches a blocked site (" + leaked.map((h) => h.host + h.url).join(", ") + ")");

  // The block page: the organization's strings, as text.
  await open(`http://paste.example.test:${port}/`);
  const shown = await evaluate(page, "document.body.innerText");
  check(shown.includes("Paste sites are blocked. " + payload), "the block page shows the message as text");
  check(await evaluate(page, "document.querySelectorAll('img').length") === 0 && await evaluate(page, "window.__xss") === undefined,
    "a payload in a rule doesn't become markup");

  // A frame from a blocked site is blocked inside the page.
  await open(`http://ok.test:${port}/frame`);
  // The frame runs in its own process (site isolation): look for it there.
  let framed;
  for (let i = 0; i < 50 && !framed; i++) {
    const { targetInfos } = await send("Target.getTargets");
    if (process.env.DEBUG && i === 49) console.log(JSON.stringify(targetInfos.map((t) => [t.type, t.url])));
    framed = targetInfos.find((t) => t.type === "iframe" && t.url.startsWith(`chrome-extension://${extId}/blocked.html?rule=paste`));
    if (!framed) await sleep(100);
  }
  check(framed, "a frame from a blocked site is blocked");

  // An app whose service worker serves its pages, installed while the
  // device is compliant.
  await open(`http://localhost:${port}/sw-page`);
  await evaluate(page, "navigator.serviceWorker.ready.then(() => new Promise((r) => setTimeout(r, 300)))");
  check((await open(`http://localhost:${port}/other`)) === `http://localhost:${port}/other` &&
    await evaluate(page, "document.title") === "from the worker", "the app's worker serves its pages");

  const emr = `http://emr.example.test:${port}/chart`;
  check(!(await open(emr)).startsWith("chrome-extension:"), "the EMR opens while the device is compliant");
  check(!(await open(`http://emr.example.test.:${port}/`)).startsWith("chrome-extension:"), "...in every form");

  answer(noncompliant);
  check(await refresh() === 10, "not compliant: the compliance rules come into force");
  check(blockedBy(await open(emr), "emr"), "the EMR is blocked while the device isn't compliant");
  check(blockedBy(await open(`http://u@emr.example.test.:${port}/`), "emr"), "...with a user name and a trailing dot too");
  const why = await evaluate(page, "document.body.innerText");
  check(why.includes("opens only on a compliant device") && why.includes("doesn't meet") && why.includes("Turn on FileVault."),
    "the block page says why and how to fix it");
  check(why.includes("Disk encryption " + payload) && await evaluate(page, "window.__xss") === undefined,
    "check titles are text too");
  // The app's worker was removed when its rule came into force.
  check(blockedBy(await open(`http://localhost:${port}/other`), "app"), "a blocked app's service worker can't serve its pages");

  answer(compliant);
  check(await refresh() === 6, "compliant again: the compliance rules are lifted");
  check(!(await open(emr)).startsWith("chrome-extension:"), "...and the page loads");

  // Fails closed: an agent that can't be reached, or gives a bad answer.
  for (const mode of ["exit", "garbage"]) {
    answer(compliant, mode);
    check(await refresh() === 10, `an agent that answers "${mode}" counts as not compliant, and the last rules stay`);
    check(blockedBy(await open(emr), "emr"), `...so the EMR is blocked (${mode})`);
  }
  const reason = await evaluate(page, "document.body.innerText");
  check(reason.includes("doesn't understand"), "the block page says the agent's answer wasn't understood");

  // An agent that has no rules yet (version 0) doesn't wipe the ones received.
  answer({ ...noncompliant, policy_version: 0 }, "ok", { policy_version: 0, url_rules: [] });
  check(await refresh() === 10, "an agent with no rules yet leaves the last rules in force");
  check(blockedBy(await open(`http://paste.example.test:${port}/`), "paste"), "...so blocked sites stay blocked");
} catch (e) {
  failures.push(String(e && e.stack || e));
  console.log("FAIL " + e);
} finally {
  await cleanup();
}
if (failures.length) {
  console.log(`extension browser test FAILED (${failures.length})`);
  process.exit(1);
}
console.log("extension browser test passed");
process.exit(0);
