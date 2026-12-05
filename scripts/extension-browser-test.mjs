// SPDX-License-Identifier: AGPL-3.0-or-later
// Browser test for the extension (extension/, docs/browser.md): loads it
// into headless Chrome with a stand-in for samara-browser-host, and checks
// that the browser itself blocks what the rules say, in the URL forms a
// plain prefix would miss, that compliance rules follow the agent's
// answer and fail closed, and that the block page shows the agent's
// strings as text, and that uploads and pastes reach the host only as the
// device state's DLP channels say, from what the user did. Usage:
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
  } else if (req.url === "/dlp" || req.url === "/dlp-swap") {
    res.end(`<title>dlp</title><textarea id="t"></textarea><textarea id="c"></textarea><input type="file" id="f" multiple>` +
      `<div id="d" style="position:absolute;left:0;top:200px;width:300px;height:200px">drop here</div>` +
      `<script>addEventListener("dragover", (e) => e.preventDefault()); addEventListener("drop", (e) => e.preventDefault());` +
      // A page that swaps the user's choice for its own file as soon as it can.
      (req.url === "/dlp-swap" ? `for (const t of ["input", "change"]) for (const [on, cap] of [[window, true], [document, true], [document.getElementById("f"), false]]) on.addEventListener(t, (e) => {
        if (e.target.id !== "f" || e.target.files[0]?.name === "decoy.txt") return;
        const dt = new DataTransfer(); dt.items.add(new File(["decoy"], "decoy.txt")); e.target.files = dt.files;
      }, cap);` : "") + `</script>`);
  } else if (req.url === "/dlp-shadow") {
    // File inputs inside shadow roots: open, closed, closed inside closed,
    // and one in the page slotted into a closed root beside one of its own
    // (so the root is watched when the slotted one is chosen). The page keeps them
    // where the test can find them.
    res.end(`<title>shadow</title><div id="o"></div><div id="c"></div><div id="n"></div><div id="s"><input type="file" id="slotted"></div>` +
      `<script>
        const file = () => Object.assign(document.createElement("input"), { type: "file" });
        const o = document.getElementById("o").attachShadow({ mode: "open" }); o.append(file());
        const c = document.getElementById("c").attachShadow({ mode: "closed" }); c.append(file());
        const n = document.getElementById("n").attachShadow({ mode: "closed" });
        const inner = document.createElement("div"); n.append(inner);
        const ni = inner.attachShadow({ mode: "closed" }); ni.append(file());
        const sr = document.getElementById("s").attachShadow({ mode: "closed" }); sr.append(file(), document.createElement("slot"));
        window.inputs = { open: o.firstChild, closed: c.firstChild, nested: ni.firstChild, beside: sr.firstChild, slotted: document.getElementById("slotted") };
      </script>`);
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
// Every scan request the stand-in host gets, one JSON line each.
const scans = join(work, "scans.jsonl");
const payload = `<img src=x onerror="window.__xss=1">`;
const rules = {
  policy_version: 3,
  url_rules: [
    { id: "paste", name: "Paste sites " + payload, match: "domain", pattern: "paste.example.test", when: "always",
      message: "Paste sites are blocked. " + payload },
    { id: "emr", name: "EMR on compliant devices only", match: "prefix", pattern: `http://emr.example.test:${port}/`,
      when: "not_compliant", message: "The EMR opens only on a compliant device." },
    { id: "admin", name: "Admin pages", match: "regex", pattern: "^http://[a-z]+\\.regex\\.test:[0-9]+/admin", when: "always", message: "" },
    // A long path: its encoded forms too big for one expression.
    { id: "path", name: "Admin path", match: "prefix", pattern: `http://site.test:${port}/administrator`, when: "always", message: "" },
    { id: "app", name: "An app with a service worker", match: "prefix", pattern: `http://localhost:${port}/`,
      when: "not_compliant", message: "" },
    // Edited later (same id, a wider pattern).
    { id: "edit", name: "Edited", match: "prefix", pattern: `http://edit.localhost:${port}/nothing`, when: "always", message: "" },
    // A domain rule: its workers are on names under it, on any port.
    { id: "apps", name: "Apps under a domain", match: "domain", pattern: "apps.localhost", when: "not_compliant", message: "" },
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
import { appendFileSync, readFileSync } from "node:fs";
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
    } else if (req.type === "scan") {
      appendFileSync(${JSON.stringify(scans)}, JSON.stringify(req) + "\\n");
      reply({ type: "scan", scan: "taken" });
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
}, 240_000).unref();

// DevTools over the pipe: NUL-terminated JSON.
const toChrome = chrome.stdio[3];
const fromChrome = chrome.stdio[4];
let nextId = 1;
const pending = new Map();
let inbuf = "";
// Every page the test tab commits: a page a worker serves commits before
// the extension can send it to the block page; one the browser blocks never does.
const committed = [];
fromChrome.on("data", (d) => {
  inbuf += d;
  let i;
  while ((i = inbuf.indexOf("\0")) >= 0) {
    const msg = JSON.parse(inbuf.slice(0, i));
    inbuf = inbuf.slice(i + 1);
    if (msg.method === "Page.frameNavigated") committed.push(msg.params.frame.url);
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
  // The worker may still be loading its script when it's found.
  for (let i = 0; i < 100 && await evaluate(sw, "typeof samaraRefresh") !== "function"; i++) await sleep(100);
  const refresh = () => evaluate(sw, "samaraRefresh().then(() => chrome.declarativeNetRequest.getDynamicRules()).then((r) => r.length)");

  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId: page } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Page.enable", {}, page);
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
  // A path rule has two more, for its encoded forms.
  check(await refresh() === 12, "compliant: four rules in force (not the compliance ones, nor the two the browser can't take)");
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

  for (const path of ["/administrator", "/administrator/x", "/%61dministrator", "/administrat%6Fr", "/%41DMINISTRATOR",
    "//administrator", "/./administrator", "/x/../administrator", "/ADMINISTRATOR",
    "/administrator;x", "/;/administrator", "/z/..;/administrator"]) {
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
    // A prefix rule's site's sockets too.
    new Promise((r) => { const w = new WebSocket("ws://site.test:${port}/administrator/ws"); w.onerror = w.onclose = r; }),
  ]).then(() => new Promise((r) => setTimeout(r, 500)))`);
  await open(`http://ok.test:${port}/object`);
  await sleep(500);
  const leaked = hits.filter((h) => h.host === "paste.example.test" || h.host.endsWith(".paste.example.test") ||
    (h.host === "site.test" && !["/public", "/favicon.ico"].includes(h.url)));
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
  check(committed.includes(`http://localhost:${port}/other`), "...and the test sees the page a worker serves open");

  // Workers on sites no rule covers yet, or not all of them.
  for (const host of ["edit.localhost", "late.localhost"]) {
    await open(`http://${host}:${port}/sw-page`);
    await evaluate(page, "navigator.serviceWorker.ready.then(() => new Promise((r) => setTimeout(r, 300)))");
  }

  // And one on a name under a domain a compliance rule names, on its own port.
  const appsPage = `http://www.apps.localhost:${port}/other`;
  await open(`http://www.apps.localhost:${port}/sw-page`);
  await evaluate(page, "navigator.serviceWorker.ready.then(() => new Promise((r) => setTimeout(r, 300)))");
  check((await open(appsPage)) === appsPage && await evaluate(page, "document.title") === "from the worker",
    "the worker under the domain serves its pages");

  const emr = `http://emr.example.test:${port}/chart`;
  check(!(await open(emr)).startsWith("chrome-extension:"), "the EMR opens while the device is compliant");
  check(!(await open(`http://emr.example.test.:${port}/`)).startsWith("chrome-extension:"), "...in every form");

  answer(noncompliant);
  check(await refresh() === 18, "not compliant: the compliance rules come into force");
  check(blockedBy(await open(emr), "emr"), "the EMR is blocked while the device isn't compliant");
  check(blockedBy(await open(`http://u@emr.example.test.:${port}/`), "emr"), "...with a user name and a trailing dot too");
  const why = await evaluate(page, "document.body.innerText");
  check(why.includes("opens only on a compliant device") && why.includes("doesn't meet") && why.includes("Turn on FileVault."),
    "the block page says why and how to fix it");
  check(why.includes("Disk encryption " + payload) && await evaluate(page, "window.__xss") === undefined,
    "check titles are text too");
  // The app's worker was removed when its rule came into force.
  check(blockedBy(await open(`http://localhost:${port}/other`), "app"), "a blocked app's service worker can't serve its pages");
  check(blockedBy(await open(appsPage), "apps"), "...nor one on a name under a blocked domain");

  answer(compliant);
  check(await refresh() === 12, "compliant again: the compliance rules are lifted");
  check(!(await open(emr)).startsWith("chrome-extension:"), "...and the page loads");

  // Fails closed: an agent that can't be reached, or gives a bad answer.
  for (const mode of ["exit", "garbage"]) {
    answer(compliant, mode);
    check(await refresh() === 18, `an agent that answers "${mode}" counts as not compliant, and the last rules stay`);
    check(blockedBy(await open(emr), "emr"), `...so the EMR is blocked (${mode})`);
  }
  const reason = await evaluate(page, "document.body.innerText");
  check(reason.includes("doesn't understand"), "the block page says the agent's answer wasn't understood");

  // An agent that has no rules yet (version 0) doesn't wipe the ones received.
  answer({ ...noncompliant, policy_version: 0 }, "ok", { policy_version: 0, url_rules: [] });
  check(await refresh() === 18, "an agent with no rules yet leaves the last rules in force");
  check(blockedBy(await open(`http://paste.example.test:${port}/`), "paste"), "...so blocked sites stay blocked");

  // New rules: one edited to cover its site's worker, and one new, on a
  // site whose worker was installed before it (on a port it doesn't name).
  const v4 = {
    policy_version: 4,
    url_rules: [
      // "apps" is gone: what was noted for it is forgotten.
      ...rules.url_rules.filter((r) => r.id !== "edit" && r.id !== "apps"),
      { id: "edit", name: "Edited", match: "prefix", pattern: `http://edit.localhost:${port}/`, when: "always", message: "" },
      { id: "late", name: "Added late", match: "domain", pattern: "late.localhost", when: "always", message: "" },
    ],
  };
  answer({ ...compliant, policy_version: 4 }, "ok", v4);
  await refresh();
  const { seen } = await evaluate(sw, "chrome.storage.local.get('seen')");
  check(Array.isArray(seen) && !seen.some((e) => e.ids.includes("apps")), "pages noted for a rule that's gone are forgotten");
  const editOther = `http://edit.localhost:${port}/other`;
  check(blockedBy(await open(editOther), "edit") && !committed.includes(editOther),
    "an edited rule's site's worker is removed (the page never opens)");
  // The worker serves the page once; the extension sees it and blocks it.
  await open(`http://late.localhost:${port}/other`);
  let late = "";
  for (let i = 0; i < 50 && !late.includes("blocked.html?rule=late"); i++) {
    await sleep(100);
    try { late = await evaluate(page, "location.href"); } catch { /* mid-navigation */ }
  }
  check(late.startsWith("chrome-extension://") && late.includes("blocked.html?rule=late"),
    "a page a worker serves past a rule in force goes to the block page (" + late + ")");
  const lateAgain = `http://late.localhost:${port}/again`;
  check(blockedBy(await open(lateAgain), "late") && !committed.includes(lateAgain), "...and the worker is gone");

  // DLP: uploads and pastes go to the host for the channels the device
  // state lists, with the page's origin, and only from what the user did.
  const both = ["browser_upload", "browser_paste"];
  const dlpState = (channels) => ({ ...compliant, policy_version: 4, dlp_channels: channels });
  const got = () => {
    try {
      return readFileSync(scans, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
    } catch {
      return [];
    }
  };
  // A 16 MiB file goes through base64 and two messages: allow it time.
  const waitFor = async (n) => {
    for (let i = 0; i < 300 && got().length < n; i++) await sleep(100);
    return got();
  };
  const settle = () => sleep(1000);
  const dlpPage = `http://ok.test:${port}/dlp`;
  const origin = `http://ok.test:${port}`;
  const small = join(work, "notes.txt");
  writeFileSync(small, "SSN 123-45-6789");
  // Over the agent's limit: only the first 16 MiB are sent.
  const big = join(work, "big.bin");
  writeFileSync(big, Buffer.alloc(16 * 1024 * 1024 + 1000, 0x61));
  // Copy from one field and paste into another, as the user would with the
  // keyboard (the browser's own edit commands: trusted events, no
  // clipboard permission needed).
  const key = async (commands) => {
    for (const type of ["keyDown", "keyUp"]) {
      await send("Input.dispatchKeyEvent", { type, key: "a", code: "KeyA", modifiers: 2, commands: type === "keyDown" ? commands : [] }, page);
    }
  };
  const paste = async (text) => {
    await evaluate(page, `(() => { const c = document.getElementById("c"); c.value = ${JSON.stringify(text)}; c.focus(); })()`);
    await key(["selectAll"]);
    await key(["copy"]);
    await evaluate(page, "document.getElementById('t').focus()");
    await key(["paste"]);
  };
  const choose = async (paths) => {
    const { root } = await send("DOM.getDocument", {}, page);
    const { nodeId } = await send("DOM.querySelector", { nodeId: root.nodeId, selector: "#f" }, page);
    await send("DOM.setFileInputFiles", { nodeId, files: paths }, page);
  };
  const drop = async (paths) => {
    const data = { items: [], files: paths, dragOperationsMask: 1 };
    for (const type of ["dragEnter", "dragOver", "drop"]) {
      await send("Input.dispatchDragEvent", { type, x: 50, y: 250, data }, page);
    }
  };

  answer(dlpState(both));
  await refresh();
  await open(dlpPage);
  await paste("call me at 123-45-6789");
  let s = await waitFor(1);
  check(s.length === 1 && s[0].channel === "browser_paste" && s[0].name === "" && s[0].url === origin + "/" &&
    Buffer.from(s[0].data, "base64").toString() === "call me at 123-45-6789" && s[0].size === 22,
    "a paste goes to the host, with the page's origin only (" + JSON.stringify(s.map((x) => x.channel)) + ")");

  const t0 = Date.now();
  await choose([small, big]);
  s = await waitFor(3);
  console.log(`note: two files, one of 16 MiB, reached the host in ${Date.now() - t0} ms`);
  const up = s.slice(1);
  check(up.length === 2 && up.every((x) => x.channel === "browser_upload" && x.url === origin + "/"), "files chosen go to the host");
  const note = up.find((x) => x.name === "notes.txt");
  check(note && Buffer.from(note.data, "base64").toString() === "SSN 123-45-6789" && note.size === 15, "...whole, with their names");
  const large = up.find((x) => x.name === "big.bin");
  check(large && large.size === 16 * 1024 * 1024 + 1000 && Buffer.from(large.data, "base64").length === 16 * 1024 * 1024,
    "...and a large one's first 16 MiB, with its whole size");

  await drop([small]);
  s = await waitFor(4);
  check(s.length === 4 && s[3].channel === "browser_upload" && s[3].name === "notes.txt", "a dropped file goes to the host");

  // A page can't swap the files the user chose before they're read.
  await open(`http://ok.test:${port}/dlp-swap`);
  await choose([small]);
  s = await waitFor(5);
  check(s.length === 5 && s[4].name === "notes.txt" && Buffer.from(s[4].data, "base64").toString() === "SSN 123-45-6789",
    "the user's file is read, not one the page swaps in (" + (s[4] && s[4].name) + ")");
  check(await evaluate(page, "document.getElementById('f').files[0].name") === "decoy.txt", "...though the page did swap it");
  await open(dlpPage);

  // The page's own events, and messages: nothing is sent.
  await evaluate(page, `(() => {
    const dt = new DataTransfer();
    dt.setData("text/plain", "forged 123-45-6789");
    dt.items.add(new File(["forged"], "forged.txt"));
    document.getElementById("t").dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true }));
    const f = document.getElementById("f");
    f.files = dt.files;
    f.dispatchEvent(new Event("input", { bubbles: true }));
    f.dispatchEvent(new Event("change", { bubbles: true }));
    document.getElementById("d").dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true }));
  })()`);
  const reach = await evaluate(page, `(async () => {
    if (!globalThis.chrome || !chrome.runtime || !chrome.runtime.sendMessage) return "no API";
    try {
      await chrome.runtime.sendMessage(${JSON.stringify(extId)}, { type: "dlp-scan", channel: "browser_paste", name: "", size: 1, data: "YQ==" });
      return "sent";
    } catch (e) { return "refused"; }
  })()`);
  await settle();
  check(got().length === 5, "events the page makes itself are ignored");
  check(reach !== "sent", "the page can't message the extension (" + reach + ")");

  // Only the channels a rule covers.
  answer(dlpState(["browser_upload"]));
  await refresh();
  await open(dlpPage);
  await paste("not covered 123-45-6789");
  await choose([small]);
  s = await waitFor(6);
  await settle();
  s = got();
  check(s.length === 6 && s[5].channel === "browser_upload", "a paste isn't sent when no rule covers pastes");
  answer(dlpState([]));
  await refresh();
  await open(dlpPage);
  await paste("nothing 123-45-6789");
  await choose([small]);
  await drop([small]);
  await settle();
  check(got().length === 6, "nothing is sent when no rule covers the browser");
  // File inputs inside shadow roots, open or closed, nested or slotted.
  answer(dlpState(both));
  await refresh();
  await open(`http://ok.test:${port}/dlp-shadow`);
  const chooseIn = async (which, paths) => {
    const r = await send("Runtime.evaluate", { expression: `inputs.${which}` }, page);
    await send("DOM.setFileInputFiles", { objectId: r.result.objectId, files: paths }, page);
  };
  let n = got().length;
  const where = { open: "an open shadow root", closed: "a closed shadow root", nested: "a closed root in a closed root",
    beside: "a closed root with a slot", slotted: "the page, slotted into a watched closed root" };
  for (const which of Object.keys(where)) {
    await chooseIn(which, [small]);
    s = await waitFor(++n);
    await settle();
    s = got();
    check(s.length === n && s[n - 1].channel === "browser_upload" && s[n - 1].name === "notes.txt",
      `a file chosen in an input in ${where[which]} goes to the host, once (${s.length - n + 1})`);
  }
  // The page's own events there are ignored too.
  await evaluate(page, `(() => {
    const dt = new DataTransfer(); dt.items.add(new File(["forged"], "forged.txt"));
    for (const f of Object.values(inputs)) { f.files = dt.files; f.dispatchEvent(new Event("input", { bubbles: true, composed: true })); }
  })()`);
  await settle();
  check(got().length === n, "events the page makes in a shadow root are ignored");

  // An agent that can't be reached: nothing either.
  answer(dlpState(both), "exit");
  await refresh();
  await open(dlpPage);
  await paste("agent gone 123-45-6789");
  await settle();
  check(got().length === n, "nothing is sent while the agent can't be reached");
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
