// SPDX-License-Identifier: AGPL-3.0-or-later
// The extension's service worker: asks the Samara agent on this device
// (through native messaging, never a page) for the organization's URL
// rules and whether the device is compliant, and keeps the browser's
// blocking rules in step. See docs/browser.md.
//
// It fails closed. If the agent can't be reached or answers with an
// error, the device counts as not compliant, and the last rules received
// stay in force: they're kept in the extension's storage, and the
// browser keeps its blocking rules across restarts.

import { appliedAfter, blockPath, install, matches, prune, remember, toBrowserRules, toClear } from "./rules.js";
import { MAX_IN_FLIGHT, channelsFrom, senderOrigin, toScan } from "./dlp.js";

export const HOST = "samara.browser_host";
/** How often the agent is asked again, in minutes (the browser's minimum is 0.5). */
const EVERY_MINUTES = 0.5;
/** Most attempts at a consistent set of pages while the rules change. */
const MAX_ATTEMPTS = 3;
/** Most pages read for one set of rules (the agent sends at most 500 rules). */
const MAX_PAGES = 50;

const ask = (message) => chrome.runtime.sendNativeMessage(HOST, message);

/** The device's state from the agent, or "not compliant" with the reason it can't be had. */
async function deviceState() {
  try {
    const s = await ask({ type: "state" });
    if (s && s.type === "state" && typeof s.compliant === "boolean") {
      return {
        compliant: s.compliant === true,
        reason: typeof s.reason === "string" ? s.reason : null,
        failing: Array.isArray(s.failing) ? s.failing : [],
        policy_version: Number.isSafeInteger(s.policy_version) ? s.policy_version : null,
        dlp_channels: channelsFrom(s),
      };
    }
    return notCompliant("The Samara agent gave an answer this extension doesn't understand.");
  } catch (e) {
    return notCompliant("The Samara agent on this device can't be reached (" + String(e && e.message || e) + ").");
  }
}

function notCompliant(reason) {
  // No DLP channels: with no agent to scan, nothing is sent.
  return { compliant: false, reason, failing: [], policy_version: null, dlp_channels: [] };
}

/** All pages of the rules, from one policy version, or null. */
async function fetchRules() {
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const all = [];
    let version = null;
    let from = 0;
    let consistent = true;
    for (let page = 0; page < MAX_PAGES; page++) {
      const r = await ask({ type: "rules", from });
      if (!r || r.type !== "rules" || !Array.isArray(r.url_rules)) return null;
      // Version 0 is an agent with no rules yet (just installed, or its
      // files are gone): never put that in place of rules received.
      if (!Number.isSafeInteger(r.policy_version) || r.policy_version < 1) return null;
      if (version === null) version = r.policy_version;
      // The rules changed while being read: start again.
      if (r.policy_version !== version) {
        consistent = false;
        break;
      }
      all.push(...r.url_rules);
      if (r.next === null || r.next === undefined) {
        return { policy_version: version, url_rules: all.filter(validRule) };
      }
      if (!Number.isSafeInteger(r.next) || r.next <= from) return null;
      from = r.next;
    }
    if (consistent) return null;
  }
  return null;
}

function validRule(r) {
  return r && typeof r.id === "string" && typeof r.pattern === "string" &&
    typeof r.match === "string" && typeof r.when === "string";
}

let running = null;

/** Ask the agent and bring the browser's rules into step. One at a time. */
export function refresh() {
  running ??= (async () => {
    try {
      await update();
    } finally {
      running = null;
    }
  })();
  return running;
}

async function update() {
  const state = await deviceState();
  let { rules, applied } = await chrome.storage.local.get(["rules", "applied"]);
  if (state.policy_version !== null && state.policy_version > 0 &&
      (!rules || rules.policy_version !== state.policy_version)) {
    const fresh = await fetchRules();
    if (fresh) {
      rules = fresh;
      await chrome.storage.local.set({ rules });
    }
  }
  const supported = async (regex) => {
    const r = await chrome.declarativeNetRequest.isRegexSupported({ regex, isCaseSensitive: false });
    return r.isSupported;
  };
  const ours = rules ? rules.url_rules : [];
  const { rules: wanted, groups, problems } = await toBrowserRules(ours, state.compliant, supported);
  problems.push(...await install(chrome.declarativeNetRequest, wanted, groups));
  for (const p of problems) console.warn("Samara URL rule " + p.id + ": " + p.problem);
  // A blocked site's service worker could still serve its pages from its
  // cache: remove the ones of sites whose rules have just come into force
  // (or changed). Until that works, those rules don't count as applied, so
  // it's tried again next time.
  const now = groups.map((g) => g.key);
  const before = Array.isArray(applied) ? applied : [];
  const newly = groups.filter((g) => !before.includes(g.key)).map((g) => g.id);
  let cleared = true;
  await withSeen(async (seen) => {
    if (newly.length) {
      const clear = toClear(ours, seen, newly);
      if (clear.length) {
        try {
          await chrome.browsingData.remove({ origins: clear }, { serviceWorkers: true, cacheStorage: true });
        } catch (e) {
          cleared = false;
          console.warn("Samara: couldn't remove service workers of blocked sites: " + e.message);
        }
      }
    }
    // Forget pages noted for rules that are gone.
    return prune(seen, ours.map((r) => r.id));
  });
  // For the block page, and for pages opened from here on.
  await chrome.storage.local.set({
    state, problems, applied: appliedAfter(before, now, cleared), enforced: groups.map((g) => g.id), checked_ms: Date.now(),
  });
}

// `seen` is read and written one change at a time.
let seenQueue = Promise.resolve();
function withSeen(change) {
  const run = seenQueue.then(async () => {
    const { seen } = await chrome.storage.local.get("seen");
    const old = Array.isArray(seen) ? seen : [];
    const next = await change(old);
    if (next !== old) await chrome.storage.local.set({ seen: next });
  });
  seenQueue = run.catch((e) => console.warn("Samara: " + e.message));
  return run;
}

// Every page that opens, checked against the rules:
// - One a rule in force matches got past the browser's blocking rules, so
//   a service worker served it (one installed before the rule existed, or
//   on an origin the rule doesn't name). Its workers and caches are
//   removed, and the tab goes to the block page.
// - One a rule not in force matches (a compliance rule on a compliant
//   device): its origin is noted, so its workers can be removed when the
//   rule comes into force. Only these pages are noted (at most MAX_SEEN
//   origins, never whole URLs), never the rest of the browsing.
chrome.webNavigation.onCommitted.addListener(({ url, tabId, frameId }) => {
  if (!/^https?:/i.test(url)) return;
  withSeen(async (seen) => {
    const { rules, enforced } = await chrome.storage.local.get(["rules", "enforced"]);
    if (!rules || !Array.isArray(rules.url_rules)) return seen;
    const inForce = new Set(Array.isArray(enforced) ? enforced : []);
    const hit = rules.url_rules.find((r) => inForce.has(r.id) && matches(r, url));
    if (hit) {
      await chrome.browsingData.remove({ origins: [new URL(url).origin] }, { serviceWorkers: true, cacheStorage: true })
        .catch((e) => console.warn("Samara: couldn't remove a blocked site's service worker: " + e.message));
      if (frameId === 0) await chrome.tabs.update(tabId, { url: chrome.runtime.getURL(blockPath(hit)) });
      return seen;
    }
    return remember(seen, rules.url_rules.filter((r) => !inForce.has(r.id)), url);
  });
});

// DLP: content scripts hand over uploads and pastes (content.js). Only for
// the channels the agent's last state lists, from web pages in tabs, with
// the origin the browser gives; the page learns only that it was sent.
let inFlight = 0;
async function dlpChannels() {
  const { state } = await chrome.storage.local.get("state");
  return channelsFrom(state);
}
async function dlpScan(m, origin) {
  const req = toScan(m, origin, await dlpChannels());
  if (typeof req === "string") return { scan: "refused", why: req };
  if (inFlight >= MAX_IN_FLIGHT) {
    console.warn("Samara: an upload or paste wasn't scanned: too many at once");
    return { scan: "busy" };
  }
  inFlight++;
  try {
    const r = await ask(req);
    return { scan: r && r.type === "scan" && typeof r.scan === "string" ? r.scan : "unavailable" };
  } catch {
    return { scan: "unavailable" };
  } finally {
    inFlight--;
  }
}
chrome.runtime.onMessage.addListener((m, sender, reply) => {
  const origin = senderOrigin(sender, chrome.runtime.id);
  if (origin === null || !m || typeof m !== "object") return false;
  if (m.type === "dlp-channels") {
    dlpChannels().then(reply, () => reply([]));
    return true;
  }
  if (m.type === "dlp-scan") {
    dlpScan(m, origin).then(reply, () => reply({ scan: "unavailable" }));
    return true;
  }
  return false;
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create("refresh", { periodInMinutes: EVERY_MINUTES });
  refresh();
});
chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create("refresh", { periodInMinutes: EVERY_MINUTES });
  refresh();
});
chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === "refresh") refresh();
});
// For tests and support: run a refresh from the service worker's console.
globalThis.samaraRefresh = refresh;
