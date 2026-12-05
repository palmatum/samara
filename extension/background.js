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

import { install, origins, toBrowserRules } from "./rules.js";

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
      };
    }
    return notCompliant("The Samara agent gave an answer this extension doesn't understand.");
  } catch (e) {
    return notCompliant("The Samara agent on this device can't be reached (" + String(e && e.message || e) + ").");
  }
}

function notCompliant(reason) {
  return { compliant: false, reason, failing: [], policy_version: null };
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
  // cache: remove the ones of sites whose rules have just come into force.
  const now = groups.map((g) => g.id);
  const before = new Set(Array.isArray(applied) ? applied : []);
  const newly = ours.filter((r) => now.includes(r.id) && !before.has(r.id)).flatMap(origins);
  if (newly.length) {
    try {
      await chrome.browsingData.remove({ origins: newly }, { serviceWorkers: true, cacheStorage: true });
    } catch (e) {
      console.warn("Samara: couldn't remove service workers of blocked sites: " + e.message);
    }
  }
  // For the block page.
  await chrome.storage.local.set({ state, problems, applied: now, checked_ms: Date.now() });
}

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
