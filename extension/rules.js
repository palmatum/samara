// SPDX-License-Identifier: AGPL-3.0-or-later
// Turns the organization's URL rules (from the Samara agent, see
// docs/browser.md) into the browser's own blocking rules
// (declarativeNetRequest), so the browser itself refuses the page.
//
// No chrome.* here: this is pure, so it can be tested in Node
// (extension/test/rules.test.mjs).
//
// A rule must not be weaker in the browser than it reads in the console.
// Domain and prefix rules become regular expressions matched against the
// whole URL that also accept the forms a plain string prefix would miss: a
// user name in the address (https://u@emr.example.com/), the host with a
// trailing dot (emr.example.com.), and an explicit default port.

/** Page types a rule applies to: whole pages and frames in them. */
export const RESOURCE_TYPES = ["main_frame", "sub_frame"];

const DEFAULT_PORT = { "http:": "80", "https:": "443" };

/** A regular expression matching `s` literally (RE2 and JavaScript). */
export function escapeRegex(s) {
  return s.replace(/[\\^$.*+?()[\]{}|/-]/g, (c) => "\\" + c);
}

// Scheme, then an optional user name and password, as far as the host.
const ANY_SCHEME = "^[a-z][a-z0-9+.-]*://";
const USERINFO = "([^/?#@]*@)?";
// After the host: an optional trailing dot, then a port or the end of it.
const HOST_END = "\\.?";

/** The regular expression for a domain rule: the host and every name under it. */
export function domainRegex(domain) {
  const d = domain.toLowerCase().replace(/\.$/, "");
  return ANY_SCHEME + USERINFO + "([^/?#@:]*\\.)?" + escapeRegex(d) + HOST_END + "(:[0-9]*)?([/?#]|$)";
}

/**
 * The regular expression for a prefix rule: every URL that starts with
 * `prefix` once the forms above are allowed for. Returns null if `prefix`
 * isn't an http(s) URL (the server refuses those).
 */
export function prefixRegex(prefix) {
  let u;
  try {
    u = new URL(prefix);
  } catch {
    return null;
  }
  if (!(u.protocol in DEFAULT_PORT) || u.hash || u.username || u.password) return null;
  const host = u.hostname.replace(/\.$/, "");
  const port = u.port === ""
    ? "(:" + DEFAULT_PORT[u.protocol] + ")?"
    : ":" + escapeRegex(u.port);
  // The part after the host, as the URL was written (the server stored it
  // normalized). An exact "/" path also covers the bare host.
  const rest = u.pathname + u.search;
  const tail = rest === "/" ? "([/?#]|$)" : escapeRegex(rest);
  return "^" + escapeRegex(u.protocol) + "//" + USERINFO + escapeRegex(host) + HOST_END + port + tail;
}

/**
 * Whether a rule applies now: "always", or "not_compliant" while the
 * device isn't known to be compliant. An unknown condition applies always
 * (failing closed).
 */
export function applies(rule, compliant) {
  return rule.when !== "not_compliant" || !compliant;
}

/** The block page for a rule. */
export function blockPath(rule) {
  return "/blocked.html?rule=" + encodeURIComponent(rule.id);
}

/**
 * The browser rules for `rules` as they apply now.
 *
 * `supported(regex)` says whether the browser accepts a regular expression
 * (chrome.declarativeNetRequest.isRegexSupported; it has a memory limit
 * the server can't check). A prefix whose expression is refused falls
 * back to blocking the whole host with the path anywhere in the URL, which
 * blocks more, never less; a domain, to the browser's domain matching. A regex rule the browser refuses can't be
 * enforced and is reported.
 *
 * Returns { rules, problems }: problems are { id, problem } for the
 * console of the extension's service worker and its storage.
 */
export async function toBrowserRules(rules, compliant, supported) {
  const out = [];
  const problems = [];
  for (const rule of rules) {
    if (!applies(rule, compliant)) continue;
    const action = { type: "redirect", redirect: { extensionPath: blockPath(rule) } };
    const condition = { resourceTypes: RESOURCE_TYPES, isUrlFilterCaseSensitive: false };
    let regex = null;
    switch (rule.match) {
      case "domain":
        regex = domainRegex(rule.pattern);
        break;
      case "prefix":
        regex = prefixRegex(rule.pattern);
        if (regex === null) {
          problems.push({ id: rule.id, problem: "not an http(s) URL" });
          continue;
        }
        break;
      case "regex":
        regex = rule.pattern;
        break;
      default:
        problems.push({ id: rule.id, problem: "unknown match kind" });
        continue;
    }
    if (await supported(regex)) {
      out.push({ action, condition: { ...condition, regexFilter: regex } });
      continue;
    }
    if (rule.match === "domain") {
      // The browser's own domain matching: the host and the names under it.
      out.push({ action, condition: { ...condition, requestDomains: [rule.pattern.toLowerCase().replace(/\.$/, "")] } });
      problems.push({ id: rule.id, problem: "too large for the browser as an expression: matched as a domain, without the trailing-dot form" });
    } else if (rule.match === "prefix") {
      const u = new URL(rule.pattern);
      const host = u.hostname.replace(/\.$/, "");
      const rest = u.pathname + u.search;
      const fallback = { ...condition, requestDomains: [host] };
      // The server refuses the URL filter's special characters in
      // prefixes, so the path can be a plain URL filter.
      if (rest !== "/") fallback.urlFilter = rest;
      out.push({ action, condition: fallback });
      problems.push({ id: rule.id, problem: "too large for the browser: the whole host is blocked where the path appears" });
    } else {
      problems.push({ id: rule.id, problem: "the browser refuses this regular expression" });
    }
  }
  return {
    rules: out.map((r, i) => ({ id: i + 1, priority: 1, ...r })),
    problems,
  };
}
