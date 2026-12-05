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

/**
 * Pages and frames go to the block page. Everything else to a blocked
 * site (API calls, sockets, beacons, objects and embeds, images, scripts)
 * is refused outright, so a page the site's service worker serves from
 * its cache, or another site's page, can't reach it either.
 */
export const PAGE_TYPES = ["main_frame", "sub_frame"];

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
  // The part after the host. An exact "/" path also covers the bare host.
  const rest = u.pathname + u.search;
  const tail = rest === "/" ? "([/?#]|$)" : pathRegex(rest);
  return "^" + escapeRegex(u.protocol) + "//" + USERINFO + escapeRegex(host) + HOST_END + port + tail;
}

/**
 * A path and query, also in the forms servers read the same way: any
 * unreserved character percent-encoded (/%61dmin is /admin), and runs of
 * slashes (//admin). The browser already folds case, dot segments and
 * backslashes.
 */
export function pathRegex(rest) {
  let out = "";
  for (const ch of rest) {
    if (ch === "/") {
      out += "/+";
    } else if (/[A-Za-z0-9._~-]/.test(ch)) {
      // Matching ignores case, so a letter is either case, encoded too.
      const codes = new Set([ch.toLowerCase(), ch.toUpperCase()].map((c) => c.charCodeAt(0).toString(16)));
      out += "(" + escapeRegex(ch) + [...codes].map((c) => "|%" + c).join("") + ")";
    } else {
      out += escapeRegex(ch);
    }
  }
  return out;
}

/**
 * The origins a rule blocks pages of, as far as they can be named: where
 * a service worker could keep serving a blocked site's pages from its
 * cache. (Names under a domain can't be listed; their API calls are
 * refused anyway.)
 */
export function origins(rule) {
  if (rule.match === "domain") {
    const d = rule.pattern.toLowerCase().replace(/\.$/, "");
    return ["https://" + d, "http://" + d];
  }
  if (rule.match === "prefix") {
    try {
      return [new URL(rule.pattern).origin];
    } catch {
      return [];
    }
  }
  return [];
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
 * blocks more, never less; a domain, to the browser's domain matching. A
 * regex rule the browser refuses can't be enforced and is reported, as is
 * one with characters other than ASCII, which the browser refuses
 * (URLs are punycode and percent-encoded, so it could never match).
 *
 * Returns { rules, groups, problems }. Each group is the browser rules
 * for one of ours (a redirect for pages, a block for everything else), so
 * one the browser refuses can be left out without the rest. Problems are
 * { id, problem } for the service worker's console and storage.
 */
export async function toBrowserRules(rules, compliant, supported) {
  const groups = [];
  const problems = [];
  const ok = async (regex) => {
    try {
      return await supported(regex);
    } catch {
      return false;
    }
  };
  for (const rule of rules) {
    if (!applies(rule, compliant)) continue;
    const pair = (match) => [
      {
        action: { type: "redirect", redirect: { extensionPath: blockPath(rule) } },
        condition: { ...match, resourceTypes: PAGE_TYPES, isUrlFilterCaseSensitive: false },
      },
      {
        action: { type: "block" },
        condition: { ...match, excludedResourceTypes: PAGE_TYPES, isUrlFilterCaseSensitive: false },
      },
    ];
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
        if (/[^\x00-\x7f]/.test(rule.pattern)) {
          problems.push({ id: rule.id, problem: "the browser refuses characters other than ASCII in a regular expression" });
          continue;
        }
        regex = rule.pattern;
        break;
      default:
        problems.push({ id: rule.id, problem: "unknown match kind" });
        continue;
    }
    if (/^[\x00-\x7f]*$/.test(regex) && await ok(regex)) {
      groups.push({ id: rule.id, rules: pair({ regexFilter: regex }) });
      continue;
    }
    if (rule.match === "domain") {
      // The browser's own domain matching: the host and the names under it.
      groups.push({ id: rule.id, rules: pair({ requestDomains: [rule.pattern.toLowerCase().replace(/\.$/, "")] }) });
      problems.push({ id: rule.id, problem: "too large for the browser as an expression: matched as a domain, without the trailing-dot form" });
    } else if (rule.match === "prefix") {
      const u = new URL(rule.pattern);
      const host = u.hostname.replace(/\.$/, "");
      const rest = u.pathname + u.search;
      const fallback = { requestDomains: [host] };
      // The server refuses the URL filter's special characters in
      // prefixes, so the path can be a plain URL filter.
      if (rest !== "/") fallback.urlFilter = rest;
      groups.push({ id: rule.id, rules: pair(fallback) });
      problems.push({ id: rule.id, problem: "too large for the browser: the whole host is blocked where the path appears" });
    } else {
      problems.push({ id: rule.id, problem: "the browser refuses this regular expression" });
    }
  }
  let next = 1;
  for (const g of groups) g.rules = g.rules.map((r) => ({ id: next++, priority: 1, ...r }));
  return { rules: groups.flatMap((g) => g.rules), groups, problems };
}

/**
 * Put `wanted` in place of the browser's dynamic rules (`dnr` is
 * chrome.declarativeNetRequest). If the browser refuses them as a set, one
 * rule it can't take mustn't hold back the others (above all, the ones
 * that apply while the device isn't compliant): they're added one of ours
 * at a time. Returns problems for the groups it refused.
 */
export async function install(dnr, wanted, groups) {
  const current = (await dnr.getDynamicRules()).map((r) => r.id);
  try {
    await dnr.updateDynamicRules({ removeRuleIds: current, addRules: wanted });
    return [];
  } catch (e) {
    console.warn("Samara: the browser refused the rules as a set (" + e.message + "); adding them one at a time");
  }
  const problems = [];
  await dnr.updateDynamicRules({ removeRuleIds: current });
  for (const g of groups) {
    try {
      await dnr.updateDynamicRules({ addRules: g.rules });
    } catch (e) {
      problems.push({ id: g.id, problem: "the browser refused it: " + e.message });
    }
  }
  return problems;
}
