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
// A site's sockets are on the same host and port as its pages.
const SCHEMES = { "http:": "(http|ws)://", "https:": "(https|wss)://" };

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
  const p = parsePrefix(prefix);
  if (p === null) return null;
  // An exact "/" path also covers the bare host.
  return originRegex(p) + (p.rest === "/" ? "([/?#]|$)" : pathRegex(p.rest));
}

/**
 * A path and query, literally, but with runs of slashes (//admin), which
 * servers read as one. The browser already folds dot segments and
 * backslashes, and matching ignores case. Percent-encoded forms (/%61dmin is /admin) are left to
 * encodedRegex: spelling them out here makes the expression too large for
 * the browser once a path is a few characters long.
 */
export function pathRegex(rest) {
  return rest.split("/").map(escapeRegex).join("/+");
}

/** The parts of a prefix rule's URL, or null if it isn't an http(s) URL. */
function parsePrefix(prefix) {
  let u;
  try {
    u = new URL(prefix);
  } catch {
    return null;
  }
  if (!(u.protocol in DEFAULT_PORT) || u.hash || u.username || u.password) return null;
  return { u, host: u.hostname.replace(/\.$/, ""), rest: u.pathname + u.search };
}

/** Scheme, user name, host and port of a prefix rule's URL, as an expression. */
function originRegex({ u, host }) {
  const port = u.port === ""
    ? "(:" + DEFAULT_PORT[u.protocol] + ")?"
    : ":" + escapeRegex(u.port);
  return "^" + SCHEMES[u.protocol] + USERINFO + escapeRegex(host) + HOST_END + port;
}

/**
 * The characters that let a path (or query) be spelled another way: a
 * percent-encoded character (/%61dmin is /admin); a ";" parameter, which
 * Java servers drop from each segment (/admin;x is /admin, /..;/ is /../);
 * and in a query, "+" for a space.
 */
export function respellings(prefix) {
  const p = parsePrefix(prefix);
  if (p === null || p.rest === "/") return [];
  return p.u.search ? ["%", ";", "+"] : ["%", ";"];
}

/**
 * For a prefix rule with a path: every URL on its host whose path (or, if
 * the rule has a query, path and query) has one of its respellings, which
 * could spell the rule's path another way. It blocks more than the rule,
 * never less. Null for a rule without a path.
 */
export function encodedRegex(prefix) {
  const p = parsePrefix(prefix);
  if (p === null || p.rest === "/") return null;
  const chars = "[" + respellings(prefix).join("") + "]";
  return originRegex(p) + (p.u.search ? "/[^#]*" : "/[^?#]*") + chars;
}

/**
 * The origins a rule blocks pages of, as far as they can be named: where
 * a service worker could keep serving a blocked site's pages from its
 * cache. Pages a rule matches that were opened before it came into force
 * are remembered too (see remember).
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
 * Whether `url` is one a rule would block, whatever the device's state:
 * JavaScript's engine reads the expressions as the browser does (a regex
 * rule it can't read counts as not matching).
 */
export function matches(rule, url) {
  let res = [];
  if (rule.match === "domain") res = [domainRegex(rule.pattern)];
  else if (rule.match === "prefix") res = [prefixRegex(rule.pattern), encodedRegex(rule.pattern)];
  else if (rule.match === "regex") res = [rule.pattern];
  return res.some((re) => {
    if (re === null) return false;
    try {
      return new RegExp(re, "i").test(url);
    } catch {
      return false;
    }
  });
}

/** Most origins remembered for service workers to remove. */
export const MAX_SEEN = 200;

/**
 * `seen` ([{ origin, ids }], oldest first) with a page at `url` noted
 * against the rules (of `rules`) that match it, or `seen` itself if
 * there's nothing new. Only http(s) pages.
 */
export function remember(seen, rules, url) {
  let origin;
  try {
    const u = new URL(url);
    if (!(u.protocol in DEFAULT_PORT)) return seen;
    origin = u.origin;
  } catch {
    return seen;
  }
  const ids = rules.filter((r) => matches(r, url)).map((r) => r.id);
  if (!ids.length) return seen;
  const old = seen.find((s) => s.origin === origin);
  if (old && ids.every((id) => old.ids.includes(id))) return seen;
  const merged = { origin, ids: [...new Set([...(old ? old.ids : []), ...ids])] };
  return [...seen.filter((s) => s.origin !== origin), merged].slice(-MAX_SEEN);
}

/**
 * The origins to remove service workers and caches of when the rules
 * `ids` come into force: the ones they name, and the ones of pages they
 * match that were opened before.
 */
export function toClear(rules, seen, ids) {
  const named = rules.filter((r) => ids.includes(r.id)).flatMap(origins);
  const opened = seen.filter((s) => s.ids.some((id) => ids.includes(id))).map((s) => s.origin);
  return [...new Set([...named, ...opened])];
}

/**
 * What a rule is, for telling whether it's newly in force: an edited
 * pattern under the same id is a new rule.
 */
export function ruleKey(rule) {
  return JSON.stringify([rule.id, rule.match, rule.pattern, rule.when]);
}

/** `seen` without the rules that are gone (ids not in `ids`). */
export function prune(seen, ids) {
  const out = seen
    .map((s) => ({ origin: s.origin, ids: s.ids.filter((id) => ids.includes(id)) }))
    .filter((s) => s.ids.length);
  return out.length === seen.length && out.every((s, i) => s.ids.length === seen[i].ids.length) ? seen : out;
}

/**
 * The rules (keys, see ruleKey) that count as applied after a check: `now` if the old
 * service workers of the ones newly in force were removed; otherwise only
 * the ones of `before` still in force, so the removal is tried again.
 */
export function appliedAfter(before, now, cleared) {
  return cleared ? now : before.filter((id) => now.includes(id));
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

/** Most regexFilter rules the browser takes from an extension. */
export const MAX_REGEX_RULES = 1000;

/**
 * The browser rules for `rules` as they apply now.
 *
 * `supported(regex)` says whether the browser accepts a regular expression
 * (chrome.declarativeNetRequest.isRegexSupported; it has a memory limit
 * the server can't check). What can't be an expression (refused, or over
 * the browser's limit on how many there may be) falls back to matching
 * that blocks more, never less: a domain, to the browser's domain
 * matching; a prefix, to its host (and every name under it) where the path
 * appears, or there's an encoded character. A regex rule the browser
 * refuses can't be enforced and is reported, as is one with characters
 * other than ASCII, which the browser refuses (URLs are punycode and
 * percent-encoded, so it could never match).
 *
 * The rules that apply only while the device isn't compliant come first,
 * so they're the last to go without an expression, and the first in.
 *
 * Returns { rules, groups, problems }. Each group is the browser rules
 * for one of ours (a redirect for pages, a block for everything else), so
 * one the browser refuses can be left out without the rest. Problems are
 * { id, problem } for the service worker's console and storage.
 */
export async function toBrowserRules(rules, compliant, supported) {
  const groups = [];
  const problems = [];
  let budget = MAX_REGEX_RULES;
  // Whether the browser takes every one of `regexes`, as `count` more
  // rules within the limit; if so, they're counted.
  const take = async (regexes, count) => {
    if (count > budget) return false;
    for (const regex of regexes) {
      if (!/^[\x00-\x7f]*$/.test(regex)) return false;
      try {
        if (!await supported(regex)) return false;
      } catch {
        return false;
      }
    }
    budget -= count;
    return true;
  };
  // Regex rules have the first call on the limit (they have no fallback),
  // then the rest; compliance rules first in each.
  const nc = (r) => r.when === "not_compliant";
  const re = (r) => r.match === "regex";
  const ordered = [
    ...rules.filter((r) => re(r) && nc(r)),
    ...rules.filter((r) => re(r) && !nc(r)),
    ...rules.filter((r) => !re(r) && nc(r)),
    ...rules.filter((r) => !re(r) && !nc(r)),
  ];
  for (const rule of ordered) {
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
    switch (rule.match) {
      case "domain": {
        const regex = domainRegex(rule.pattern);
        if (await take([regex], 2)) {
          groups.push({ id: rule.id, key: ruleKey(rule), when: rule.when, rules: pair({ regexFilter: regex }) });
        } else {
          // The browser's own domain matching: the host and the names under it.
          groups.push({ id: rule.id, key: ruleKey(rule), when: rule.when, rules: pair({ requestDomains: [rule.pattern.toLowerCase().replace(/\.$/, "")] }) });
          problems.push({ id: rule.id, problem: "not taken by the browser as an expression: matched as a domain, without the trailing-dot form" });
        }
        break;
      }
      case "prefix": {
        const p = parsePrefix(rule.pattern);
        if (p === null) {
          problems.push({ id: rule.id, problem: "not an http(s) URL" });
          break;
        }
        const regex = prefixRegex(rule.pattern);
        const encoded = encodedRegex(rule.pattern);
        // Both expressions, or neither: four rules for a path, two without.
        if (encoded === null ? await take([regex], 2) : await take([regex, encoded], 4)) {
          const out = pair({ regexFilter: regex });
          if (encoded !== null) out.push(...pair({ regexFilter: encoded }));
          groups.push({ id: rule.id, key: ruleKey(rule), when: rule.when, rules: out });
          break;
        }
        // The server refuses the URL filter's special characters in
        // prefixes, so the path can be a plain URL filter.
        const out = pair(p.rest === "/" ? { requestDomains: [p.host] } : { requestDomains: [p.host], urlFilter: p.rest });
        for (const c of respellings(rule.pattern)) out.push(...pair({ requestDomains: [p.host], urlFilter: c }));
        groups.push({ id: rule.id, key: ruleKey(rule), when: rule.when, rules: out });
        problems.push({ id: rule.id, problem: "not taken by the browser as an expression: its host is blocked where the path appears, or a character that respells it" });
        break;
      }
      case "regex":
        if (/[^\x00-\x7f]/.test(rule.pattern)) {
          problems.push({ id: rule.id, problem: "the browser refuses characters other than ASCII in a regular expression" });
        } else if (await take([rule.pattern], 2)) {
          groups.push({ id: rule.id, key: ruleKey(rule), when: rule.when, rules: pair({ regexFilter: rule.pattern }) });
        } else {
          problems.push({ id: rule.id, problem: "the browser refuses this regular expression, or there are too many" });
        }
        break;
      default:
        problems.push({ id: rule.id, problem: "unknown match kind" });
    }
  }
  // Compliance rules first in the browser too, so they're the first in if
  // the rules are added one at a time.
  groups.sort((a, b) => Number(b.when === "not_compliant") - Number(a.when === "not_compliant"));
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
