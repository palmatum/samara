// SPDX-License-Identifier: AGPL-3.0-or-later
// The URL rule translation (extension/rules.js): a rule is no weaker in the
// browser than it reads in the console. Run: node --test extension/test/
//
// The browser matches regexFilter with RE2, case-insensitively here; the
// expressions use only syntax RE2 and JavaScript read the same way, so
// they're checked with JavaScript's engine. The browser test
// (scripts/extension-browser-test.mjs) checks the real thing.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  domainRegex, prefixRegex, encodedRegex, toBrowserRules, applies, blockPath, origins, install,
  matches as ruleMatches, remember, toClear, appliedAfter, ruleKey, prune, MAX_SEEN, MAX_REGEX_RULES,
} from "../rules.js";

const matches = (re, url) => new RegExp(re, "i").test(url);
const all = async () => true;

test("a domain rule covers the host, the names under it, and their other forms", () => {
  const re = domainRegex("paste.example");
  for (const url of [
    "https://paste.example/",
    "https://paste.example",
    "http://paste.example/x?y",
    "https://www.paste.example/",
    "https://a.b.paste.example:8443/",
    "https://paste.example./",
    "https://www.paste.example./x",
    "https://user@paste.example/",
    "https://user:pw@www.paste.example/",
    "https://paste.example:443/",
    "https://PASTE.Example/",
    "https://paste.example?q",
    "https://paste.example#f",
  ]) assert.ok(matches(re, url), url);
  for (const url of [
    "https://notpaste.example/",
    "https://paste.example.evil/",
    "https://paste.examplex/",
    "https://evil/paste.example/",
    "https://evil/?u=https://paste.example/",
    "https://evil/#paste.example",
    "https://paste.example@evil/",
    "https://paste-example/",
    "https://pasteXexample/",
  ]) assert.ok(!matches(re, url), url);
  // A trailing dot in the pattern is the same name.
  assert.equal(domainRegex("paste.example."), re);
  assert.ok(matches(domainRegex("10.0.0.1"), "http://10.0.0.1:8080/"));
  assert.ok(!matches(domainRegex("10.0.0.1"), "http://110.0.0.1/"));
});

test("a prefix rule covers the URL's other forms, and nothing beside it", () => {
  const re = prefixRegex("https://emr.example.com/");
  for (const url of [
    "https://emr.example.com/",
    "https://emr.example.com",
    "https://emr.example.com/patients/1",
    "https://emr.example.com?x",
    "https://emr.example.com./",
    "https://u@emr.example.com/",
    "https://u:p@emr.example.com./x",
    "https://emr.example.com:443/",
    "https://EMR.example.com/",
  ]) assert.ok(matches(re, url), url);
  for (const url of [
    "http://emr.example.com/",
    "https://emr.example.com:8443/",
    "https://www.emr.example.com/",
    "https://emr.example.com.evil/",
    "https://emr.example.community/",
    "https://evil/https://emr.example.com/",
    "https://emr.example.com@evil/",
    "https://emrXexample.com/",
  ]) assert.ok(!matches(re, url), url);

  const path = prefixRegex("https://emr.example.com/admin?x=1");
  assert.ok(matches(path, "https://emr.example.com/admin?x=1&y"));
  assert.ok(matches(path, "https://u@emr.example.com.:443/admin?x=1"));
  assert.ok(!matches(path, "https://emr.example.com/admin?x=2"));
  // Extra slashes are the same path to a server.
  for (const url of [
    "https://emr.example.com//admin?x=1",
    "https://emr.example.com///admin?x=1",
  ]) assert.ok(matches(path, url), url);
  const dashes = prefixRegex("https://a.example/a-b_c~d.e/f");
  assert.ok(matches(dashes, "https://a.example/a-b_c~d.e//f/g"));
  assert.ok(!matches(dashes, "https://a.example/a-b_c~dXe/f"));
  // A long path is still a small expression (the browser has a memory limit).
  assert.ok(prefixRegex("https://a.example/" + "administrator/".repeat(20)).length < 400);
  assert.ok(!matches(path, "https://emr.example.com/adminx?x=1".replace("x?", "?y")));
  assert.ok(!matches(path, "https://emr.example.com/"));
  // Regex characters in the path are literal.
  const odd = prefixRegex("https://a.example/a.b(c)+$");
  assert.ok(matches(odd, "https://a.example/a.b(c)+$"));
  assert.ok(!matches(odd, "https://a.example/aXb(c)+$"));
  // A port other than the default is required.
  const port = prefixRegex("http://a.example:8080/");
  assert.ok(matches(port, "http://a.example:8080/x"));
  assert.ok(!matches(port, "http://a.example/x"));
  assert.ok(!matches(port, "http://a.example:80/x"));
  assert.ok(!matches(port, "http://a.example:80800/x"));
  assert.ok(matches(prefixRegex("http://a.example/"), "http://a.example:80/"));
  assert.ok(!matches(prefixRegex("http://a.example/"), "http://a.example:443/"));
  // Not something the server would have stored.
  for (const p of ["javascript:alert(1)", "ftp://a.example/", "https://u@a.example/", "https://a.example/#x", "nope"]) {
    assert.equal(prefixRegex(p), null, p);
  }
});

const rule = (id, match, pattern, when = "always", extra = {}) =>
  ({ id, name: "Rule " + id, match, pattern, when, message: "", ...extra });

test("an encoded character in a prefix rule's path blocks the host's encoded paths", () => {
  const enc = encodedRegex("https://emr.example.com/administrator");
  for (const url of [
    "https://emr.example.com/%61dministrator",
    "https://emr.example.com/%41DMINISTRATOR/x",
    "https://u@emr.example.com.:443//%61dministrator",
    "https://emr.example.com/x%2f",
  ]) assert.ok(matches(enc, url), url);
  for (const url of [
    "https://emr.example.com/administrator?q=%41",
    "https://emr.example.com/public#%41",
    "https://www.emr.example.com/%61",
    "http://emr.example.com/%61",
    "https://emr.example.com.evil/%61",
    "https://evil/?u=https://emr.example.com/%61",
  ]) assert.ok(!matches(enc, url), url);
  // With a query, the query is part of what could be encoded.
  const q = encodedRegex("https://emr.example.com/a?x=1");
  assert.ok(matches(q, "https://emr.example.com/a?%78=1"));
  assert.ok(!matches(q, "https://emr.example.com/a?x=1#%41"));
  assert.equal(encodedRegex("https://emr.example.com/"), null, "no path, nothing to encode");
  assert.equal(encodedRegex("nope"), null);
  // Every encoded form of the path is matched by one expression or the other.
  const rule = { match: "prefix", pattern: "https://emr.example.com/administrator" };
  const path = "administrator";
  for (let i = 0; i < path.length; i++) {
    const c = path[i];
    for (const code of [c.charCodeAt(0).toString(16), c.charCodeAt(0).toString(16).toUpperCase(), c.toUpperCase().charCodeAt(0).toString(16)]) {
      const url = "https://emr.example.com/" + path.slice(0, i) + "%" + code + path.slice(i + 1);
      assert.ok(ruleMatches(rule, url), url);
    }
  }
});

test("compliance rules apply unless the device is known compliant", async () => {
  const rules = [
    rule("paste", "domain", "paste.example"),
    rule("emr", "prefix", "https://emr.example.com/", "not_compliant"),
    rule("future", "domain", "future.example", "when_the_moon_is_full"),
  ];
  assert.ok(applies(rules[0], true));
  assert.ok(!applies(rules[1], true));
  assert.ok(applies(rules[1], false));
  assert.ok(applies(rules[2], true), "an unknown condition applies always");

  const ok = await toBrowserRules(rules, true, all);
  assert.deepEqual(ok.groups.map((g) => g.id), ["paste", "future"]);
  assert.deepEqual(ok.rules.filter((r) => r.action.type === "redirect").map((r) => r.action.redirect.extensionPath), [
    "/blocked.html?rule=paste", "/blocked.html?rule=future"]);
  const not = await toBrowserRules(rules, false, all);
  assert.equal(not.groups.length, 3);
  assert.equal(not.rules.length, 6);
  assert.deepEqual(not.rules.map((r) => r.id), [1, 2, 3, 4, 5, 6], "ids are 1..n");
  for (const g of not.groups) {
    const [page, rest] = g.rules;
    // Pages and frames go to the block page...
    assert.equal(page.action.type, "redirect");
    assert.deepEqual(page.condition.resourceTypes, ["main_frame", "sub_frame"]);
    assert.equal(page.condition.excludedResourceTypes, undefined);
    // ...and every other request to the site is refused.
    assert.equal(rest.action.type, "block");
    assert.deepEqual(rest.condition.excludedResourceTypes, ["main_frame", "sub_frame"]);
    assert.equal(rest.condition.resourceTypes, undefined);
    for (const r of g.rules) {
      assert.equal(r.condition.isUrlFilterCaseSensitive, false);
      assert.ok(r.condition.regexFilter);
    }
    assert.equal(page.condition.regexFilter, rest.condition.regexFilter);
  }
  assert.deepEqual(not.problems, []);
});

test("a regex rule is passed on as written", async () => {
  const { rules } = await toBrowserRules([rule("a", "regex", "^https://[a-z]+\\.example/admin")], true, all);
  assert.equal(rules[0].condition.regexFilter, "^https://[a-z]+\\.example/admin");
});

test("what the browser refuses falls back to blocking more, or is reported", async () => {
  const none = async () => false;
  const { rules, problems } = await toBrowserRules([
    rule("d", "domain", "Paste.Example."),
    rule("p", "prefix", "https://emr.example.com/admin"),
    rule("root", "prefix", "https://emr.example.com/"),
    rule("r", "regex", "(a+)+"),
    rule("bad", "prefix", "javascript:alert(1)"),
    rule("k", "glob", "*"),
  ], true, none);
  assert.deepEqual(rules.map((r) => r.condition.requestDomains),
    [["paste.example"], ["paste.example"], ...Array(8).fill(["emr.example.com"])]);
  assert.deepEqual(rules.slice(2).map((r) => r.condition.urlFilter), ["/admin", "/admin", "%", "%", ";", ";", undefined, undefined],
    "the path or a character that respells it on the host; the whole host for its root");
  for (const r of rules) assert.equal(r.condition.regexFilter, undefined);
  assert.deepEqual(problems.map((p) => p.id), ["r", "d", "p", "root", "bad", "k"], "regex rules are looked at first");
});

test("rule ids reach the block page intact", () => {
  assert.equal(blockPath({ id: "a&b=c#d" }), "/blocked.html?rule=a%26b%3Dc%23d");
});

test("what the browser can't take never reaches it, and a throw is a refusal", async () => {
  const seen = [];
  const { groups, problems } = await toBrowserRules([
    rule("idn", "regex", "^https://bücher\\.example/"),
    rule("ok", "regex", "^https://a\\.example/"),
    rule("boom", "regex", "^https://b\\.example/"),
    // The server stores domains in punycode; one that isn't never reaches the check.
    rule("u", "domain", "bücher.example"),
  ], true, async (re) => {
    seen.push(re);
    if (re.includes("b\\.example")) throw new Error("no");
    return true;
  });
  assert.deepEqual(groups.map((g) => g.id), ["ok", "u"]);
  assert.equal(groups[1].rules[0].condition.regexFilter, undefined);
  assert.deepEqual(problems.map((p) => p.id), ["idn", "boom", "u"]);
  assert.match(problems[0].problem, /ASCII/);
  assert.ok(!seen.some((re) => /[^\x00-\x7f]/.test(re)));
  // A thrown check on a prefix falls back to blocking more.
  const p = await toBrowserRules([rule("p", "prefix", "https://emr.example.com/x")], true, async () => {
    throw new Error("no");
  });
  assert.deepEqual(p.groups[0].rules[0].condition.requestDomains, ["emr.example.com"]);
});

test("the origins whose service workers are removed when a rule comes into force", () => {
  assert.deepEqual(origins(rule("d", "domain", "Paste.Example.")), ["https://paste.example", "http://paste.example"]);
  assert.deepEqual(origins(rule("p", "prefix", "https://emr.example.com:8443/app")), ["https://emr.example.com:8443"]);
  assert.deepEqual(origins(rule("r", "regex", "^https://x/")), []);
  assert.deepEqual(origins(rule("bad", "prefix", "nope")), []);
});

test("one rule the browser refuses doesn't hold back the others", async () => {
  const { rules, groups } = await toBrowserRules([
    rule("a", "domain", "a.example"),
    rule("bad", "domain", "bad.example"),
    rule("emr", "prefix", "https://emr.example.com/", "not_compliant"),
  ], false, all);
  let installed = [{ id: 99 }];
  const dnr = {
    getDynamicRules: async () => installed,
    updateDynamicRules: async ({ removeRuleIds = [], addRules = [] }) => {
      if (addRules.some((r) => r.condition.regexFilter.includes("bad"))) throw new Error("refused");
      installed = installed.filter((r) => !removeRuleIds.includes(r.id)).concat(addRules);
    },
  };
  const problems = await install(dnr, rules, groups);
  assert.deepEqual(problems.map((p) => p.id), ["bad"]);
  // The compliance rule first.
  assert.deepEqual(groups.map((g) => g.id), ["emr", "a", "bad"]);
  assert.deepEqual(installed.map((r) => r.id), [1, 2, 3, 4], "the old rules gone, every other rule in");
  // When the set is taken whole, it replaces what was there.
  const fine = { ...dnr, updateDynamicRules: async ({ removeRuleIds = [], addRules = [] }) => {
    installed = installed.filter((r) => !removeRuleIds.includes(r.id)).concat(addRules);
  } };
  assert.deepEqual(await install(fine, rules.slice(0, 2), groups.slice(0, 1)), []);
  assert.deepEqual(installed.map((r) => r.id), [1, 2]);
});

test("past the browser's limit on expressions, rules block more, and compliance rules keep theirs", async () => {
  const many = [];
  for (let i = 0; i < MAX_REGEX_RULES / 2 + 10; i++) many.push(rule("d" + i, "domain", `d${i}.example`));
  many.push(rule("emr", "prefix", "https://emr.example.com/chart", "not_compliant"));
  many.push(rule("r", "regex", "^https://r\\.example/"));
  const { rules, groups, problems } = await toBrowserRules(many, false, all);
  assert.ok(rules.filter((r) => r.condition.regexFilter).length <= MAX_REGEX_RULES);
  assert.equal(groups[0].id, "emr");
  assert.equal(groups[0].rules.length, 4);
  assert.ok(groups[0].rules.every((r) => r.condition.regexFilter), "the compliance rule is an expression");
  const last = groups.find((g) => g.id === "d" + (MAX_REGEX_RULES / 2 + 9));
  assert.deepEqual(last.rules[0].condition.requestDomains, ["d509.example"], "a domain over the limit is matched as a domain");
  // Regex rules have no fallback, so they come first.
  assert.ok(!problems.some((p) => p.id === "r"));
  assert.ok(groups.find((g) => g.id === "r").rules[0].condition.regexFilter);
  // A regex over the limit is reported.
  const regexes = [];
  for (let i = 0; i < MAX_REGEX_RULES / 2 + 1; i++) regexes.push(rule("r" + i, "regex", `^https://r${i}\\.example/`));
  const over = await toBrowserRules(regexes, true, all);
  assert.deepEqual(over.problems.map((p) => p.id), ["r" + MAX_REGEX_RULES / 2]);
  // The reviewer's case: many compliance prefixes don't starve a regex rule.
  const prefixes = [];
  for (let i = 0; i < 260; i++) prefixes.push(rule("p" + i, "prefix", `https://p${i}.example/x`, "not_compliant"));
  const starved = await toBrowserRules([...prefixes, rule("r", "regex", "^https://r\\.example/")], false, all);
  assert.ok(starved.groups.find((g) => g.id === "r"), "the regex rule is in force");
  // A prefix over the limit blocks its host where the path appears.
  const p = await toBrowserRules([...many.slice(0, MAX_REGEX_RULES / 2), rule("p", "prefix", "https://p.example/x")], true, all);
  const pg = p.groups.find((g) => g.id === "p");
  assert.deepEqual(pg.rules.map((r) => r.condition.urlFilter), ["/x", "/x", "%", "%", ";", ";"]);
  // Exactly at the limit is fine.
  const at = await toBrowserRules(many.slice(0, MAX_REGEX_RULES / 2), true, all);
  assert.equal(at.rules.filter((r) => r.condition.regexFilter).length, MAX_REGEX_RULES);
  assert.deepEqual(at.problems, []);
});

test("pages a rule matches are remembered, so their workers can be removed when it comes into force", () => {
  const rules = [
    rule("apps", "domain", "apps.example", "not_compliant"),
    rule("emr", "prefix", "https://emr.example.com/chart", "not_compliant"),
    rule("r", "regex", "^https://r\\.example/admin"),
    rule("bad", "regex", "(?P<x>"),
  ];
  let seen = [];
  seen = remember(seen, rules, "https://www.apps.example:8443/sw-page");
  seen = remember(seen, rules, "https://emr.example.com/%63hart");
  seen = remember(seen, rules, "https://r.example/admin/x");
  assert.deepEqual(seen, [
    { origin: "https://www.apps.example:8443", ids: ["apps"] },
    { origin: "https://emr.example.com", ids: ["emr"] },
    { origin: "https://r.example", ids: ["r"] },
  ]);
  // Nothing else is noted, and nothing twice.
  for (const url of ["https://other.example/", "https://emr.example.com/public", "chrome://settings", "nope",
    "https://www.apps.example:8443/again"]) {
    assert.equal(remember(seen, rules, url), seen, url);
  }
  // The newest are kept.
  let lots = [];
  for (let i = 0; i < MAX_SEEN + 5; i++) lots = remember(lots, rules, `https://h${i}.apps.example/`);
  assert.equal(lots.length, MAX_SEEN);
  assert.equal(lots.at(-1).origin, `https://h${MAX_SEEN + 4}.apps.example`);
  assert.equal(lots[0].origin, "https://h5.apps.example");

  assert.deepEqual(toClear(rules, seen, ["apps"]).sort(),
    ["http://apps.example", "https://apps.example", "https://www.apps.example:8443"]);
  assert.deepEqual(toClear(rules, seen, ["emr", "r"]).sort(), ["https://emr.example.com", "https://r.example"]);
  assert.deepEqual(toClear(rules, seen, []), []);
});

test("a rule whose old workers couldn't be removed isn't counted as applied, so it's tried again", () => {
  assert.deepEqual(appliedAfter(["a", "b"], ["a", "c"], true), ["a", "c"]);
  assert.deepEqual(appliedAfter(["a", "b"], ["a", "c"], false), ["a"]);
  assert.deepEqual(appliedAfter([], ["a"], false), []);
});

test("a prefix rule covers the site's sockets", () => {
  const re = prefixRegex("https://emr.example.com/api");
  assert.ok(matches(re, "wss://emr.example.com/api/x"));
  assert.ok(matches(encodedRegex("https://emr.example.com/api"), "wss://emr.example.com/%61pi"));
  assert.ok(!matches(re, "ws://emr.example.com/api/x"), "the secure site's, not a plain one");
  const plain = prefixRegex("http://a.example:8080/");
  assert.ok(matches(plain, "ws://a.example:8080/x"));
  assert.ok(!matches(plain, "wss://a.example:8080/x"));
  assert.ok(!matches(plain, "xws://a.example:8080/x"));
});

test("path parameters and a query's plus signs are respellings too", () => {
  const rule = { match: "prefix", pattern: "https://emr.example.com/admin/x" };
  for (const url of [
    "https://emr.example.com/admin;x/x",
    "https://emr.example.com/;/admin/x",
    "https://emr.example.com/z/..;/admin/x",
  ]) assert.ok(ruleMatches(rule, url), url);
  assert.ok(!ruleMatches(rule, "https://emr.example.com/public?a=b+c"), "a plus in the query of a rule without one");
  const q = { match: "prefix", pattern: "https://emr.example.com/s?q=a%20b" };
  assert.ok(ruleMatches(q, "https://emr.example.com/s?q=a+b"));
  assert.ok(!ruleMatches(q, "https://emr.example.com/s#a+b"));
});

test("an edited rule is a new one, and pages noted for rules that are gone are forgotten", () => {
  const a = rule("a", "prefix", "https://a.example/x");
  assert.notEqual(ruleKey(a), ruleKey({ ...a, pattern: "https://a.example/" }));
  assert.notEqual(ruleKey(a), ruleKey({ ...a, when: "not_compliant" }));
  assert.notEqual(ruleKey(a), ruleKey({ ...a, match: "domain" }));
  assert.equal(ruleKey(a), ruleKey({ ...a, name: "renamed", message: "new" }));
  const seen = [{ origin: "https://a.example", ids: ["a", "gone"] }, { origin: "https://g.example", ids: ["gone"] }];
  assert.deepEqual(prune(seen, ["a"]), [{ origin: "https://a.example", ids: ["a"] }]);
  assert.equal(prune(seen, ["a", "gone"]), seen, "nothing to forget, nothing written");
});

test("compliance rules come first in the browser, after regex rules have had the limit", async () => {
  const { groups } = await toBrowserRules([
    rule("d", "domain", "d.example"),
    rule("r", "regex", "^https://r\\.example/"),
    rule("emr", "prefix", "https://emr.example.com/", "not_compliant"),
  ], false, all);
  assert.deepEqual(groups.map((g) => g.id), ["emr", "r", "d"]);
  assert.equal(groups[0].key, ruleKey(rule("emr", "prefix", "https://emr.example.com/", "not_compliant")));
});
