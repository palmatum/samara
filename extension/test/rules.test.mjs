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
import { domainRegex, prefixRegex, toBrowserRules, applies, blockPath } from "../rules.js";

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
  assert.deepEqual(ok.rules.map((r) => r.action.redirect.extensionPath), [
    "/blocked.html?rule=paste", "/blocked.html?rule=future"]);
  const not = await toBrowserRules(rules, false, all);
  assert.equal(not.rules.length, 3);
  assert.deepEqual(not.rules.map((r) => r.id), [1, 2, 3], "ids are 1..n");
  for (const r of not.rules) {
    assert.equal(r.action.type, "redirect");
    assert.deepEqual(r.condition.resourceTypes, ["main_frame", "sub_frame"]);
    assert.equal(r.condition.isUrlFilterCaseSensitive, false);
    assert.ok(r.condition.regexFilter);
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
  assert.deepEqual(rules.map((r) => r.condition.requestDomains), [["paste.example"], ["emr.example.com"], ["emr.example.com"]]);
  assert.equal(rules[1].condition.urlFilter, "/admin");
  assert.equal(rules[2].condition.urlFilter, undefined, "the whole host");
  for (const r of rules) assert.equal(r.condition.regexFilter, undefined);
  assert.deepEqual(problems.map((p) => p.id), ["d", "p", "root", "r", "bad", "k"]);
});

test("rule ids reach the block page intact", () => {
  assert.equal(blockPath({ id: "a&b=c#d" }), "/blocked.html?rule=a%26b%3Dc%23d");
});
