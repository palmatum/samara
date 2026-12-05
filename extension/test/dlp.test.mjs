// SPDX-License-Identifier: AGPL-3.0-or-later
// What the service worker takes from content scripts for DLP
// (extension/dlp.js): a page can't widen what is sent, nor say where it
// came from. Run: node --test extension/test/
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CHANNELS, MAX_BASE64, MAX_DATA, MAX_NAME, PASTE, UPLOAD, channelsFrom, decodedLength, senderOrigin, toScan,
} from "../dlp.js";

const ID = "abcdefghijklmnopabcdefghijklmnop";
const b64 = (s) => Buffer.from(s).toString("base64");
const msg = (o = {}) => ({ type: "dlp-scan", channel: UPLOAD, name: "a.txt", size: 3, data: b64("abc"), ...o });

test("only the known channels the agent lists are covered", () => {
  assert.deepEqual(channelsFrom({ dlp_channels: [PASTE, "usb", UPLOAD, 7] }), [UPLOAD, PASTE]);
  assert.deepEqual(channelsFrom({ dlp_channels: "browser_paste" }), []);
  assert.deepEqual(channelsFrom(null), []);
  assert.deepEqual(channelsFrom({}), []);
});

test("the origin is the browser's, and only a web page's in a tab", () => {
  const tab = { id: 1 };
  assert.equal(senderOrigin({ id: ID, tab, origin: "https://a.example" }, ID), "https://a.example");
  assert.equal(senderOrigin({ id: ID, tab, origin: "http://a.example:8080" }, ID), "http://a.example:8080");
  for (const s of [
    { id: "other", tab, origin: "https://a.example" }, // another extension
    { id: ID, origin: "https://a.example" }, // no tab: the extension itself
    { id: ID, tab, origin: `chrome-extension://${ID}` }, // the block page
    { id: ID, tab, origin: "null" }, // a data: or sandboxed frame
    { id: ID, tab, origin: "file://" },
    { id: ID, tab },
    { id: ID, tab, origin: 5 },
    null,
  ]) assert.equal(senderOrigin(s, ID), null, JSON.stringify(s));
});

test("a scan request carries the origin, never a URL from the page", () => {
  const r = toScan(msg({ url: "https://evil.example/x?token=1" }), "https://a.example", CHANNELS);
  assert.deepEqual(r, { type: "scan", channel: UPLOAD, url: "https://a.example/", name: "a.txt", size: 3, data: b64("abc") });
});

test("nothing is sent for a channel no rule covers", () => {
  assert.equal(toScan(msg(), "https://a.example", [PASTE]), "not covered");
  assert.equal(toScan(msg({ channel: PASTE, name: "" }), "https://a.example", [UPLOAD]), "not covered");
  assert.equal(toScan(msg({ channel: "usb" }), "https://a.example", ["usb", ...CHANNELS]), "unknown channel");
  assert.equal(toScan(null, "https://a.example", CHANNELS), "not a message");
});

test("content is base64 within the agent's limit", () => {
  const ok = (o) => typeof toScan(msg(o), "https://a.example", CHANNELS) === "object";
  assert.ok(ok({ data: "", size: 0 }));
  assert.ok(ok({ data: b64("ab"), size: 2 }));
  assert.ok(!ok({ data: "abc" }), "not a whole number of groups");
  assert.ok(!ok({ data: "ab!=" }), "not base64");
  assert.ok(!ok({ data: 5 }));
  assert.ok(!ok({ data: ["YWJj"] }));
  const full = "A".repeat(MAX_BASE64);
  assert.ok(decodedLength(full) >= MAX_DATA);
  assert.ok(ok({ data: full, size: decodedLength(full) }));
  assert.ok(!ok({ data: full + "AAAA", size: decodedLength(full) + 3 }), "over the limit");
});

test("the size is the whole's, never less than what was sent", () => {
  const ok = (o) => typeof toScan(msg(o), "https://a.example", CHANNELS) === "object";
  assert.ok(ok({ size: 3 }));
  assert.ok(ok({ size: 1e9 }), "a large file, partly sent");
  assert.ok(!ok({ size: 2 }));
  assert.ok(!ok({ size: -1 }));
  assert.ok(!ok({ size: 1.5 }));
  assert.ok(!ok({ size: "3" }));
  assert.ok(!ok({ size: 2 ** 53 }));
  assert.equal(decodedLength(b64("a")), 1);
  assert.equal(decodedLength(b64("ab")), 2);
  assert.equal(decodedLength(b64("abc")), 3);
});

test("names: an upload's up to the agent's limit in bytes; a paste has none", () => {
  const scan = (o) => toScan(msg(o), "https://a.example", CHANNELS);
  assert.equal(scan({ name: "é".repeat(MAX_NAME / 2 | 0) }).name.length, MAX_NAME / 2 | 0);
  assert.equal(scan({ name: "é".repeat(128) }), "bad name", "256 bytes");
  assert.equal(scan({ name: 5 }), "bad name");
  assert.equal(scan({ channel: PASTE, name: "secret.txt" }).name, "");
});
