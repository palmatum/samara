// SPDX-License-Identifier: AGPL-3.0-or-later
// What the service worker accepts from its content scripts for DLP, and
// what it hands the agent. See docs/browser.md#dlp-uploads-and-pastes.
//
// A content script runs in the page's process, so a compromised page can
// send anything through it. Everything is checked here again, the page's
// origin comes from the browser (never the message), and nothing goes to
// the agent for a channel no rule covers.

export const UPLOAD = "browser_upload";
export const PASTE = "browser_paste";
export const CHANNELS = [UPLOAD, PASTE];
/** Most content sent for one upload or paste (the agent's limit). */
export const MAX_DATA = 16 * 1024 * 1024;
/** The same in base64. */
export const MAX_BASE64 = Math.ceil(MAX_DATA / 3) * 4;
/** Longest file name the agent takes, in bytes. */
export const MAX_NAME = 255;
/** Most scans the worker has in hand at once; more are refused. */
export const MAX_IN_FLIGHT = 4;

const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** The DLP channels the agent's device state lists, only the known ones. */
export function channelsFrom(state) {
  const c = state && Array.isArray(state.dlp_channels) ? state.dlp_channels : [];
  return CHANNELS.filter((x) => c.includes(x));
}

/** The page's origin, if the sender is a web page in a tab, else null. */
export function senderOrigin(sender, extensionId) {
  if (!sender || sender.id !== extensionId || !sender.tab) return null;
  const o = sender.origin;
  if (typeof o !== "string") return null;
  let u;
  try {
    u = new URL(o);
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  return u.origin;
}

/** Bytes of a base64 string's content. */
export function decodedLength(b64) {
  const pad = b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0;
  return (b64.length / 4) * 3 - pad;
}

/**
 * The request for the agent, from a content script's message, or a
 * string saying why there is none.
 */
export function toScan(m, origin, channels) {
  if (!m || typeof m !== "object") return "not a message";
  if (!CHANNELS.includes(m.channel)) return "unknown channel";
  if (!channels.includes(m.channel)) return "not covered";
  if (typeof m.data !== "string" || m.data.length > MAX_BASE64 || m.data.length % 4 !== 0 || !BASE64.test(m.data)) {
    return "bad content";
  }
  const len = decodedLength(m.data);
  if (!Number.isSafeInteger(m.size) || m.size < len) return "bad size";
  const name = m.channel === PASTE ? "" : m.name;
  if (typeof name !== "string" || new TextEncoder().encode(name).length > MAX_NAME) return "bad name";
  return { type: "scan", channel: m.channel, url: origin + "/", name, size: m.size, data: m.data };
}
