// SPDX-License-Identifier: AGPL-3.0-or-later
// The extension's content script, in every page and frame: hands what the
// user pastes, picks in a file input or drops on the page to the service
// worker, which passes it to the Samara agent to scan. See
// docs/browser.md#dlp-uploads-and-pastes.
//
// Only events the browser says the user caused (isTrusted) count, so a page
// can't make it send anything by firing its own. Nothing is read until the
// worker says a rule covers the channel. The page sees nothing of this: it
// runs in the extension's isolated world, its listeners only read, and it
// never stops or changes an event.
(() => {
  const UPLOAD = "browser_upload";
  const PASTE = "browser_paste";
  // The agent's limits (extension/dlp.js).
  const MAX_DATA = 16 * 1024 * 1024;
  /** Most files taken from one event; the rest are counted, not read. */
  const MAX_FILES = 20;
  /** Most uploads and pastes waiting in a page. */
  const MAX_QUEUED = 8;

  let queue = Promise.resolve();
  let queued = 0;

  const send = (m) => chrome.runtime.sendMessage(m);

  /** The channels a rule covers, from the worker; none if it can't say. */
  async function covered() {
    try {
      const c = await send({ type: "dlp-channels" });
      return Array.isArray(c) ? c : [];
    } catch {
      return [];
    }
  }

  /** The first MAX_DATA bytes of a blob, in base64. */
  function base64(blob) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result).slice(String(r.result).indexOf(",") + 1));
      r.onerror = () => reject(r.error);
      r.readAsDataURL(blob.slice(0, MAX_DATA));
    });
  }

  /** Run `work` after what's waiting, unless too much is. */
  function later(work) {
    if (queued >= MAX_QUEUED) {
      console.warn("Samara: an upload or paste wasn't scanned: too many are waiting");
      return;
    }
    queued++;
    queue = queue.then(work).catch((e) => console.warn("Samara: " + (e && e.message || e))).finally(() => queued--);
  }

  async function submit(channel, blob, name) {
    const data = await base64(blob);
    await send({ type: "dlp-scan", channel, name, size: blob.size, data });
  }

  function files(list) {
    const all = Array.from(list || []);
    if (all.length > MAX_FILES) {
      console.warn(`Samara: ${all.length - MAX_FILES} of ${all.length} files weren't scanned`);
    }
    return all.slice(0, MAX_FILES);
  }

  function uploads(list) {
    const chosen = files(list);
    if (!chosen.length) return;
    later(async () => {
      if (!(await covered()).includes(UPLOAD)) return;
      for (const f of chosen) await submit(UPLOAD, f, f.name);
    });
  }

  addEventListener("paste", (e) => {
    if (!e.isTrusted || !e.clipboardData) return;
    // Read now: the clipboard's data is gone once the event is over.
    const text = e.clipboardData.getData("text/plain");
    const pasted = files(e.clipboardData.files);
    if (text) {
      const blob = new Blob([text]);
      later(async () => {
        if ((await covered()).includes(PASTE)) await submit(PASTE, blob, "");
      });
    }
    if (pasted.length) uploads(pasted);
  }, true);

  addEventListener("drop", (e) => {
    if (e.isTrusted && e.dataTransfer) uploads(e.dataTransfer.files);
  }, true);

  // A file input's choice, read on "input": it comes before "change", and
  // this listener (on the window, capturing, added first) runs before any
  // of the page's, so the page can't swap the files first.
  //
  // An input inside a shadow root sends "input" out of it (it's composed),
  // but out there its target is the root's host, open or closed. So on
  // seeing a host, the listener adds itself to the host's shadow root,
  // which the event reaches next, where the target is the input (or the
  // next host in). The browser runs listeners added to the rest of the
  // event's path while it's on its way, so the first choice counts too.
  const seen = new WeakSet();
  const watched = new WeakSet();
  function onInput(e) {
    const t = e.target;
    if (!e.isTrusted || seen.has(e)) return;
    if (t instanceof HTMLInputElement && t.type === "file") {
      // Once per event: a slotted input is the target at its host's root too.
      seen.add(e);
      uploads(t.files);
      return;
    }
    const root = t instanceof Element ? chrome.dom.openOrClosedShadowRoot(t) : null;
    if (root && !watched.has(root)) {
      watched.add(root);
      root.addEventListener("input", onInput, true);
    }
  }
  addEventListener("input", onInput, true);
})();
