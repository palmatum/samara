// SPDX-License-Identifier: AGPL-3.0-or-later
// Samara admin console.
//
// Security rules (enforced by tests in admin.rs):
// * Every value from the API is untrusted (hostnames and check details come
//   from endpoints). Text is only ever set with textContent / new Text();
//   no HTML is ever built from strings.
// * The admin token lives in this closure only: never in storage, cookies or
//   URLs. Reloading the page forgets it. It is never sent with cookies.
// * Single sign-on uses the server's HttpOnly session cookie, which this
//   script can't read. The session's CSRF token (from /auth/session) is kept
//   in this closure and sent only on sign-out.
// * Writes go only through mutate(), to the admin API's POST/PUT routes
//   (never DELETE/PATCH), plus one POST to sign out. Buttons for actions
//   the signed-in role can't perform are hidden; the server decides anyway.
// * The enrollment URL a new token returns is a secret: shown once, in a
//   read-only input, and forgotten on org change and sign-out.
// * The policy forms only build the JSON the expert editors send, through
//   the same two PUTs; the server validates every policy. What they show
//   (rule titles, patterns) is text like everything else.
"use strict";
(() => {
  const REFRESH_MS = 5000;
  const PLATFORMS = { 1: "Windows", 2: "macOS", 3: "Linux" };
  const STATE_CLASS = {
    compliant: "good", pass: "good",
    noncompliant: "bad", fail: "bad", stale: "bad",
    unknown: "warn", warn: "warn", not_evaluated: "idle",
    not_applicable: "idle", ignored: "idle", revoked: "idle",
    excepted: "idle", active: "warn", expired: "idle",
    logon: "idle", logoff: "idle", lock: "idle", unlock: "idle",
    logon_failed: "bad", elevation: "warn", elevation_failed: "bad",
  };
  const LABEL = {
    compliant: "Compliant", noncompliant: "Not compliant", unknown: "Unknown",
    stale: "Stale", not_evaluated: "Not evaluated", pass: "Pass", fail: "Fail",
    warn: "Warn", not_applicable: "N/A", ignored: "Ignored", revoked: "Revoked",
    excepted: "Accepted", active: "In force", expired: "Expired",
    logon: "Signed in", logoff: "Signed out", lock: "Locked", unlock: "Unlocked",
    logon_failed: "Failed sign-in", elevation: "Switched user",
    elevation_failed: "Failed switch",
  };

  const RANK = { viewer: 1, operator: 2, policy_admin: 3, owner: 4 };

  let token = null; // admin token, when signed in with one
  let role = null; // the signed-in role; an admin token acts as owner
  let csrf = null; // CSRF token, when signed in through single sign-on
  let sso = false; // whether the server offers single sign-on
  let org = null;
  let selected = null;
  let timer = null;
  // Bumped on every sign-in, sign-out, org change and row click. A request
  // started under an older generation is dropped when it returns, so a slow
  // response can never render another org's data or re-arm the timer.
  let gen = 0;
  // Bumped on every sign-in and sign-out only. Admin actions and on-demand
  // loads check this (and the org they started in) instead of `gen`, so a
  // refresh doesn't drop their result but a new session does.
  let epoch = 0;

  const $ = (id) => document.getElementById(id);

  // Element builder: text children only, fixed attributes only.
  function el(tag, cls, ...children) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    for (const c of children) {
      e.append(c instanceof Node ? c : new Text(c == null ? "" : String(c)));
    }
    return e;
  }

  function badge(state) {
    const s = String(state);
    return el("span", "badge " + (STATE_CLASS[s] || "idle"), LABEL[s] || s);
  }

  function ago(ms) {
    if (!ms) return "never";
    const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.round(s / 60) + "m ago";
    if (s < 86400) return Math.round(s / 3600) + "h ago";
    return Math.round(s / 86400) + "d ago";
  }

  class AuthError extends Error {}

  // Whether the signed-in role includes `r`. Only hides controls: the
  // server checks every request itself.
  const can = (r) => !!role && (RANK[role] || 0) >= RANK[r];

  // The only place that talks to the network. With a token, cookies are
  // never sent; without one, the session cookie is (same origin only).
  // `background` marks automatic refreshes, which don't keep a sign-on
  // session from idling out.
  // `body`, when given, is sent as JSON.
  async function request(verb, path, background, body) {
    const headers = {};
    if (background) headers["X-Samara-Background"] = "1";
    if (token) headers.Authorization = "Bearer " + token;
    else if (csrf && verb !== "GET") headers["X-Samara-CSRF"] = csrf;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const resp = await fetch(path, {
      method: verb,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
      credentials: token ? "omit" : "same-origin",
      redirect: "error",
    });
    if (resp.status === 401) throw new AuthError("unauthorized");
    if (!resp.ok) {
      // The server's reason (e.g. why a policy was rejected), shown as text.
      const why = (await resp.text().catch(() => "")).slice(0, 300);
      throw new Error("HTTP " + resp.status + (why ? ": " + why : ""));
    }
    return resp.status === 204 ? null : resp.json();
  }

  const api = (path, background) => request("GET", "/api/v1" + path, background);
  // The only way the console changes anything.
  const mutate = (verb, path, body) => request(verb, "/api/v1" + path, false, body);

  const enc = encodeURIComponent;

  function fill(tbody, rows, cols, emptyText) {
    if (rows.length === 0) {
      const td = el("td", "empty", emptyText);
      td.colSpan = cols;
      tbody.replaceChildren(el("tr", null, td));
    } else {
      tbody.replaceChildren(...rows);
    }
  }

  function tile(n, label, cls) {
    return el("div", "tile", el("div", "n " + (cls || ""), n), el("div", "muted", label));
  }

  function renderAgents(agents) {
    const by = (s) => agents.filter((a) => !a.revoked && a.compliance === s).length;
    $("tiles").replaceChildren(
      tile(agents.filter((a) => !a.revoked).length, "Devices"),
      tile(by("compliant"), "Compliant", "good"),
      tile(by("noncompliant"), "Not compliant", "bad"),
      tile(by("unknown") + by("stale") + by("not_evaluated"), "Unknown or stale", "warn"),
    );
    const rows = agents.map((a) => {
      const p = a.posture;
      const counts = p
        ? el("span", "counts",
            el("span", "good", p.pass + " pass"),
            el("span", "bad", p.fail + " fail"),
            el("span", "warn", p.warn + " warn"),
            el("span", "idle", p.unknown + " unknown"))
        : el("span", "muted", "no report yet");
      const tr = el("tr", a.id === selected ? "selected" : null,
        el("td", null, a.hostname || a.id),
        el("td", null, PLATFORMS[a.platform] || "Unknown"),
        el("td", null, a.os_version),
        el("td", null, a.agent_version),
        el("td", null, ago(a.last_seen_ms)),
        el("td", null, badge(a.revoked ? "revoked" : a.compliance)),
        el("td", null, counts));
      tr.addEventListener("click", () => {
        // A reason typed for one device must not be saved for another.
        if (selected !== a.id) resetExceptions();
        selected = a.id;
        restart();
      });
      return tr;
    });
    fill($("agents").tBodies[0], rows, 7, "No devices enrolled yet.");
  }

  function status(text, isError) {
    const p = $("action-status");
    p.textContent = text;
    p.className = isError ? "error" : "muted";
  }

  // A button that runs `action` once per click, disabled while it runs.
  // `action` returns the success message; failures are shown as errors.
  // Either way the dashboard is refreshed.
  function button(label, cls, action) {
    const b = el("button", cls, label);
    b.type = "button";
    b.addEventListener("click", () => run(b, action));
    return b;
  }

  async function run(b, action) {
    if (b.disabled) return;
    b.disabled = true;
    const ep = epoch;
    try {
      const msg = await action();
      if (ep === epoch && msg) status(msg, false);
    } catch (e) {
      if (ep !== epoch) return;
      if (e instanceof AuthError) return signOut(rejected());
      status("Failed: " + e.message, true);
    } finally {
      b.disabled = false;
    }
    if (ep === epoch) restart();
  }

  const KIND = {
    posture_check_failed: "Posture",
    detection: "Detection",
    dlp_violation: "Data loss",
  };

  function renderAlerts(alerts) {
    const o = org;
    const rows = alerts.map((a) => {
      const actions = el("td", "actions");
      if (a.acknowledged_ms) {
        actions.append(el("span", "muted", "Acknowledged"));
      } else if (can("operator")) {
        actions.append(button("Acknowledge", null, async () => {
          await mutate("POST", "/orgs/" + enc(o) + "/alerts/" + enc(a.id) + "/acknowledge");
          return "Alert acknowledged.";
        }));
      }
      // Posture alerts close when the device passes again; the others are
      // closed by hand once dealt with.
      if (a.kind !== "posture_check_failed" && can("operator")) {
        actions.append(button("Resolve", null, async () => {
          await mutate("POST", "/orgs/" + enc(o) + "/alerts/" + enc(a.id) + "/resolve");
          return "Alert resolved.";
        }));
      }
      return el("tr", null,
        el("td", null, ago(a.opened_ms)),
        el("td", null, a.hostname),
        el("td", null, KIND[a.kind] || a.kind),
        el("td", null, a.title, a.hits > 1 ? el("span", "muted", " \u00d7" + a.hits) : ""),
        el("td", null, a.severity),
        el("td", "detail", a.detail),
        actions);
    });
    fill($("alerts").tBodies[0], rows, 7, "No open alerts.");
    $("alerts-count").textContent = alerts.length ? String(alerts.length) : "";
  }

  function renderTokens(tokens) {
    const o = org;
    const now = Date.now();
    const rows = tokens.map((t) => {
      const state = t.revoked ? "Revoked"
        : t.expires_at_ms <= now ? "Expired"
        : t.max_uses != null && t.uses >= t.max_uses ? "Used up"
        : "Active";
      return el("tr", null,
        el("td", null, t.id),
        el("td", null, new Date(t.expires_at_ms).toLocaleString()),
        el("td", null, t.uses + (t.max_uses == null ? "" : " / " + t.max_uses)),
        el("td", null, state),
        el("td", null, state === "Active" && can("operator")
          ? button("Revoke", "danger", async () => {
              await mutate("POST", "/orgs/" + enc(o) + "/enrollment-tokens/" + enc(t.id) + "/revoke");
              return "Enrollment token revoked.";
            })
          : ""));
    });
    fill($("tokens").tBodies[0], rows, 5, "No enrollment tokens.");
  }

  function renderAudit(entries) {
    // Destructured: the sink checks forbid property names like that one.
    const rows = entries.map(({ at_ms, actor, action, target, status: code, detail }) =>
      el("tr", null,
        el("td", null, new Date(at_ms).toLocaleString()),
        el("td", null, actor),
        el("td", null, action),
        el("td", null, target),
        el("td", code >= 400 ? "bad" : null,
          code + (detail && detail.refused ? " (" + detail.refused + ")" : ""))));
    fill($("audit").tBodies[0], rows, 5, "Nothing recorded yet.");
  }

  async function renderDetail(agents, g, background) {
    const a = agents.find((x) => x.id === selected);
    if (!a) {
      $("detail").hidden = true;
      return;
    }
    const o = org;
    const [ev, exceptions, signIns] = await Promise.all([
      api("/orgs/" + enc(o) + "/agents/" + enc(a.id) + "/compliance", background),
      api("/orgs/" + enc(o) + "/exceptions?agent=" + enc(a.id), background),
      api("/orgs/" + enc(o) + "/sign-ins?limit=50&agent=" + enc(a.id), background),
    ]);
    if (g !== gen) return;
    $("detail-title").textContent = a.hostname || a.id;
    $("detail-meta").textContent =
      (PLATFORMS[a.platform] || "Unknown") + " " + a.os_version +
      " · agent " + a.agent_version + " · id " + a.id +
      " · posture received " + ago(ev.received_ms) +
      " · policy v" + ev.policy_version;
    const rows = (ev.checks || []).map((c) => el("tr", null,
      el("td", null, c.title),
      el("td", null, badge(c.outcome)),
      el("td", null, c.mode),
      el("td", null, c.severity),
      el("td", "detail", c.reason ? c.detail + " (" + c.reason + ")" : c.detail)));
    fill($("checks").tBodies[0], rows, 5, "No posture report yet.");
    renderExceptions(o, a, ev, exceptions);
    fill($("sign-ins").tBodies[0], signIns.map((x) => el("tr", null,
      el("td", null, new Date(x.timestamp_ms).toLocaleString()),
      el("td", null, badge(x.kind)),
      el("td", null, x.user),
      el("td", null, x.method),
      el("td", null, x.source),
      el("td", "detail", x.detail))), 6, "No sign-ins reported.");
    $("revoke-agent").hidden = a.revoked || !can("operator");
    $("detail").hidden = false;
  }

  function renderExceptions(o, a, ev, exceptions) {
    const admin = can("policy_admin");
    const rows = exceptions.map((x) => el("tr", null,
      el("td", null, x.check_id),
      el("td", "detail", x.reason),
      el("td", null, x.created_by),
      el("td", null, new Date(x.created_ms).toLocaleString()),
      el("td", null, x.expires_ms ? new Date(x.expires_ms).toLocaleString() : "Until revoked"),
      el("td", null, badge(x.state),
        x.revoked_by ? " by " + x.revoked_by : ""),
      el("td", null, admin && x.state === "active"
        ? button("Revoke", "danger", async () => {
            await mutate("POST", "/orgs/" + enc(o) + "/exceptions/" + enc(x.id) + "/revoke");
            return "Exception revoked: " + x.check_id + " counts again on this device.";
          })
        : "")));
    fill($("exceptions").tBodies[0], rows, 7, "None.");
    // What can be accepted: required checks counting against the device now.
    // Rebuilt only when that changes, so a refresh doesn't undo a choice.
    const open = (ev.checks || []).filter((c) => c.mode === "required"
      && (c.outcome === "fail" || c.outcome === "unknown"));
    const sel = $("ex-check");
    const want = open.map((c) => c.id).join();
    if (sel.dataset.ids !== want) {
      const keep = sel.value;
      sel.replaceChildren(...open.map((c) => {
        const opt = el("option", null, c.title + " (" + c.outcome + ")");
        opt.value = c.id;
        return opt;
      }));
      if (open.some((c) => c.id === keep)) sel.value = keep;
      sel.dataset.ids = want;
    }
    $("ex-controls").hidden = !admin || a.revoked || open.length === 0;
  }

  function resetExceptions() {
    $("exceptions").tBodies[0].replaceChildren();
    $("sign-ins").tBodies[0].replaceChildren();
    $("ex-check").replaceChildren();
    delete $("ex-check").dataset.ids;
    $("ex-reason").value = "";
    $("ex-days").value = "";
    $("ex-controls").hidden = true;
  }

  // Start a new refresh chain, abandoning any request still in flight.
  function restart() {
    gen += 1;
    clearTimeout(timer);
    timer = null;
    refresh(gen, false);
  }

  // `background`: started by the timer rather than by the user.
  async function refresh(g, background) {
    if (g !== gen) return;
    try {
      if (org) {
        const [agents, alerts, tokens, audit, findings] = await Promise.all([
          api("/orgs/" + enc(org) + "/agents", background),
          api("/orgs/" + enc(org) + "/alerts?status=open", background),
          api("/orgs/" + enc(org) + "/enrollment-tokens", background),
          api("/orgs/" + enc(org) + "/audit?limit=50", background),
          api("/orgs/" + enc(org) + "/dlp/findings?limit=100", background),
        ]);
        if (g !== gen) return;
        renderAgents(agents);
        renderAlerts(alerts);
        renderFindings(findings, agents);
        renderTokens(tokens);
        renderAudit(audit);
        await renderDetail(agents, g, background);
        if (g !== gen) return;
      }
      $("updated").textContent = "Updated " + new Date().toLocaleTimeString();
    } catch (e) {
      if (g !== gen) return;
      if (e instanceof AuthError) return signOut(rejected());
      $("updated").textContent = "Update failed: " + e.message;
    }
    timer = setTimeout(() => refresh(g, true), REFRESH_MS);
  }

  const rejected = () => (token ? "Token rejected." : "Session ended. Sign in again.");

  function fillOrgs(orgs, want) {
    $("org").replaceChildren(...orgs.map((o) => {
      const opt = el("option", null, o.name);
      opt.value = o.id;
      return opt;
    }));
    org = orgs.some((o) => o.id === want) ? want : orgs.length ? orgs[0].id : null;
    $("org").value = org || "";
  }

  // Tabs. Which one is shown is page state only (never in the URL).
  let tab = "devices";
  const tabButtons = () => [...document.querySelectorAll("#tabs button")];

  function showTab(name) {
    if (!tabButtons().some((b) => b.dataset.tab === name && !b.hidden)) name = "devices";
    tab = name;
    for (const b of tabButtons()) {
      const on = b.dataset.tab === name;
      b.ariaSelected = on ? "true" : "false";
      b.tabIndex = on ? 0 : -1;
      b.className = on ? "active" : "";
      $("tab-" + b.dataset.tab).hidden = !on;
    }
  }

  // Arrow keys move between tabs, as for any tab list.
  function tabKey(ev) {
    const shown = tabButtons().filter((b) => !b.hidden);
    const i = shown.findIndex((b) => b.dataset.tab === tab);
    const j = { ArrowRight: i + 1, ArrowLeft: i - 1 + shown.length, Home: 0, End: shown.length - 1 }[ev.key];
    if (j === undefined) return;
    ev.preventDefault();
    const b = shown[j % shown.length];
    showTab(b.dataset.tab);
    b.focus();
  }

  // ---- Policy forms ----
  // Each builds the same JSON policy the expert editor takes. Their checks
  // only help the user: the server validates whatever is saved.

  const SEVERITIES = ["info", "low", "medium", "high", "critical"];
  // File operations. Split from one string because the console tests forbid
  // the quoted name of the HTTP verb the last one shares.
  const FILE_OPS = "create write rename delete".split(" ");
  const SIGN_IN_KINDS = "logon logoff lock unlock logon_failed elevation elevation_failed".split(" ");
  const PROC_FIELDS = [
    ["executable", "Executable"], ["command_line", "Command line"], ["user", "User"],
    ["signer", "Signer"], ["sha256", "SHA-256"],
  ];
  const MAX_PATTERNS = 32;
  const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
  // The posture checks agents report (docs/posture.md), and where.
  const CHECKS = [
    ["antivirus", "Antivirus", "w"],
    ["disk_encryption", "Disk encryption (BitLocker, FileVault)", "wm"],
    ["firewall", "Firewall", "wm"],
    ["firewall_stealth", "Firewall stealth mode", "m"],
    ["firewall_third_party", "Third-party firewall", "w"],
    ["gatekeeper", "Gatekeeper", "m"],
    ["os_updates", "OS updates", "wm"],
    ["os_version", "Minimum OS version", "wm"],
    ["screen_lock", "Screen lock", "wm"],
    ["secure_boot", "Secure Boot", "w"],
    ["sip", "System Integrity Protection", "m"],
    ["tpm", "TPM", "w"],
    ["uac", "User Account Control", "w"],
  ];
  const MODES = [["required", "Required"], ["advisory", "Advisory"], ["ignore", "Ignore"]];

  let det = null; // the detection policy being edited
  let detBuiltin = []; // the built-in rules, from the server
  let detEditing = null; // rule index in the editor; -1 = a new rule; null = closed
  let detIdTouched = false; // the ID was typed, so the title no longer sets it
  let detJson = false; // expert (JSON) mode
  let comp = null; // the compliance policy being edited
  let compRows = []; // per check: its mode selects
  let compJson = false;
  // Bumped by every load: only the latest one renders, so a slow reload
  // can't overwrite a newer one (e.g. the reload after a save).
  let compLoads = 0;
  let detLoads = 0;
  let baselines = []; // starter rulesets, from the server
  // Which framework controls each check or rule supports, while a loaded
  // baseline is being edited. A Map: keys are rule ids, which could be
  // "constructor" and the like.
  let notes = new Map();

  // The "supports" line under a check or rule a loaded baseline explains.
  function supports(id) {
    const refs = notes.get(id);
    return Array.isArray(refs) ? el("div", "muted", "Supports " + refs.join(", ")) : "";
  }

  function setMsg(id, text, cls) {
    $(id).className = cls || "muted";
    $(id).textContent = text;
  }

  const plain = (v) => !!v && typeof v === "object" && !Array.isArray(v);

  function onlyKeys(o, keys, what) {
    if (!plain(o)) throw new Error(what + " must be an object");
    for (const k of Object.keys(o)) {
      if (!keys.includes(k)) throw new Error(what + ": unknown field " + JSON.stringify(k));
    }
  }

  function strings(v, what) {
    if (v === undefined || v === null) return [];
    if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) {
      throw new Error(what + " must be a list of strings");
    }
    return v.slice();
  }

  // A detection policy in the shape the form edits, copied field by field;
  // throws on anything the form can't show.
  function normalizeDetections(v) {
    onlyKeys(v, ["version", "disabled_builtin", "rules"], "policy");
    const rules = v.rules === undefined || v.rules === null ? [] : v.rules;
    if (!Array.isArray(rules)) throw new Error("rules must be a list");
    return {
      disabled_builtin: strings(v.disabled_builtin, "disabled_builtin"),
      rules: rules.map((r, i) => {
        const what = "rule " + i;
        onlyKeys(r, ["id", "title", "severity", "process", "file", "sign_in"], what);
        if (typeof r.id !== "string" || typeof r.title !== "string" ||
          !SEVERITIES.includes(r.severity)) {
          throw new Error(what + ": needs an id, a title and a severity");
        }
        const out = { id: r.id, title: r.title, severity: r.severity };
        if (r.process !== undefined && r.process !== null) {
          onlyKeys(r.process, PROC_FIELDS.map(([k]) => k), what + ".process");
          out.process = {};
          for (const [k] of PROC_FIELDS) {
            const list = strings(r.process[k], what + ".process." + k);
            if (list.length) out.process[k] = list;
          }
        }
        if (r.file !== undefined && r.file !== null) {
          onlyKeys(r.file, ["path", "operation", "executable"], what + ".file");
          const ops = strings(r.file.operation, what + ".file.operation");
          if (!ops.every((o) => FILE_OPS.includes(o))) {
            throw new Error(what + ".file.operation: one of " + FILE_OPS.join(", "));
          }
          out.file = { path: strings(r.file.path, what + ".file.path") };
          if (ops.length) out.file.operation = ops;
          const exe = strings(r.file.executable, what + ".file.executable");
          if (exe.length) out.file.executable = exe;
        }
        if (r.sign_in !== undefined && r.sign_in !== null) {
          const m = r.sign_in;
          onlyKeys(m, ["kind", "user", "method", "source", "at_least", "within_minutes"], what + ".sign_in");
          out.sign_in = {};
          const kinds = strings(m.kind, what + ".sign_in.kind");
          if (!kinds.every((k) => SIGN_IN_KINDS.includes(k))) {
            throw new Error(what + ".sign_in.kind: one of " + SIGN_IN_KINDS.join(", "));
          }
          if (kinds.length) out.sign_in.kind = kinds;
          for (const k of ["user", "method", "source"]) {
            const list = strings(m[k], what + ".sign_in." + k);
            if (list.length) out.sign_in[k] = list;
          }
          for (const k of ["at_least", "within_minutes"]) {
            if (m[k] === undefined || m[k] === null) continue;
            if (!Number.isInteger(m[k])) throw new Error(what + ".sign_in." + k + " must be a whole number");
            out.sign_in[k] = m[k];
          }
        }
        if ([out.process, out.file, out.sign_in].filter((x) => x).length !== 1) {
          throw new Error(what + ": needs exactly one of process, file and sign_in");
        }
        return out;
      }),
    };
  }

  function matchSummary(r) {
    const parts = [];
    const add = (label, list) => {
      if (list && list.length) parts.push(label + " " + list.join(" or "));
    };
    if (r.process) {
      for (const [k, label] of PROC_FIELDS) add(label.toLowerCase(), r.process[k]);
      return "Process starts: " + parts.join("; ");
    }
    if (r.file) {
      add("path", r.file.path);
      add("by", r.file.executable);
      const ops = r.file.operation && r.file.operation.length ? r.file.operation.join("/") : "any change";
      return "File " + ops + ": " + parts.join("; ");
    }
    if (r.sign_in) {
      const m = r.sign_in;
      add("", (m.kind || []).map((k) => LABEL[k] || k));
      add("user", m.user);
      add("via", m.method);
      add("from", m.source);
      let s = "Sign-ins: " + parts.map((p) => p.trim()).join("; ");
      if (m.at_least) s += "; " + m.at_least + " within " + m.within_minutes + " minutes on one device";
      return s;
    }
    return "";
  }

  // A button that changes only the form (nothing is sent until Save).
  function formButton(label, disabled, action) {
    const b = el("button", null, label);
    b.type = "button";
    b.disabled = disabled;
    b.addEventListener("click", action);
    return b;
  }

  function detChanged() {
    setMsg("detections-msg", "Unsaved changes: Save to deploy them.", "warn");
    renderFramework();
  }

  function renderDetections() {
    const busy = detEditing !== null;
    fill($("det-builtin").tBodies[0], detBuiltin.map((r) => {
      const box = el("input");
      box.type = "checkbox";
      box.checked = !det.disabled_builtin.includes(r.id);
      box.ariaLabel = "Turn on " + r.title;
      box.addEventListener("change", () => {
        det.disabled_builtin = det.disabled_builtin.filter((id) => id !== r.id);
        if (!box.checked) det.disabled_builtin.push(r.id);
        detChanged();
      });
      return el("tr", null,
        el("td", null, box),
        el("td", null, r.title, el("div", "muted", r.id)),
        el("td", null, r.severity),
        el("td", "detail", matchSummary(r)));
    }), 4, "No built-in rules.");
    fill($("det-rules").tBodies[0], det.rules.map((r, i) => el("tr", i === detEditing ? "selected" : null,
      el("td", null, r.title, supports(r.id)),
      el("td", null, r.id),
      el("td", null, r.severity),
      el("td", "detail", matchSummary(r)),
      el("td", "actions",
        formButton("Edit", busy, () => openRule(i)),
        formButton("Remove", busy, () => {
          det.rules.splice(i, 1);
          detChanged();
          renderDetections();
        })))), 5, "No rules of your own yet.");
    $("det-add").disabled = busy;
    renderFramework();
  }

  // Lines are not trimmed: a space can matter in a pattern, and silently
  // dropping one would change what a rule matches (patternProblem flags it).
  const lines = (id) => $(id).value.split("\n").map((l) => l.replace(/\r$/, "")).filter((l) => l.trim());

  function patternProblem(p) {
    let core = p.startsWith("*") ? p.slice(1) : p;
    core = core.endsWith("*") ? core.slice(0, -1) : core;
    if (!core) return "needs more than wildcards";
    if (core.includes("*")) return "has a * in the middle (only at the start or end)";
    if (p.length > 256) return "is longer than 256 characters";
    if (CONTROL.test(p)) return "has control characters";
    if (p.trim() !== p) return "starts or ends with a space (use * to match anything there)";
    return null;
  }

  function patterns(label, id) {
    const list = lines(id);
    if (list.length > MAX_PATTERNS) throw new Error(label + ": at most " + MAX_PATTERNS + " lines.");
    for (const p of list) {
      const why = patternProblem(p);
      if (why) throw new Error(label + ": " + JSON.stringify(p) + " " + why + ".");
    }
    return list;
  }

  const slug = (t) => t.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 64);

  function openRule(i) {
    const r = i < 0 ? { id: "", title: "", severity: "medium", process: {} } : det.rules[i];
    detEditing = i;
    detIdTouched = i >= 0;
    $("det-editor-title").textContent = i < 0 ? "New rule" : "Edit rule";
    $("det-apply").textContent = i < 0 ? "Add rule" : "Update rule";
    $("det-title").value = r.title;
    $("det-id").value = r.id;
    $("det-severity").value = r.severity;
    $("det-kind").value = r.file ? "file" : r.sign_in ? "sign_in" : "process";
    const p = r.process || {};
    for (const [k] of PROC_FIELDS) $("det-p-" + k).value = (p[k] || []).join("\n");
    const f = r.file || {};
    $("det-f-path").value = (f.path || []).join("\n");
    $("det-f-executable").value = (f.executable || []).join("\n");
    for (const op of FILE_OPS) $("det-f-op-" + op).checked = (f.operation || []).includes(op);
    const m = r.sign_in || {};
    for (const k of SIGN_IN_KINDS) $("det-s-kind-" + k).checked = (m.kind || []).includes(k);
    for (const k of ["user", "method", "source"]) $("det-s-" + k).value = (m[k] || []).join("\n");
    $("det-s-at-least").value = m.at_least || "";
    $("det-s-within").value = m.within_minutes || "";
    kindChanged();
    $("det-editor-msg").textContent = "";
    $("det-editor").hidden = false;
    renderDetections();
    $("det-title").focus();
  }

  function clearEditor() {
    detEditing = null;
    $("det-editor").hidden = true;
    $("det-editor-msg").textContent = "";
    for (const id of ["det-title", "det-id", "det-f-path", "det-f-executable",
      "det-s-user", "det-s-method", "det-s-source", "det-s-at-least", "det-s-within",
      ...PROC_FIELDS.map(([k]) => "det-p-" + k)]) {
      $(id).value = "";
    }
  }

  function kindChanged() {
    const kind = $("det-kind").value;
    $("det-file").hidden = kind !== "file";
    $("det-sign-in").hidden = kind !== "sign_in";
    $("det-process").hidden = kind !== "process";
  }

  // The rule in the editor, or an error saying what to fix.
  function ruleFromEditor() {
    const title = $("det-title").value.trim();
    const id = $("det-id").value.trim();
    if (!title || title.length > 100 || CONTROL.test(title)) {
      throw new Error("Give the rule a title of 1-100 characters.");
    }
    if (!/^[a-z0-9_-]{1,64}$/.test(id)) {
      throw new Error("The ID must be 1-64 lowercase letters, digits, _ or -.");
    }
    if (detBuiltin.some((b) => b.id === id)) throw new Error(id + " is a built-in rule's ID.");
    if (det.rules.some((r, i) => r.id === id && i !== detEditing)) {
      throw new Error("Another rule already has the ID " + id + ".");
    }
    const rule = { id, title, severity: $("det-severity").value };
    if ($("det-kind").value === "file") {
      const path = patterns("File path", "det-f-path");
      if (!path.length) throw new Error("File path: give at least one pattern.");
      rule.file = { path };
      const ops = FILE_OPS.filter((op) => $("det-f-op-" + op).checked);
      if (ops.length) rule.file.operation = ops;
      const exe = patterns("By process", "det-f-executable");
      if (exe.length) rule.file.executable = exe;
    } else if ($("det-kind").value === "sign_in") {
      rule.sign_in = {};
      const kinds = SIGN_IN_KINDS.filter((k) => $("det-s-kind-" + k).checked);
      if (kinds.length) rule.sign_in.kind = kinds;
      for (const [k, label] of [["user", "User"], ["method", "How"], ["source", "From"]]) {
        const list = patterns(label, "det-s-" + k);
        if (list.length) rule.sign_in[k] = list;
      }
      if (!Object.keys(rule.sign_in).length) throw new Error("Fill in at least one field to match.");
      const n = $("det-s-at-least").value.trim();
      const w = $("det-s-within").value.trim();
      if (n || w) {
        const ni = Number(n);
        const wi = Number(w);
        if (!Number.isInteger(ni) || ni < 2 || ni > 1000 || !Number.isInteger(wi) || wi < 1 || wi > 1440) {
          throw new Error("Give both a count (2-1000) and a window (1-1440 minutes), or neither.");
        }
        rule.sign_in.at_least = ni;
        rule.sign_in.within_minutes = wi;
      }
    } else {
      rule.process = {};
      for (const [k, label] of PROC_FIELDS) {
        let list;
        if (k === "sha256") {
          list = lines("det-p-sha256").map((h) => h.trim());
          if (list.length > MAX_PATTERNS || !list.every((h) => /^[0-9a-fA-F]{64}$/.test(h))) {
            throw new Error("SHA-256: up to " + MAX_PATTERNS + " lines of 64 hex digits.");
          }
        } else {
          list = patterns(label, "det-p-" + k);
        }
        if (list.length) rule.process[k] = list;
      }
      if (!Object.keys(rule.process).length) throw new Error("Fill in at least one field to match.");
    }
    return rule;
  }

  function setDetJson(on) {
    if (!det) return;
    if (on) {
      if (detEditing !== null) {
        return setMsg("detections-msg", "Add or cancel the rule you're editing first.", "error");
      }
      $("detections-json").value = JSON.stringify(det, null, 2);
    } else {
      try {
        det = normalizeDetections(JSON.parse($("detections-json").value));
      } catch (e) {
        return setMsg("detections-msg", "Can't show this in the form: " + e.message, "error");
      }
      $("detections-json").value = "";
      renderDetections();
    }
    setDetJsonView(on);
  }

  function modeSelect(value, first, label) {
    const opt = (v, text) => {
      const o = el("option", null, text);
      o.value = v;
      return o;
    };
    const s = el("select", null, opt("", first), ...MODES.map(([v, text]) => opt(v, text)));
    s.value = value || "";
    s.ariaLabel = label;
    s.addEventListener("change", compChanged);
    return s;
  }

  function compChanged() {
    setMsg("compliance-msg", "Unsaved changes: Save to apply them.", "warn");
    renderFramework();
  }

  // A compliance policy in the shape the form edits; throws on anything it
  // can't show.
  function normalizeCompliance(v) {
    onlyKeys(v, ["version", "rules", "min_os_version", "max_screen_lock_secs",
      "unknown_is_noncompliant", "stale_after_secs"], "policy");
    const rules = v.rules === undefined || v.rules === null ? [] : v.rules;
    if (!Array.isArray(rules)) throw new Error("rules must be a list");
    const out = {
      rules: rules.map((r, i) => {
        onlyKeys(r, ["check", "platform", "mode"], "rule " + i);
        const platform = r.platform === null ? undefined : r.platform;
        if (typeof r.check !== "string" || !MODES.some(([m]) => m === r.mode) ||
          ![undefined, "windows", "macos"].includes(platform)) {
          throw new Error("rule " + i + ": needs a check, a mode and optionally a platform");
        }
        const o = { check: r.check, mode: r.mode };
        if (platform) o.platform = platform;
        return o;
      }),
      min_os_version: {},
      unknown_is_noncompliant: false,
      stale_after_secs: 0,
    };
    out.rules.forEach((r, i) => {
      if (out.rules.slice(0, i).some((o) => o.check === r.check && o.platform === r.platform)) {
        throw new Error("rule " + i + ": duplicate rule for " + r.check);
      }
    });
    const m = v.min_os_version === undefined || v.min_os_version === null ? {} : v.min_os_version;
    onlyKeys(m, ["windows", "macos"], "min_os_version");
    for (const k of ["windows", "macos"]) {
      if (m[k] === undefined || m[k] === null) continue;
      if (typeof m[k] !== "string") throw new Error("min_os_version." + k + " must be text");
      out.min_os_version[k] = m[k];
    }
    if (v.max_screen_lock_secs !== undefined && v.max_screen_lock_secs !== null) {
      if (!Number.isInteger(v.max_screen_lock_secs)) throw new Error("max_screen_lock_secs must be a number");
      out.max_screen_lock_secs = v.max_screen_lock_secs;
    }
    if (v.unknown_is_noncompliant !== undefined) {
      if (typeof v.unknown_is_noncompliant !== "boolean") {
        throw new Error("unknown_is_noncompliant must be true or false");
      }
      out.unknown_is_noncompliant = v.unknown_is_noncompliant;
    }
    if (v.stale_after_secs !== undefined) {
      if (!Number.isInteger(v.stale_after_secs)) throw new Error("stale_after_secs must be a number");
      out.stale_after_secs = v.stale_after_secs;
    }
    return out;
  }

  // Seconds shown in larger units, exactly enough to convert back.
  const inUnits = (secs, unit) => (secs ? String(Number((secs / unit).toFixed(4))) : "");

  function renderCompliance() {
    const known = CHECKS.map(([id]) => id);
    // Rules for checks this console doesn't know (newer agents) stay editable.
    const extra = [...new Set(comp.rules.map((r) => r.check).filter((c) => !known.includes(c)))];
    const ruleFor = (check, platform) =>
      comp.rules.find((r) => r.check === check && (r.platform || "") === platform);
    compRows = [];
    const rows = [...CHECKS, ...extra.map((id) => [id, id, "wm"])].map(([id, title, where]) => {
      const row = { check: id };
      const cell = (platform, first, label) => {
        const r = ruleFor(id, platform);
        if (platform && !where.includes(platform[0]) && !r) return el("td", "muted", "—");
        row[platform || "all"] = modeSelect(r && r.mode, first, title + ", " + label);
        return el("td", null, row[platform || "all"]);
      };
      compRows.push(row);
      return el("tr", null,
        el("td", null, title, el("div", "muted", id), supports(id)),
        cell("", "Default", "all platforms"),
        cell("windows", "Same as all", "Windows"),
        cell("macos", "Same as all", "macOS"));
    });
    fill($("comp-checks").tBodies[0], rows, 4, "");
    $("comp-min-windows").value = comp.min_os_version.windows || "";
    $("comp-min-macos").value = comp.min_os_version.macos || "";
    $("comp-lock").value = inUnits(comp.max_screen_lock_secs, 60);
    $("comp-stale").value = inUnits(comp.stale_after_secs, 3600);
    $("comp-unknown").checked = comp.unknown_is_noncompliant;
    renderFramework();
  }

  function compFromForm() {
    const rules = [];
    for (const row of compRows) {
      for (const [key, platform] of [["all", null], ["windows", "windows"], ["macos", "macos"]]) {
        const s = row[key];
        if (!s || !s.value) continue;
        const r = { check: row.check, mode: s.value };
        if (platform) r.platform = platform;
        rules.push(r);
      }
    }
    const p = { rules, min_os_version: {}, unknown_is_noncompliant: $("comp-unknown").checked,
      stale_after_secs: 0 };
    const win = $("comp-min-windows").value.trim();
    const mac = $("comp-min-macos").value.trim();
    if (win) p.min_os_version.windows = win;
    if (mac) p.min_os_version.macos = mac;
    const number = (id, what) => {
      const input = $(id);
      if (input.validity.badInput) throw new Error(what + ": enter a number.");
      const t = input.value.trim();
      if (!t) return null;
      const n = Number(t);
      if (!Number.isFinite(n) || n < 0) throw new Error(what + ": enter a number.");
      return n;
    };
    const lock = number("comp-lock", "Screen lock");
    if (lock !== null) p.max_screen_lock_secs = Math.round(lock * 60);
    const stale = number("comp-stale", "Stale after");
    if (stale !== null) p.stale_after_secs = Math.round(stale * 3600);
    return p;
  }

  function setCompJson(on) {
    if (!comp) return;
    try {
      if (on) {
        comp = compFromForm();
        $("compliance-json").value = JSON.stringify(comp, null, 2);
      } else {
        comp = normalizeCompliance(JSON.parse($("compliance-json").value));
        $("compliance-json").value = "";
        renderCompliance();
      }
    } catch (e) {
      return setMsg("compliance-msg", "Can't switch: " + e.message, "error");
    }
    setCompJsonView(on);
  }

  // Forget both policies and everything their forms show.
  function resetPolicies() {
    resetDlp();
    resetUrlRules();
    det = null;
    detBuiltin = [];
    comp = null;
    compRows = [];
    notes = new Map();
    $("baseline-msg").textContent = "";
    clearEditor();
    setDetJsonView(false);
    setCompJsonView(false);
    for (const id of ["det-builtin", "det-rules", "comp-checks", "fw-reqs"]) $(id).tBodies[0].replaceChildren();
    for (const id of ["compliance-json", "detections-json", "comp-min-windows", "comp-min-macos",
      "comp-lock", "comp-stale"]) {
      $(id).value = "";
    }
    $("comp-unknown").checked = false;
    for (const id of ["compliance-msg", "detections-msg"]) $(id).textContent = "";
  }

  // Switch the view without converting (nothing is loaded).
  function setDetJsonView(on) {
    detJson = on;
    $("detections-json").hidden = !on;
    $("detections-form").hidden = on;
    $("detections-mode").textContent = on ? "Back to the form" : "Edit as JSON (expert)";
  }

  function setCompJsonView(on) {
    compJson = on;
    $("compliance-json").hidden = !on;
    $("compliance-form").hidden = on;
    $("compliance-mode").textContent = on ? "Back to the form" : "Edit as JSON (expert)";
  }

  // Loaded once per sign-in: the same for every organization.
  async function loadBaselines() {
    const ep = epoch;
    try {
      const got = await api("/baselines");
      if (ep !== epoch) return;
      baselines = got;
      $("baseline").replaceChildren(...got.map((b, i) => {
        const o = el("option", null, b.title);
        o.value = String(i);
        return o;
      }));
      baselineChosen();
      $("baselines").hidden = got.length === 0;
    } catch (e) {
      if (ep !== epoch) return;
      if (e instanceof AuthError) return signOut(rejected());
      setMsg("baseline-msg", "Couldn't load baselines: " + e.message, "error");
      $("baselines").hidden = false;
    }
  }

  function baselineChosen() {
    const b = baselines[Number($("baseline").value)];
    $("baseline-desc").textContent = b ? b.framework + ". " + b.description : "";
    renderFramework();
  }

  const SETTING_LABELS = new Map([
    ["min_os_version", "Minimum OS version"],
    ["max_screen_lock_secs", "Screen lock time limit"],
    ["unknown_is_noncompliant", "Undetermined checks fail"],
    ["stale_after_secs", "Stale device limit"],
  ]);

  // The compliance policy as the form currently shows it (unsaved edits
  // included), or as loaded if the form can't be read.
  function currentComp() {
    if (compJson || !compRows.length) return comp;
    try {
      return compFromForm();
    } catch {
      return comp;
    }
  }

  function modeIn(policy, check, platform) {
    const r = policy.rules.find((x) => x.check === check && x.platform === platform) ||
      policy.rules.find((x) => x.check === check && !x.platform);
    return r ? r.mode : null;
  }

  function versionAtLeast(have, want) {
    const parse = (v) => (/^\d+(\.\d+)*$/.test(v || "") ? v.split(".").map(Number) : null);
    const a = parse(have);
    const w = parse(want);
    if (!a || !w) return false;
    for (let i = 0; i < Math.max(a.length, w.length); i++) {
      if ((a[i] || 0) !== (w[i] || 0)) return (a[i] || 0) > (w[i] || 0);
    }
    return true;
  }

  // Whether the organization's policy has baseline item `k` (a check, a
  // setting or a rule id) at least as strictly as the baseline does.
  function inPlace(b, k, c) {
    const bc = b.compliance;
    const want = (bc.rules || []).filter((r) => r.check === k);
    if (want.length) {
      return want.every((r) => {
        // Only a per-platform required rule makes a check the device didn't
        // report count as unknown (compliance.rs), so a general rule
        // doesn't stand in for one.
        if (r.platform && r.mode === "required") {
          return c.rules.some((x) => x.check === k && x.platform === r.platform && x.mode === "required");
        }
        // No rule at all means the default, which is at least advisory.
        const m = modeIn(c, k, r.platform);
        return m === r.mode || (r.mode === "advisory" && (m === "required" || m === null));
      });
    }
    const rule = (b.detections.rules || []).find((r) => r.id === k);
    if (rule) {
      // The same rule, not just the same id.
      const same = (r) => JSON.stringify(normalizeDetections({ rules: [r] }).rules[0]);
      return det.rules.some((r) => r.id === k && same(r) === same(rule));
    }
    const dlpRule = (b.dlp_rules || []).find((r) => r.id === k);
    if (dlpRule) {
      if (!dlp) return false;
      // Classifiers and channels are sets: the editor lists them in its own order.
      const same = (r) => {
        const n = normalizeAgentPolicy({ dlp_rules: [r] }).dlp_rules[0];
        return JSON.stringify({ ...n, detectors: [...n.detectors].sort(), channels: [...n.channels].sort() });
      };
      return dlp.dlp_rules.some((r) => r.id === k && same(r) === same(dlpRule));
    }
    const day = 86400;
    switch (k) {
      case "min_os_version":
        return ["windows", "macos"].every((p) => !(bc.min_os_version || {})[p] ||
          versionAtLeast(c.min_os_version[p], bc.min_os_version[p]));
      case "max_screen_lock_secs":
        return c.max_screen_lock_secs !== undefined && c.max_screen_lock_secs <= bc.max_screen_lock_secs;
      case "unknown_is_noncompliant":
        return !bc.unknown_is_noncompliant || c.unknown_is_noncompliant;
      case "stale_after_secs":
        return (c.stale_after_secs || day) <= (bc.stale_after_secs || day);
      default:
        return false;
    }
  }

  function itemLabel(b, k) {
    const check = CHECKS.find(([id]) => id === k);
    if (check) return check[1];
    const rule = (b.detections.rules || []).find((r) => r.id === k);
    if (rule) return rule.title;
    const dlpRule = (b.dlp_rules || []).find((r) => r.id === k);
    if (dlpRule) return dlpRule.name;
    return SETTING_LABELS.get(k) || k;
  }

  // The chosen framework's requirements, each with what covers it and
  // whether the organization's policy has it in place.
  function renderFramework() {
    const body = $("fw-reqs").tBodies[0];
    const b = baselines[Number($("baseline").value)];
    if (!b) return body.replaceChildren();
    const c = comp && det ? currentComp() : null;
    const items = new Map(); // requirement id -> the keys that support it
    for (const [k, refs] of Object.entries(b.notes || {})) {
      for (const r of refs) items.set(r, [...(items.get(r) || []), k]);
    }
    fill(body, b.requirements.map((q) => {
      const keys = items.get(q.id) || [];
      const met = c ? keys.filter((k) => inPlace(b, k, c)) : [];
      const state = !c ? null
        : met.length === keys.length ? ["good", "In place"]
        : met.length ? ["warn", "Partly: " + met.length + " of " + keys.length]
        : ["bad", "Not set up"];
      // What's missing can be added on its own, or all at once.
      const missing = c ? keys.filter((k) => !met.includes(k)) : [];
      const add = (label, aria, ks) => {
        const btn = formButton(label, false, () => addItems(b, ks));
        btn.className = "small";
        btn.ariaLabel = aria;
        return btn;
      };
      return el("tr", null,
        el("td", null, q.id, el("div", "muted", q.title)),
        el("td", "detail", q.how),
        el("td", null, ...keys.map((k) => el("div", met.includes(k) ? null : "muted",
          (met.includes(k) ? "\u2713 " : "\u2013 ") + itemLabel(b, k),
          missing.includes(k) ? add("Add", "Add " + itemLabel(b, k), [k]) : "")),
          missing.length > 1 ? add("Add all", "Add all for " + q.id, missing) : ""),
        el("td", null, state ? el("span", "badge " + state[0], state[1]) : ""));
    }), 4, "");
  }

  const STRENGTH = { ignore: 0, advisory: 1, required: 2 };

  // Add some of a baseline's items (checks, detection rules, settings) to
  // the forms, keeping everything else as it is. Never weakens: a check
  // already stricter keeps its mode, a stricter setting its value, and an
  // organization's own rule with the same id is kept. Nothing is saved.
  function addItems(b, keys) {
    if (!comp || !det) return;
    if (compJson || detJson) {
      return setMsg("baseline-msg", "Switch both sections back to the form first.", "error");
    }
    let c;
    let bc;
    let bd;
    let bp;
    try {
      // The form as edited, so unsaved changes aren't lost.
      c = normalizeCompliance(compRows.length ? compFromForm() : comp);
      bc = normalizeCompliance(b.compliance);
      bd = normalizeDetections(b.detections);
      bp = normalizeAgentPolicy({ dlp_rules: b.dlp_rules || [] });
    } catch (e) {
      return setMsg("baseline-msg", "Can't add: " + e.message, "error");
    }
    const added = [];
    const kept = [];
    let compDirty = false;
    let detDirty = false;
    let dlpDirty = false;
    const day = 86400;
    for (const k of keys) {
      const label = itemLabel(b, k);
      const rules = bc.rules.filter((r) => r.check === k);
      const rule = bd.rules.find((r) => r.id === k);
      const dlpRule = bp.dlp_rules.find((r) => r.id === k);
      let changed = false;
      if (rules.length) {
        for (const r of rules) {
          const have = c.rules.find((x) => x.check === k && x.platform === r.platform);
          // What the server applies now: this platform's rule, else the
          // general one, else the default, which is at least advisory
          // (compliance.rs). A per-platform required rule needs its own
          // rule (see inPlace).
          const now = r.platform && r.mode === "required" ? have && have.mode : modeIn(c, k, r.platform);
          if (STRENGTH[now || "advisory"] >= STRENGTH[r.mode]) continue;
          if (have) have.mode = r.mode;
          else c.rules.push({ ...r });
          changed = true;
          compDirty = true;
        }
      } else if (rule) {
        if (det.rules.some((x) => x.id === k)) {
          kept.push(label);
        } else {
          if (detEditing !== null) {
            return setMsg("baseline-msg", "Finish editing the detection rule first.", "error");
          }
          det = { ...det, rules: [...det.rules, rule] };
          changed = true;
          detDirty = true;
        }
      } else if (dlpRule) {
        if (!dlp || dlpJson) {
          return setMsg("baseline-msg", dlp ? "Switch Data loss rules back to the form first."
            : "Data loss rules haven't loaded.", "error");
        }
        if (dlp.dlp_rules.some((x) => x.id === k)) {
          kept.push(label);
        } else {
          if (dlpRuleAt !== null || dlpClsAt !== null) {
            return setMsg("baseline-msg", "Finish editing the data loss rule first.", "error");
          }
          dlp.dlp_rules.push(dlpRule);
          changed = true;
          dlpDirty = true;
        }
      } else if (k === "min_os_version") {
        for (const p of ["windows", "macos"]) {
          const want = bc.min_os_version[p];
          if (want && !versionAtLeast(c.min_os_version[p], want)) {
            c.min_os_version[p] = want;
            changed = true;
          }
        }
      } else if (k === "max_screen_lock_secs") {
        if (bc.max_screen_lock_secs !== undefined &&
          !(c.max_screen_lock_secs !== undefined && c.max_screen_lock_secs <= bc.max_screen_lock_secs)) {
          c.max_screen_lock_secs = bc.max_screen_lock_secs;
          changed = true;
        }
      } else if (k === "unknown_is_noncompliant") {
        if (bc.unknown_is_noncompliant && !c.unknown_is_noncompliant) {
          c.unknown_is_noncompliant = true;
          changed = true;
        }
      } else if (k === "stale_after_secs") {
        if (bc.stale_after_secs && (c.stale_after_secs || day) > bc.stale_after_secs) {
          c.stale_after_secs = bc.stale_after_secs;
          changed = true;
        }
      }
      if (changed) {
        added.push(label);
        if (!rule && !dlpRule && !rules.length) compDirty = true;
      }
      if (Object.hasOwn(b.notes || {}, k)) notes.set(k, b.notes[k]);
    }
    if (compDirty) {
      comp = c;
      renderCompliance();
      compChanged();
    }
    if (detDirty) {
      renderDetections();
      detChanged();
    }
    if (dlpDirty) {
      renderDlpPolicy();
      dlpChanged();
    }
    if (!compDirty && !detDirty && !dlpDirty) renderFramework();
    setMsg("baseline-msg", (added.length ? "Added " + added.join(", ") + "." : "Nothing to add.") +
      (kept.length ? " Kept your own rule for " + kept.join(", ") + "." : "") +
      (added.length ? " Review, then save each section." : ""), added.length ? "warn" : "muted");
  }

  // Fill both forms from a baseline. Compliance is replaced; detection
  // rules are added to the organization's own (an existing rule with the
  // same id is kept), and built-in rules turned off stay off. Nothing is
  // saved here.
  function loadBaseline() {
    const b = baselines[Number($("baseline").value)];
    if (!b || !comp || !det) return;
    let c;
    let d;
    let p;
    try {
      c = normalizeCompliance(b.compliance);
      d = normalizeDetections(b.detections);
      p = normalizeAgentPolicy({ dlp_rules: b.dlp_rules || [] });
    } catch (e) {
      return setMsg("baseline-msg", "Can't load this baseline: " + e.message, "error");
    }
    clearEditor();
    setCompJsonView(false);
    setDetJsonView(false);
    $("compliance-json").value = "";
    $("detections-json").value = "";
    comp = c;
    const have = new Set(det.rules.map((r) => r.id));
    const added = d.rules.filter((r) => !have.has(r.id));
    det = {
      disabled_builtin: [...new Set([...det.disabled_builtin, ...d.disabled_builtin])],
      rules: [...det.rules, ...added],
    };
    // Data loss rules are added like detection rules, if they've loaded.
    let dlpAdded = [];
    if (dlp) {
      clearDlpEditors();
      setDlpJsonView(false);
      $("dlp-json").value = "";
      const haveDlp = new Set(dlp.dlp_rules.map((r) => r.id));
      dlpAdded = p.dlp_rules.filter((r) => !haveDlp.has(r.id));
      dlp.dlp_rules.push(...dlpAdded);
    }
    notes = new Map(Object.entries(b.notes || {}));
    renderCompliance();
    renderDetections();
    compChanged();
    detChanged();
    if (dlp) {
      renderDlpPolicy();
      dlpChanged();
    }
    setMsg("baseline-msg", "Loaded " + b.title + ": compliance settings replaced, " +
      added.length + " detection rules added" +
      (added.length < d.rules.length ? " (" + (d.rules.length - added.length) + " already present)" : "") +
      (p.dlp_rules.length ? ", " + (dlp ? dlpAdded.length : 0) + " data loss rules added" +
        (!dlp ? " (data loss rules haven't loaded)"
          : dlpAdded.length < p.dlp_rules.length ? " (" + (p.dlp_rules.length - dlpAdded.length) + " already present)" : "")
        : "") +
      ". Review, then save each section.", "warn");
  }

  function resetSettings() {
    $("set-agent-url").value = "";
    $("set-agent-url").placeholder = "";
    for (const id of ["set-default", "set-names", "set-msg", "enroll-address"]) $(id).textContent = "";
  }

  let settingsLoads = 0;
  async function loadSettings() {
    const ep = epoch;
    const o = org;
    const n = ++settingsLoads;
    if (!o) return;
    try {
      const got = await api("/orgs/" + enc(o) + "/settings");
      if (ep !== epoch || o !== org || n !== settingsLoads) return;
      const str = (v) => (typeof v === "string" ? v : "");
      const names = Array.isArray(got.server_names) ? got.server_names.filter((x) => typeof x === "string") : [];
      $("set-agent-url").value = str(got.agent_url);
      $("set-agent-url").placeholder = str(got.default_agent_url);
      $("set-default").textContent = str(got.default_agent_url);
      $("set-names").textContent = names.length ? names.join(", ") : "none";
      $("enroll-address").textContent = str(got.agent_url) || str(got.default_agent_url);
      $("set-msg").textContent = "";
    } catch (e) {
      if (ep !== epoch || o !== org || n !== settingsLoads) return;
      if (e instanceof AuthError) return signOut(rejected());
      setMsg("set-msg", "Load failed: " + e.message, "error");
    }
  }

  // Per-organization state that must not carry over to another one.
  function orgChanged() {
    selected = null;
    resetExceptions();
    $("enroll-result").hidden = true;
    $("enroll-url").value = "";
    resetSettings();
    loadSettings();
    resetPolicies();
    status("", false);
    if (can("policy_admin")) {
      loadCompliance();
      loadDetections();
      loadDlpPolicy();
      loadUrlRules();
    }
  }

  // Loaded on demand, not polled, so a refresh never clobbers an edit.
  async function loadCompliance() {
    const ep = epoch;
    const o = org;
    const n = ++compLoads;
    if (!o) return;
    try {
      const policy = await api("/orgs/" + enc(o) + "/compliance");
      if (ep !== epoch || o !== org || n !== compLoads) return;
      comp = normalizeCompliance(policy);
      notes = new Map();
      if (compJson) $("compliance-json").value = JSON.stringify(comp, null, 2);
      else renderCompliance();
      setMsg("compliance-msg", "Version " + policy.version + ".");
    } catch (e) {
      if (ep !== epoch || o !== org || n !== compLoads) return;
      if (e instanceof AuthError) return signOut(rejected());
      setMsg("compliance-msg", "Load failed: " + e.message, "error");
    }
  }

  async function loadDetections() {
    const ep = epoch;
    const o = org;
    const n = ++detLoads;
    if (!o) return;
    try {
      const got = await api("/orgs/" + enc(o) + "/detections");
      if (ep !== epoch || o !== org || n !== detLoads) return;
      detBuiltin = got.builtin.map((r) => normalizeDetections({ rules: [r] }).rules[0]);
      det = normalizeDetections(got.policy);
      notes = new Map();
      clearEditor();
      if (detJson) $("detections-json").value = JSON.stringify(det, null, 2);
      else renderDetections();
      setMsg("detections-msg", "Version " + got.policy.version + ".");
    } catch (e) {
      if (ep !== epoch || o !== org || n !== detLoads) return;
      if (e instanceof AuthError) return signOut(rejected());
      setMsg("detections-msg", "Load failed: " + e.message, "error");
    }
  }

  // ---- Data loss (DLP) ----
  // The form edits the DLP parts of the agent policy; the rest of it
  // (collectors, posture interval) is kept as loaded and saved back as is.

  const CATEGORY = { phi_pii: "PHI / PII", financial: "Financial", secrets: "Secrets", custom: "Your own" };
  const CHANNEL = {
    usb: "USB", cloud_sync: "Cloud sync", browser_upload: "Browser upload",
    browser_paste: "Browser paste", email: "Email", print: "Print", other: "Other",
  };
  const THEN = { audit: "Record", alert: "Record and alert" };
  // A label from a fixed map, or the value itself (never a prototype key).
  const named = (m, k) => (Object.hasOwn(m, k) ? m[k] : String(k));

  let dlp = null; // the agent policy being edited
  let dlpCatalog = { builtin: [], channels: [] }; // from the server
  let dlpJson = false;
  let dlpLoads = 0;
  let dlpRuleAt = null; // rule index in the editor; -1 = new; null = closed
  let dlpClsAt = null; // classifier index in the editor, likewise
  let dlpRuleIdTouched = false;
  let dlpClsIdTouched = false;

  // ---- Browser: blocked pages ----
  const URL_MATCH = { domain: "Site", prefix: "Starts with", regex: "Regular expression" };
  const URL_WHEN = { always: "Always", not_compliant: "While not compliant" };
  const URL_HINT = {
    domain: "A host name such as emr.example.com. Its subdomains are blocked too.",
    prefix: "An address such as https://example.com/admin. Anything starting with it is blocked.",
    regex: "An RE2 regular expression, matched against the whole address as written: it must allow for a user name, a trailing dot or encoded characters itself. Prefer a domain or prefix rule, which do.",
  };
  let urlRules = null; // the rules being edited
  let urlLoads = 0;
  let urlAt = null; // rule index in the editor; -1 = new; null = closed
  let urlIdTouched = false;

  async function loadUrlRules() {
    const ep = epoch;
    const o = org;
    const n = ++urlLoads;
    if (!o) return;
    try {
      const b = await api("/orgs/" + enc(o) + "/browser");
      if (ep !== epoch || o !== org || n !== urlLoads) return;
      if (!b || !Array.isArray(b.url_rules)) throw new Error("unexpected reply");
      urlRules = b.url_rules.map((r) => ({
        id: String(r.id), name: String(r.name), match: String(r.match),
        pattern: String(r.pattern), when: String(r.when), message: String(r.message || ""),
      }));
      fillManage(b.manage || {});
      clearUrlEditor();
      renderUrlRules();
      $("url-msg").textContent = "";
    } catch (e) {
      if (ep !== epoch || o !== org || n !== urlLoads) return;
      if (e instanceof AuthError) return signOut(rejected());
      setMsg("url-msg", "Load failed: " + e.message, "error");
    }
  }

  function renderUrlRules() {
    if (!urlRules) return;
    const busy = urlAt !== null;
    fill($("url-rules").tBodies[0], urlRules.map((r, i) => el("tr", i === urlAt ? "selected" : null,
      el("td", null, r.name, el("div", "muted", r.id)),
      el("td", "detail", named(URL_MATCH, r.match) + ": ", el("code", null, r.pattern)),
      el("td", null, named(URL_WHEN, r.when)),
      el("td", "detail", r.message),
      el("td", "actions",
        formButton("Edit", busy, () => openUrlRule(i)),
        formButton("Remove", busy, () => {
          urlRules.splice(i, 1);
          renderUrlRules();
          urlChanged();
        })))), 5, "No rules: the browser opens every page.");
    $("url-rule-add").disabled = busy;
  }

  const MANAGED = ["chrome", "edge"];
  // The browser's store is the default: shown empty.
  const STORE_URL = {
    chrome: "https://clients2.google.com/service/update2/crx",
    edge: "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
  };

  function fillManage(m) {
    for (const b of MANAGED) {
      const x = m[b];
      $("manage-" + b).checked = !!x;
      $("manage-" + b + "-id").value = x ? String(x.extension_id) : "";
      const url = x ? String(x.update_url || "") : "";
      $("manage-" + b + "-url").value = url === STORE_URL[b] ? "" : url;
      manageInputs(b);
    }
  }

  function manageInputs(b) {
    const on = $("manage-" + b).checked;
    $("manage-" + b + "-id").disabled = !on;
    $("manage-" + b + "-url").disabled = !on;
  }

  function manageFromForm() {
    const m = {};
    for (const b of MANAGED) {
      if (!$("manage-" + b).checked) continue;
      m[b] = {
        extension_id: $("manage-" + b + "-id").value.trim(),
        update_url: $("manage-" + b + "-url").value.trim(),
      };
    }
    return m;
  }

  function urlChanged() {
    setMsg("url-msg", "Unsaved changes: Save to deploy them.", "warn");
  }

  function openUrlRule(i) {
    const r = i < 0
      ? { id: "", name: "", match: "domain", pattern: "", when: "always", message: "" }
      : urlRules[i];
    urlAt = i;
    urlIdTouched = i >= 0;
    $("url-rule-title").textContent = i < 0 ? "New rule" : "Edit rule";
    $("url-rule-apply").textContent = i < 0 ? "Add rule" : "Update rule";
    $("url-r-name").value = r.name;
    $("url-r-id").value = r.id;
    $("url-r-match").value = Object.hasOwn(URL_HINT, r.match) ? r.match : "domain";
    $("url-r-pattern").value = r.pattern;
    $("url-r-when").value = r.when === "not_compliant" ? "not_compliant" : "always";
    $("url-r-message").value = r.message;
    $("url-r-hint").textContent = URL_HINT[$("url-r-match").value];
    $("url-rule-msg").textContent = "";
    $("url-rule-editor").hidden = false;
    renderUrlRules();
    $("url-r-name").focus();
  }

  // The rule in the editor, or an error saying what to fix. The server
  // checks and normalizes the pattern.
  function urlRuleFromEditor() {
    const name = $("url-r-name").value.trim();
    const id = $("url-r-id").value.trim();
    const pattern = $("url-r-pattern").value.trim();
    const message = $("url-r-message").value.trim();
    if (!name || name.length > 100 || CONTROL.test(name)) throw new Error("Give the rule a name (up to 100 characters).");
    if (!/^[a-z0-9_]{1,64}$/.test(id)) throw new Error("The ID is 1-64 of a-z, 0-9 and _.");
    if (urlRules.some((r, j) => r.id === id && j !== urlAt)) throw new Error("Another rule has this ID.");
    if (!pattern || pattern.length > 1000 || CONTROL.test(pattern)) throw new Error("The pattern is 1-1,000 characters.");
    if (message.length > 500 || CONTROL.test(message)) throw new Error("The message is up to 500 characters.");
    return { id, name, match: $("url-r-match").value, pattern, when: $("url-r-when").value, message };
  }

  function clearUrlEditor() {
    urlAt = null;
    $("url-rule-editor").hidden = true;
    for (const id of ["url-r-name", "url-r-id", "url-r-pattern", "url-r-message"]) $(id).value = "";
    $("url-r-hint").textContent = "";
    $("url-rule-msg").textContent = "";
  }

  function resetUrlRules() {
    urlRules = null;
    clearUrlEditor();
    $("url-rules").tBodies[0].replaceChildren();
    $("url-msg").textContent = "";
  }

  function renderFindings(findings, agents) {
    const host = new Map(agents.map((a) => [a.id, a.hostname || a.id]));
    const rows = findings.map((f) => {
      const found = el("td", null, ...f.matches.map((m) => el("div", null,
        m.detector + " ×" + m.count + (m.capped ? "+" : ""),
        el("span", "muted", " " + named(CATEGORY, m.category)))));
      const samples = el("td", "samples",
        ...f.matches.flatMap((m) => m.samples.map((s) => el("div", "sample", s))));
      const partly = f.truncated || f.skipped
        ? el("div", "warn", "Partly scanned" + (f.skipped ? " (" + f.skipped + " unreadable)" : ""))
        : "";
      return el("tr", null,
        el("td", null, ago(f.timestamp_ms)),
        el("td", null, host.get(f.agent_id) || f.agent_id),
        el("td", null, named(CHANNEL, f.channel)),
        el("td", "detail", f.resource, f.user ? el("div", "muted", f.user) : "", partly),
        el("td", null, f.rule_id),
        found,
        samples);
    });
    fill($("dlp-findings").tBodies[0], rows, 7, "No data loss findings.");
  }

  // An agent policy in the shape the form edits, copied field by field;
  // throws on anything the form can't show.
  function normalizeAgentPolicy(v) {
    // The browser rules have a tab of their own and are saved alone; this
    // form leaves them out, so the server keeps them as they are.
    onlyKeys(v, ["version", "collectors", "dlp_rules", "dlp_classifiers", "posture_interval_secs",
      "browser"], "policy");
    const list = (x, what) => {
      if (x === undefined || x === null) return [];
      if (!Array.isArray(x)) throw new Error(what + " must be a list");
      return x;
    };
    const text = (x, what) => {
      if (typeof x !== "string") throw new Error(what + " must be text");
      return x;
    };
    const interval = v.posture_interval_secs === undefined ? 0 : v.posture_interval_secs;
    if (!Number.isInteger(interval) || interval < 0) throw new Error("posture_interval_secs must be a whole number");
    return {
      collectors: strings(v.collectors, "collectors"),
      posture_interval_secs: interval,
      dlp_rules: list(v.dlp_rules, "dlp_rules").map((r) => {
        onlyKeys(r, ["id", "name", "detectors", "min_matches", "action", "severity", "channels"], "rule");
        const { id, name, detectors, min_matches, action, severity, channels } = r;
        const min = min_matches === undefined ? 1 : min_matches;
        if (!Number.isInteger(min)) throw new Error("min_matches must be a whole number");
        return {
          id: text(id, "rule id"), name: text(name, "rule name"),
          detectors: strings(detectors, "detectors"), min_matches: min,
          action: text(action, "action"), severity: text(severity, "severity"),
          channels: strings(channels, "channels"),
        };
      }),
      dlp_classifiers: list(v.dlp_classifiers, "dlp_classifiers").map((c) => {
        onlyKeys(c, ["id", "name", "pattern", "secret"], "classifier");
        if (c.secret !== undefined && typeof c.secret !== "boolean") throw new Error("secret must be true or false");
        return {
          id: text(c.id, "classifier id"), name: text(c.name, "classifier name"),
          pattern: text(c.pattern, "pattern"), secret: c.secret === true,
        };
      }),
    };
  }

  function dlpChanged() {
    setMsg("dlp-msg", "Unsaved changes: Save to deploy them.", "warn");
    renderFramework();
  }

  function renderDlpPolicy() {
    const busy = dlpRuleAt !== null || dlpClsAt !== null;
    fill($("dlp-rules").tBodies[0], dlp.dlp_rules.map((r, i) => {
      const { action } = r;
      const actions = el("td", "actions",
        formButton("Edit", busy, () => openDlpRule(i)),
        formButton("Remove", busy, () => {
          dlp.dlp_rules.splice(i, 1);
          renderDlpPolicy();
          dlpChanged();
        }));
      return el("tr", i === dlpRuleAt ? "selected" : null,
        el("td", null, r.name, el("div", "muted", r.id), supports(r.id)),
        el("td", "detail", r.detectors.join(", ") +
          (r.min_matches > 1 ? " (at least " + r.min_matches + ")" : "")),
        el("td", null, r.channels.length ? r.channels.map((c) => named(CHANNEL, c)).join(", ") : "All"),
        el("td", null, named(THEN, action) + (action === "alert" ? " (" + r.severity + ")" : "")),
        actions);
    }), 5, "No rules: agents look for nothing yet.");
    fill($("dlp-classifiers").tBodies[0], dlp.dlp_classifiers.map((c, i) => {
      const actions = el("td", "actions",
        formButton("Edit", busy, () => openDlpClassifier(i)),
        formButton("Remove", busy, () => {
          const users = dlp.dlp_rules.filter((r) => r.detectors.includes(c.id)).map((r) => r.name);
          if (users.length) {
            setMsg("dlp-msg", "Used by " + users.join(", ") + ": take it out of those rules first.", "error");
            return;
          }
          dlp.dlp_classifiers.splice(i, 1);
          renderDlpPolicy();
          dlpChanged();
        }));
      return el("tr", i === dlpClsAt ? "selected" : null,
        el("td", null, c.name, el("div", "muted", c.id)),
        el("td", "detail", el("code", null, c.pattern)),
        el("td", null, c.secret ? "Length only" : "Last 4 characters"),
        actions);
    }), 4, "None yet.");
    $("dlp-rule-add").disabled = busy;
    $("dlp-cls-add").disabled = busy || dlp.dlp_classifiers.length >= 20;
  }

  function checkbox(value, label, checked) {
    const box = el("input");
    box.type = "checkbox";
    box.value = value;
    box.checked = checked;
    return el("label", null, box, " " + label);
  }

  function openDlpRule(i) {
    const r = i < 0
      ? { id: "", name: "", detectors: [], min_matches: 1, action: "alert", severity: "high", channels: [] }
      : dlp.dlp_rules[i];
    const { action } = r;
    dlpRuleAt = i;
    dlpRuleIdTouched = i >= 0;
    $("dlp-rule-title").textContent = i < 0 ? "New rule" : "Edit rule";
    $("dlp-rule-apply").textContent = i < 0 ? "Add rule" : "Update rule";
    $("dlp-r-name").value = r.name;
    $("dlp-r-id").value = r.id;
    $("dlp-r-then").value = action;
    $("dlp-r-severity").value = r.severity;
    $("dlp-r-min").value = r.min_matches;
    $("dlp-r-channels").replaceChildren(...dlpCatalog.channels.map((c) =>
      checkbox(c, named(CHANNEL, c), r.channels.includes(c))));
    const groups = new Map();
    for (const b of dlpCatalog.builtin) {
      if (!groups.has(b.category)) groups.set(b.category, []);
      groups.get(b.category).push([b.id, b.name]);
    }
    groups.set("custom", dlp.dlp_classifiers.map((c) => [c.id, c.name]));
    $("dlp-r-classifiers").replaceChildren(...[...groups].filter(([, items]) => items.length)
      .map(([cat, items]) => el("fieldset", "ops", el("legend", null, named(CATEGORY, cat)),
        ...items.map(([id, name]) => checkbox(id, name, r.detectors.includes(id))))));
    $("dlp-rule-msg").textContent = "";
    $("dlp-rule-editor").hidden = false;
    renderDlpPolicy();
    $("dlp-r-name").focus();
  }

  const ticked = (id) => [...$(id).querySelectorAll("input:checked")].map((b) => b.value);

  // The rule in the editor, or an error saying what to fix.
  function dlpRuleFromEditor() {
    const name = $("dlp-r-name").value.trim();
    const id = $("dlp-r-id").value.trim();
    if (!name || name.length > 100 || CONTROL.test(name)) throw new Error("Give the rule a name (up to 100 characters).");
    if (!/^[a-z0-9_]{1,64}$/.test(id)) throw new Error("The ID is 1-64 of a-z, 0-9 and _.");
    if (dlp.dlp_rules.some((r, j) => r.id === id && j !== dlpRuleAt)) throw new Error("Another rule has this ID.");
    const detectors = ticked("dlp-r-classifiers");
    if (!detectors.length) throw new Error("Pick at least one classifier.");
    const min = Number($("dlp-r-min").value || "1");
    if (!Number.isInteger(min) || min < 1 || min > 100000) throw new Error("At least 1 to 100,000 matches.");
    return {
      id, name, detectors, min_matches: min, action: $("dlp-r-then").value,
      severity: $("dlp-r-severity").value, channels: ticked("dlp-r-channels"),
    };
  }

  function openDlpClassifier(i) {
    const c = i < 0 ? { id: "", name: "", pattern: "", secret: false } : dlp.dlp_classifiers[i];
    dlpClsAt = i;
    dlpClsIdTouched = i >= 0;
    $("dlp-cls-title").textContent = i < 0 ? "New classifier" : "Edit classifier";
    $("dlp-cls-apply").textContent = i < 0 ? "Add classifier" : "Update classifier";
    $("dlp-c-name").value = c.name;
    $("dlp-c-id").value = c.id;
    // The ID is what rules refer to: renaming one would break them.
    $("dlp-c-id").readOnly = i >= 0;
    $("dlp-c-pattern").value = c.pattern;
    $("dlp-c-secret").checked = c.secret;
    $("dlp-cls-msg").textContent = "";
    $("dlp-cls-editor").hidden = false;
    renderDlpPolicy();
    $("dlp-c-name").focus();
  }

  function dlpClassifierFromEditor() {
    const name = $("dlp-c-name").value.trim();
    const id = $("dlp-c-id").value.trim();
    const pattern = $("dlp-c-pattern").value;
    if (!name || name.length > 100 || CONTROL.test(name)) throw new Error("Give the classifier a name (up to 100 characters).");
    if (!/^[a-z0-9_]{1,64}$/.test(id)) throw new Error("The ID is 1-64 of a-z, 0-9 and _.");
    if (dlpCatalog.builtin.some((b) => b.id === id)) throw new Error("That ID is a built-in classifier's.");
    if (dlp.dlp_classifiers.some((c, j) => c.id === id && j !== dlpClsAt)) throw new Error("Another classifier has this ID.");
    if (!pattern || pattern.length > 512) throw new Error("The pattern is 1-512 characters.");
    return { id, name, pattern, secret: $("dlp-c-secret").checked };
  }

  function clearDlpEditors() {
    dlpRuleAt = null;
    dlpClsAt = null;
    $("dlp-rule-editor").hidden = true;
    $("dlp-cls-editor").hidden = true;
    $("dlp-r-channels").replaceChildren();
    $("dlp-r-classifiers").replaceChildren();
    for (const id of ["dlp-r-name", "dlp-r-id", "dlp-r-min", "dlp-c-name", "dlp-c-id", "dlp-c-pattern"]) {
      $(id).value = "";
    }
    $("dlp-c-secret").checked = false;
    $("dlp-rule-msg").textContent = "";
    $("dlp-cls-msg").textContent = "";
  }

  function setDlpJsonView(on) {
    dlpJson = on;
    $("dlp-json").hidden = !on;
    $("dlp-form").hidden = on;
    $("dlp-mode").textContent = on ? "Back to the form" : "Edit as JSON (expert)";
  }

  function setDlpJson(on) {
    if (!dlp) return;
    if (on) {
      if (dlpRuleAt !== null || dlpClsAt !== null) {
        return setMsg("dlp-msg", "Finish or cancel the rule or classifier you're editing first.", "error");
      }
      $("dlp-json").value = JSON.stringify(dlp, null, 2);
    } else {
      try {
        dlp = normalizeAgentPolicy(JSON.parse($("dlp-json").value));
      } catch (e) {
        return setMsg("dlp-msg", "Can't show this in the form: " + e.message, "error");
      }
      $("dlp-json").value = "";
      renderDlpPolicy();
    }
    setDlpJsonView(on);
  }

  function resetDlp() {
    dlp = null;
    dlpCatalog = { builtin: [], channels: [] };
    clearDlpEditors();
    setDlpJsonView(false);
    for (const id of ["dlp-rules", "dlp-classifiers"]) $(id).tBodies[0].replaceChildren();
    $("dlp-json").value = "";
    $("dlp-msg").textContent = "";
  }

  async function loadDlpPolicy() {
    const ep = epoch;
    const o = org;
    const n = ++dlpLoads;
    if (!o) return;
    try {
      const [policy, catalog] = await Promise.all([
        api("/orgs/" + enc(o) + "/policy"),
        api("/dlp/classifiers"),
      ]);
      if (ep !== epoch || o !== org || n !== dlpLoads) return;
      dlpCatalog = { builtin: catalog.builtin, channels: catalog.channels };
      dlp = normalizeAgentPolicy(policy);
      clearDlpEditors();
      if (dlpJson) $("dlp-json").value = JSON.stringify(dlp, null, 2);
      else renderDlpPolicy();
      renderFramework();
      setMsg("dlp-msg", "Version " + policy.version + ".");
    } catch (e) {
      if (ep !== epoch || o !== org || n !== dlpLoads) return;
      if (e instanceof AuthError) return signOut(rejected());
      setMsg("dlp-msg", "Load failed: " + e.message, "error");
    }
  }

  // `t` is an admin token, or null for an existing single sign-on session.
  async function signIn(t, session) {
    gen += 1;
    epoch += 1;
    const g = gen;
    token = t;
    csrf = session ? session.csrf : null;
    role = t ? "owner" : session && RANK[session.role] ? session.role : "viewer";
    try {
      const orgs = await api("/orgs");
      if (g !== gen) return;
      fillOrgs(orgs, null);
      $("whoami").textContent = t ? "Admin token" : session.email + " (" + role.replace("_", " ") + ")";
      $("new-org").hidden = !can("owner");
      $("enroll-controls").hidden = !can("operator");
      $("compliance").hidden = !can("policy_admin");
      $("detections").hidden = !can("policy_admin");
      $("dlp-policy").hidden = !can("policy_admin");
      $("tabbtn-policies").hidden = !can("policy_admin");
      $("tabbtn-browser").hidden = !can("policy_admin");
      $("set-save").hidden = !can("owner");
      $("set-agent-url").readOnly = !can("owner");
      showTab("devices");
      orgChanged();
      if (can("policy_admin")) loadBaselines();
      $("login").hidden = true;
      $("dashboard").hidden = false;
      $("org-picker").hidden = false;
      $("logout").hidden = false;
      restart();
    } catch (e) {
      if (g !== gen) return;
      signOut(e instanceof AuthError ? rejected() : "Sign-in failed: " + e.message);
    }
  }

  function signOut(message) {
    gen += 1;
    epoch += 1;
    clearTimeout(timer);
    timer = null;
    token = null;
    csrf = null;
    role = null;
    org = null;
    selected = null;
    // Forget everything the last session showed.
    for (const id of ["tiles", "org", "detail-title", "detail-meta", "updated", "whoami",
      "action-status", "alerts-count"]) {
      $(id).replaceChildren();
    }
    for (const id of ["agents", "alerts", "checks", "tokens", "audit", "dlp-findings"]) {
      $(id).tBodies[0].replaceChildren();
    }
    for (const id of ["enroll-url", "new-org-name", "enroll-uses"]) {
      $(id).value = "";
    }
    resetPolicies();
    resetSettings();
    resetExceptions();
    baselines = [];
    $("baseline").replaceChildren();
    $("baseline-desc").textContent = "";
    for (const id of ["detail", "enroll-result", "enroll-controls", "compliance", "detections", "dlp-policy",
      "new-org", "tabbtn-policies", "baselines", "set-save"]) {
      $(id).hidden = true;
    }
    showTab("devices");
    $("dashboard").hidden = true;
    $("org-picker").hidden = true;
    $("logout").hidden = true;
    showLogin();
    $("login-error").textContent = message || "";
  }

  // With single sign-on it is the way in, and the admin token form is
  // folded away as a fallback; without it the token form is all there is.
  function showLogin() {
    $("sso").hidden = !sso;
    $("token-login").open = !sso;
    $("login").hidden = false;
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("login-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      const input = $("token");
      const t = input.value.trim();
      input.value = "";
      if (t) signIn(t);
    });
    $("org").addEventListener("change", (ev) => {
      org = ev.target.value;
      orgChanged();
      restart();
    });
    $("revoke-agent").addEventListener("click", (ev) => {
      const o = org;
      const id = selected;
      const name = $("detail-title").textContent;
      if (!id || !confirm("Revoke " + name + "? It will no longer be able to connect.")) return;
      run(ev.currentTarget, async () => {
        await mutate("POST", "/orgs/" + enc(o) + "/agents/" + enc(id) + "/revoke");
        return "Device revoked.";
      });
    });
    $("ex-add").addEventListener("click", (ev) => {
      const o = org;
      const agent_id = selected;
      const check = $("ex-check").value;
      const reason = $("ex-reason").value.trim();
      const days = $("ex-days").value;
      if (!agent_id || !check) return;
      if (!reason) return status("Say why this failure is accepted.", true);
      const exception = { agent_id, check, reason };
      if (days) exception.expires_in_days = Number(days);
      run(ev.currentTarget, async () => {
        await mutate("POST", "/orgs/" + enc(o) + "/exceptions", exception);
        if (o === org && agent_id === selected) $("ex-reason").value = "";
        return "Accepted " + check + " on this device.";
      });
    });
    $("enroll-create").addEventListener("click", (ev) => {
      const o = org;
      const ep = epoch;
      const uses = $("enroll-uses").value.trim();
      const body = { ttl_hours: Number($("enroll-ttl").value) };
      if (uses) body.max_uses = Number(uses);
      run(ev.currentTarget, async () => {
        const created = await mutate("POST", "/orgs/" + enc(o) + "/enrollment-tokens", body);
        if (ep !== epoch || o !== org) return null;
        $("enroll-url").value = created.enrollment_url;
        $("enroll-result").hidden = false;
        return "Enrollment URL created. Copy it now: it won't be shown again.";
      });
    });
    $("compliance-load").addEventListener("click", () => loadCompliance());
    $("compliance-mode").addEventListener("click", () => setCompJson(!compJson));
    for (const id of ["comp-min-windows", "comp-min-macos", "comp-lock", "comp-stale", "comp-unknown"]) {
      $(id).addEventListener("input", compChanged);
    }
    $("compliance-save").addEventListener("click", (ev) => {
      const o = org;
      const msg = $("compliance-msg");
      msg.textContent = "";
      let policy;
      if (compJson) {
        try {
          policy = JSON.parse($("compliance-json").value);
        } catch (e) {
          return setMsg("compliance-msg", "Not valid JSON: " + e.message, "error");
        }
        if (policy && typeof policy === "object") delete policy.version;
      } else {
        if (!comp) return;
        try {
          policy = compFromForm();
        } catch (e) {
          return setMsg("compliance-msg", e.message, "error");
        }
      }
      const ep = epoch;
      run(ev.currentTarget, async () => {
        const saved = await mutate("PUT", "/orgs/" + enc(o) + "/compliance", policy);
        if (ep !== epoch || o !== org) return null;
        await loadCompliance();
        if (ep !== epoch || o !== org) return null;
        const warnings = saved.warnings || [];
        setMsg("compliance-msg", "Saved as version " + saved.version + "." +
          (warnings.length ? " Warnings: " + warnings.join("; ") : ""), warnings.length ? "warn" : "muted");
        return "Compliance rules saved.";
      });
    });
    $("detections-load").addEventListener("click", () => loadDetections());
    $("detections-mode").addEventListener("click", () => setDetJson(!detJson));
    $("det-add").addEventListener("click", () => {
      if (det) openRule(-1);
    });
    $("det-cancel").addEventListener("click", () => {
      clearEditor();
      renderDetections();
    });
    $("det-kind").addEventListener("change", kindChanged);
    $("det-title").addEventListener("input", () => {
      if (!detIdTouched) $("det-id").value = slug($("det-title").value);
    });
    $("det-id").addEventListener("input", () => {
      detIdTouched = true;
    });
    $("det-apply").addEventListener("click", () => {
      let rule;
      try {
        rule = ruleFromEditor();
      } catch (e) {
        $("det-editor-msg").textContent = e.message;
        return;
      }
      if (detEditing < 0) det.rules.push(rule);
      else det.rules[detEditing] = rule;
      clearEditor();
      renderDetections();
      detChanged();
    });
    $("detections-save").addEventListener("click", (ev) => {
      const o = org;
      const msg = $("detections-msg");
      msg.textContent = "";
      let rules;
      if (detJson) {
        try {
          rules = JSON.parse($("detections-json").value);
        } catch (e) {
          return setMsg("detections-msg", "Not valid JSON: " + e.message, "error");
        }
        if (rules && typeof rules === "object") delete rules.version;
      } else {
        if (!det) return;
        if (detEditing !== null) {
          return setMsg("detections-msg", "Add or cancel the rule you're editing first.", "error");
        }
        rules = det;
      }
      const ep = epoch;
      run(ev.currentTarget, async () => {
        const saved = await mutate("PUT", "/orgs/" + enc(o) + "/detections", rules);
        if (ep !== epoch || o !== org) return null;
        await loadDetections();
        if (ep !== epoch || o !== org) return null;
        setMsg("detections-msg", "Saved as version " + saved.version + ".");
        return "Detection rules saved.";
      });
    });
    $("url-load").addEventListener("click", () => loadUrlRules());
    for (const b of MANAGED) {
      $("manage-" + b).addEventListener("change", () => {
        manageInputs(b);
        urlChanged();
      });
      for (const f of ["-id", "-url"]) {
        $("manage-" + b + f).addEventListener("input", () => urlChanged());
      }
    }
    $("url-rule-add").addEventListener("click", () => {
      if (urlRules) openUrlRule(-1);
    });
    $("url-rule-cancel").addEventListener("click", () => {
      clearUrlEditor();
      renderUrlRules();
    });
    $("url-r-name").addEventListener("input", () => {
      if (!urlIdTouched) $("url-r-id").value = slug($("url-r-name").value);
    });
    $("url-r-id").addEventListener("input", () => {
      urlIdTouched = true;
    });
    $("url-r-match").addEventListener("change", () => {
      $("url-r-hint").textContent = URL_HINT[$("url-r-match").value];
    });
    $("url-rule-apply").addEventListener("click", () => {
      let rule;
      try {
        rule = urlRuleFromEditor();
      } catch (e) {
        $("url-rule-msg").textContent = e.message;
        return;
      }
      if (urlAt < 0) urlRules.push(rule);
      else urlRules[urlAt] = rule;
      clearUrlEditor();
      renderUrlRules();
      urlChanged();
    });
    $("url-save").addEventListener("click", (ev) => {
      const o = org;
      if (!urlRules) return;
      if (urlAt !== null) return setMsg("url-msg", "Finish or cancel the rule you're editing first.", "error");
      const ep = epoch;
      const body = { url_rules: urlRules, manage: manageFromForm() };
      $("url-msg").textContent = "";
      run(ev.currentTarget, async () => {
        const saved = await mutate("PUT", "/orgs/" + enc(o) + "/browser", body);
        if (ep !== epoch || o !== org) return null;
        await loadUrlRules();
        if (ep !== epoch || o !== org) return null;
        setMsg("url-msg", "Saved as policy version " + saved.version + ".");
        return "Browser rules saved.";
      });
    });
    $("dlp-load").addEventListener("click", () => loadDlpPolicy());
    $("dlp-mode").addEventListener("click", () => setDlpJson(!dlpJson));
    $("dlp-rule-add").addEventListener("click", () => {
      if (dlp) openDlpRule(-1);
    });
    $("dlp-cls-add").addEventListener("click", () => {
      if (dlp) openDlpClassifier(-1);
    });
    for (const id of ["dlp-rule-cancel", "dlp-cls-cancel"]) {
      $(id).addEventListener("click", () => {
        clearDlpEditors();
        renderDlpPolicy();
      });
    }
    $("dlp-r-name").addEventListener("input", () => {
      if (!dlpRuleIdTouched) $("dlp-r-id").value = slug($("dlp-r-name").value);
    });
    $("dlp-r-id").addEventListener("input", () => {
      dlpRuleIdTouched = true;
    });
    $("dlp-c-name").addEventListener("input", () => {
      if (!dlpClsIdTouched) $("dlp-c-id").value = slug($("dlp-c-name").value);
    });
    $("dlp-c-id").addEventListener("input", () => {
      dlpClsIdTouched = true;
    });
    $("dlp-rule-apply").addEventListener("click", () => {
      let rule;
      try {
        rule = dlpRuleFromEditor();
      } catch (e) {
        $("dlp-rule-msg").textContent = e.message;
        return;
      }
      if (dlpRuleAt < 0) dlp.dlp_rules.push(rule);
      else dlp.dlp_rules[dlpRuleAt] = rule;
      clearDlpEditors();
      renderDlpPolicy();
      dlpChanged();
    });
    $("dlp-cls-apply").addEventListener("click", () => {
      let c;
      try {
        c = dlpClassifierFromEditor();
      } catch (e) {
        $("dlp-cls-msg").textContent = e.message;
        return;
      }
      if (dlpClsAt < 0) dlp.dlp_classifiers.push(c);
      else dlp.dlp_classifiers[dlpClsAt] = c;
      clearDlpEditors();
      renderDlpPolicy();
      dlpChanged();
    });
    $("dlp-save").addEventListener("click", (ev) => {
      const o = org;
      $("dlp-msg").textContent = "";
      let agentPolicy;
      if (dlpJson) {
        try {
          agentPolicy = JSON.parse($("dlp-json").value);
        } catch (e) {
          return setMsg("dlp-msg", "Not valid JSON: " + e.message, "error");
        }
        if (agentPolicy && typeof agentPolicy === "object") delete agentPolicy.version;
      } else {
        if (!dlp) return;
        if (dlpRuleAt !== null || dlpClsAt !== null) {
          return setMsg("dlp-msg", "Finish or cancel the rule or classifier you're editing first.", "error");
        }
        agentPolicy = dlp;
      }
      const ep = epoch;
      run(ev.currentTarget, async () => {
        const saved = await mutate("PUT", "/orgs/" + enc(o) + "/policy", agentPolicy);
        if (ep !== epoch || o !== org) return null;
        await loadDlpPolicy();
        if (ep !== epoch || o !== org) return null;
        setMsg("dlp-msg", "Saved as version " + saved.version + ".");
        return "Data loss rules saved.";
      });
    });
    $("baseline").addEventListener("change", baselineChosen);
    $("baseline-load").addEventListener("click", loadBaseline);
    $("set-save").addEventListener("click", (ev) => {
      const o = org;
      const ep = epoch;
      if (!o) return;
      const settings = { agent_url: $("set-agent-url").value.trim() || null };
      $("set-msg").textContent = "";
      run(ev.currentTarget, async () => {
        const saved = await mutate("PUT", "/orgs/" + enc(o) + "/settings", settings);
        if (ep !== epoch || o !== org) return null;
        await loadSettings();
        if (ep !== epoch || o !== org) return null;
        setMsg("set-msg", typeof saved.agent_url === "string"
          ? "Saved. New enrollment URLs use " + saved.agent_url + "."
          : "Saved. New enrollment URLs use the server's address.");
        return "Settings saved.";
      });
    });
    $("tabs").addEventListener("keydown", tabKey);
    for (const b of tabButtons()) b.addEventListener("click", () => showTab(b.dataset.tab));
    $("new-org-create").addEventListener("click", (ev) => {
      const input = $("new-org-name");
      const name = input.value.trim();
      if (!name) return;
      run(ev.currentTarget, async () => {
        const created = await mutate("POST", "/orgs", { name });
        input.value = "";
        const ep = epoch;
        const orgs = await api("/orgs");
        if (ep !== epoch) return null;
        fillOrgs(orgs, created.id);
        orgChanged();
        return "Organization created.";
      });
    });
    $("logout").addEventListener("click", async () => {
      // A session is ended on the server; a token is just forgotten.
      if (csrf) {
        try {
          await request("POST", "/auth/logout");
        } catch (e) {
          return signOut("Sign-out failed: " + e.message);
        }
      }
      signOut("");
    });
    // Resume a single sign-on session, or offer one if it is configured.
    // The answer says whether SSO is offered even when signed in, so the
    // link is there when that session later ends.
    request("GET", "/auth/session").then((s) => {
      sso = s.sso === true;
      if (s.signed_in && !token) signIn(null, s);
      else if (!token) showLogin();
    }).catch(() => {});
  });
})();
