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
"use strict";
(() => {
  const REFRESH_MS = 5000;
  const PLATFORMS = { 1: "Windows", 2: "macOS", 3: "Linux" };
  const STATE_CLASS = {
    compliant: "good", pass: "good",
    noncompliant: "bad", fail: "bad", stale: "bad",
    unknown: "warn", warn: "warn", not_evaluated: "idle",
    not_applicable: "idle", ignored: "idle", revoked: "idle",
  };
  const LABEL = {
    compliant: "Compliant", noncompliant: "Not compliant", unknown: "Unknown",
    stale: "Stale", not_evaluated: "Not evaluated", pass: "Pass", fail: "Fail",
    warn: "Warn", not_applicable: "N/A", ignored: "Ignored", revoked: "Revoked",
  };

  const RANK = { viewer: 1, operator: 2, policy_admin: 3, owner: 4 };

  let token = null; // admin token, when signed in with one
  let role = null; // the signed-in role; an admin token acts as owner
  let csrf = null; // CSRF token, when signed in through single sign-on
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
    const ev = await api("/orgs/" + enc(org) + "/agents/" + enc(a.id) + "/compliance", background);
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
    $("revoke-agent").hidden = a.revoked || !can("operator");
    $("detail").hidden = false;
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
        const [agents, alerts, tokens, audit] = await Promise.all([
          api("/orgs/" + enc(org) + "/agents", background),
          api("/orgs/" + enc(org) + "/alerts?status=open", background),
          api("/orgs/" + enc(org) + "/enrollment-tokens", background),
          api("/orgs/" + enc(org) + "/audit?limit=50", background),
        ]);
        if (g !== gen) return;
        renderAgents(agents);
        renderAlerts(alerts);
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

  // Per-organization state that must not carry over to another one.
  function orgChanged() {
    selected = null;
    $("enroll-result").hidden = true;
    $("enroll-url").value = "";
    $("compliance-json").value = "";
    $("compliance-msg").textContent = "";
    $("detections-json").value = "";
    $("detections-msg").textContent = "";
    $("detections-builtin").textContent = "";
    status("", false);
    if (can("policy_admin")) {
      loadCompliance();
      loadDetections();
    }
  }

  // Loaded on demand, not polled, so a refresh never clobbers an edit.
  async function loadCompliance() {
    const ep = epoch;
    const o = org;
    if (!o) return;
    const msg = $("compliance-msg");
    try {
      const policy = await api("/orgs/" + enc(o) + "/compliance");
      if (ep !== epoch || o !== org) return;
      const version = policy.version;
      delete policy.version; // assigned by the server
      $("compliance-json").value = JSON.stringify(policy, null, 2);
      msg.className = "muted";
      msg.textContent = "Version " + version + ".";
    } catch (e) {
      if (ep !== epoch || o !== org) return;
      if (e instanceof AuthError) return signOut(rejected());
      msg.className = "error";
      msg.textContent = "Load failed: " + e.message;
    }
  }

  async function loadDetections() {
    const ep = epoch;
    const o = org;
    if (!o) return;
    const msg = $("detections-msg");
    try {
      const got = await api("/orgs/" + enc(o) + "/detections");
      if (ep !== epoch || o !== org) return;
      const policy = got.policy;
      const version = policy.version;
      delete policy.version; // assigned by the server
      $("detections-json").value = JSON.stringify(policy, null, 2);
      $("detections-builtin").textContent = "Built-in rules: " +
        got.builtin.map((r) => r.id + " (" + r.severity + ")").join(", ") + ".";
      msg.className = "muted";
      msg.textContent = "Version " + version + ".";
    } catch (e) {
      if (ep !== epoch || o !== org) return;
      if (e instanceof AuthError) return signOut(rejected());
      msg.className = "error";
      msg.textContent = "Load failed: " + e.message;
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
      orgChanged();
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
      "action-status", "compliance-msg", "detections-msg", "detections-builtin"]) {
      $(id).replaceChildren();
    }
    for (const id of ["agents", "alerts", "checks", "tokens", "audit"]) {
      $(id).tBodies[0].replaceChildren();
    }
    for (const id of ["enroll-url", "compliance-json", "detections-json", "new-org-name",
      "enroll-uses"]) {
      $(id).value = "";
    }
    for (const id of ["detail", "enroll-result", "enroll-controls", "compliance", "detections",
      "new-org"]) {
      $(id).hidden = true;
    }
    $("dashboard").hidden = true;
    $("org-picker").hidden = true;
    $("logout").hidden = true;
    $("login").hidden = false;
    $("login-error").textContent = message || "";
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
    $("compliance-save").addEventListener("click", (ev) => {
      const o = org;
      const msg = $("compliance-msg");
      msg.textContent = "";
      let policy;
      try {
        policy = JSON.parse($("compliance-json").value);
      } catch (e) {
        msg.className = "error";
        msg.textContent = "Not valid JSON: " + e.message;
        return;
      }
      if (policy && typeof policy === "object") delete policy.version;
      const ep = epoch;
      run(ev.currentTarget, async () => {
        const saved = await mutate("PUT", "/orgs/" + enc(o) + "/compliance", policy);
        if (ep !== epoch || o !== org) return null;
        const warnings = saved.warnings || [];
        msg.className = warnings.length ? "warn" : "muted";
        msg.textContent = "Saved as version " + saved.version + "." +
          (warnings.length ? " Warnings: " + warnings.join("; ") : "");
        return "Compliance rules saved.";
      });
    });
    $("detections-load").addEventListener("click", () => loadDetections());
    $("detections-save").addEventListener("click", (ev) => {
      const o = org;
      const msg = $("detections-msg");
      msg.textContent = "";
      let rules;
      try {
        rules = JSON.parse($("detections-json").value);
      } catch (e) {
        msg.className = "error";
        msg.textContent = "Not valid JSON: " + e.message;
        return;
      }
      if (rules && typeof rules === "object") delete rules.version;
      const ep = epoch;
      run(ev.currentTarget, async () => {
        const saved = await mutate("PUT", "/orgs/" + enc(o) + "/detections", rules);
        if (ep !== epoch || o !== org) return null;
        msg.className = "muted";
        msg.textContent = "Saved as version " + saved.version + ".";
        return "Detection rules saved.";
      });
    });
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
    request("GET", "/auth/session").then((s) => {
      $("sso").hidden = !s.sso;
      if (s.signed_in && !token) signIn(null, s);
    }).catch(() => {});
  });
})();
