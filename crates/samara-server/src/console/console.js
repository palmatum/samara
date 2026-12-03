// SPDX-License-Identifier: AGPL-3.0-or-later
// Read-only Samara admin console.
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
// * Read-only: the console issues GET requests, plus one POST to sign out.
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

  let token = null; // admin token, when signed in with one
  let csrf = null; // CSRF token, when signed in through single sign-on
  let org = null;
  let selected = null;
  let timer = null;
  // Bumped on every sign-in, sign-out, org change and row click. A request
  // started under an older generation is dropped when it returns, so a slow
  // response can never render another org's data or re-arm the timer.
  let gen = 0;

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

  // The only place that talks to the network. With a token, cookies are
  // never sent; without one, the session cookie is (same origin only).
  // `background` marks automatic refreshes, which don't keep a sign-on
  // session from idling out.
  async function request(verb, path, background) {
    const headers = {};
    if (background) headers["X-Samara-Background"] = "1";
    if (token) headers.Authorization = "Bearer " + token;
    else if (csrf && verb !== "GET") headers["X-Samara-CSRF"] = csrf;
    const resp = await fetch(path, {
      method: verb,
      headers,
      cache: "no-store",
      credentials: token ? "omit" : "same-origin",
      redirect: "error",
    });
    if (resp.status === 401) throw new AuthError("unauthorized");
    if (!resp.ok) throw new Error(path + ": HTTP " + resp.status);
    return resp.status === 204 ? null : resp.json();
  }

  const api = (path, background) => request("GET", "/api/v1" + path, background);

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

  function renderAlerts(alerts) {
    const rows = alerts.map((a) => el("tr", null,
      el("td", null, ago(a.opened_ms)),
      el("td", null, a.hostname),
      el("td", null, a.title),
      el("td", null, a.severity),
      el("td", "detail", a.detail)));
    fill($("alerts").tBodies[0], rows, 5, "No open alerts.");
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
        const [agents, alerts] = await Promise.all([
          api("/orgs/" + enc(org) + "/agents", background),
          api("/orgs/" + enc(org) + "/alerts?status=open", background),
        ]);
        if (g !== gen) return;
        renderAgents(agents);
        renderAlerts(alerts);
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

  // `t` is an admin token, or null for an existing single sign-on session.
  async function signIn(t, sessionCsrf) {
    gen += 1;
    const g = gen;
    token = t;
    csrf = sessionCsrf || null;
    try {
      const orgs = await api("/orgs");
      if (g !== gen) return;
      const sel = $("org");
      sel.replaceChildren(...orgs.map((o) => {
        const opt = el("option", null, o.name);
        opt.value = o.id;
        return opt;
      }));
      org = orgs.length ? orgs[0].id : null;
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
    clearTimeout(timer);
    timer = null;
    token = null;
    csrf = null;
    org = null;
    selected = null;
    // Forget everything the last session showed.
    for (const id of ["tiles", "org", "detail-title", "detail-meta", "updated"]) {
      $(id).replaceChildren();
    }
    for (const id of ["agents", "alerts", "checks"]) $(id).tBodies[0].replaceChildren();
    $("detail").hidden = true;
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
      selected = null;
      restart();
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
      if (s.signed_in && !token) signIn(null, s.csrf);
    }).catch(() => {});
  });
})();
