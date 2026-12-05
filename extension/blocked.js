// SPDX-License-Identifier: AGPL-3.0-or-later
// The block page: which rule, the organization's message, and for a
// compliance block, why the device isn't compliant and how to fix it.
// Everything comes from the agent and is shown as text, never markup.

const params = new URLSearchParams(location.search);
const id = params.get("rule");
const { rules, state } = await chrome.storage.local.get(["rules", "state"]);
const rule = rules && Array.isArray(rules.url_rules) ? rules.url_rules.find((r) => r.id === id) : undefined;
const text = (elId, s) => { document.getElementById(elId).textContent = s; };

if (rule) {
  text("rule", rule.name || rule.id);
  if (rule.message) text("message", rule.message);
  if (rule.when === "not_compliant") {
    text("title", "This page opens only on a compliant device");
    document.getElementById("compliance").hidden = false;
    text("reason", state && state.reason ? state.reason : "This device isn't known to be compliant.");
    const list = document.getElementById("failing");
    for (const c of (state && Array.isArray(state.failing) ? state.failing : []).slice(0, 32)) {
      const li = document.createElement("li");
      const title = document.createElement("strong");
      title.textContent = String(c.title ?? "");
      li.append(title, document.createTextNode(String(c.detail ?? "")));
      list.append(li);
    }
  }
} else {
  text("rule", "Your organization blocks this page.");
}
