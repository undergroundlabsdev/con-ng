// SPDX-License-Identifier: GPL-2.0-only
// A device's page: the page is drawn without waiting on the unit, and its ports are drawn
// from /api/d/{id}/ports (its header X-Ports-Note is the note above them) at once, then 5 s
// after each answer. What the unit tells is put in as text (textContent), never as HTML.
"use strict";
(function () {
  const section = document.getElementById("ports");
  if (!section) return;
  const device = section.dataset.device;
  const why = section.querySelector("p.why");
  const fail = section.querySelector("p.error");
  const asking = section.querySelector("p.asking"); // until the first answer

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function show(p, text) {
    p.textContent = text || "";
    p.hidden = !text;
  }

  function row(p) {
    const tr = el("tr");
    const who = (p.attached || []).map(function (a) { return a.user + " (" + a.via + ")"; }).join(", ");
    let alerts = "";
    const n = p.alert && p.alert.count || 0;
    if (n > 0) {
      alerts = n + (n > 1 ? " alerts" : " alert");
      if (p.alert.last) alerts += ": " + p.alert.last;
    }
    tr.append(el("td", "num", String(p.n)), el("td", "", p.label || ""), el("td", "line", p.line || ""),
      el("td", "", p.state || ""), el("td", "", who), el("td", "", alerts));
    const open = el("td", "open");
    // The access is mothership's answer: within the person's rights and the unit's policy.
    const link = p.access === "watch" ? "watch" : p.access === "use" || p.access === "manage" ? "open" : "";
    if (link) {
      const a = el("a", "button small", link);
      a.href = "/?open=" + encodeURIComponent(device) + ":" + p.n;
      open.append(a);
    }
    // Every port the person is offered has its settings page (read-only unless they manage it).
    const set = el("a", "button small", "settings");
    set.href = "/d/" + encodeURIComponent(device) + "/p/" + p.n + "/settings";
    open.append(" ", set);
    tr.append(open);
    return tr;
  }

  function draw(ports) {
    let table = section.querySelector("table.ports");
    if (!ports.length) {
      if (table) table.remove();
      return;
    }
    if (!table) {
      table = el("table", "ports");
      const head = el("tr");
      for (const h of ["Port", "Name", "Line", "State", "Who is on", "Alerts", ""]) head.append(el("th", h === "Port" ? "num" : "", h));
      const thead = el("thead");
      thead.append(head);
      table.append(thead, el("tbody"));
      section.append(table);
    }
    table.querySelector("tbody").replaceChildren(...ports.map(row));
  }

  async function ask() {
    let r;
    try {
      r = await fetch("/api/d/" + encodeURIComponent(device) + "/ports", { cache: "no-store", credentials: "same-origin" });
    } catch (e) {
      section.classList.add("stale");
      return;
    }
    if (r.status === 401) { location.assign("/login"); return; }
    if (r.status === 404) { location.assign("/"); return; } // gone, or no longer to be seen
    let body = null;
    try { body = await r.json(); } catch (e) { /* shown as below */ }
    if (asking) asking.hidden = true;
    section.classList.remove("stale");
    if (r.ok && Array.isArray(body)) {
      show(why, r.headers.get("X-Ports-Note") || ""); // a note of an earlier answer goes
      show(fail, "");
      draw(body);
      return;
    }
    const text = body && body.error || ("HTTP " + r.status);
    if (r.status === 409) { // no ports offered: the reason, no list
      show(why, text);
      show(fail, "");
      draw([]);
    } else {
      show(fail, "The unit's ports could not be listed: " + text);
    }
  }
  // The next look 5 s after the last one's answer: a slow unit is never asked twice at once.
  async function poll() {
    await ask();
    setTimeout(poll, 5000);
  }
  poll();
})();
