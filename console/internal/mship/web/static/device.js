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
  // The ports' tags as the page was drawn: shown in the list; what the list lacks (all of it,
  // while the unit gives none) stays in its own section, with the form that asks for a number.
  const tagSection = document.getElementById("porttags");
  const tagRows = {};
  if (tagSection) tagSection.querySelectorAll("tr").forEach(function (tr) { if (tr.dataset.ref) tagRows[tr.dataset.ref] = tr; });
  const tagForm = tagSection && tagSection.querySelector("form");

  function drawTagSection(ports) {
    if (!tagSection) return;
    const listed = {};
    ports.forEach(function (p) { listed[M.portRef(p.n, p.kind === "usb" ? p.id : "")] = true; });
    let left = 0;
    for (const ref in tagRows) {
      tagRows[ref].hidden = !!listed[ref];
      if (!listed[ref]) left++;
    }
    if (tagForm) tagForm.hidden = ports.length > 0;
    tagSection.hidden = ports.length > 0 && !left;
  }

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
    // A defined system (101-116): its host where the unit told it (administrators), in place
    // of a serial line; nothing but its terminal is offered.
    const system = p.kind === "system";
    const line = system ? ["network system", p.protocol === "telnet" ? "Telnet, not encrypted" : "", p.host || ""].filter(Boolean).join(" · ") : p.line || "";
    const ref = M.portRef(p.n, p.kind === "usb" ? p.id : "");
    const name = el("td", "", p.label || "");
    if (tagRows[ref]) {
      tagRows[ref].querySelectorAll(".tagchip").forEach(function (c) { name.append(" ", c.cloneNode(true)); });
    }
    // A system's number is shown as its label, NET-A to NET-P, as on the unit's page.
    tr.append(el("td", "num", M.portNumberLabel(p.n, p.kind)), name, el("td", "line", line),
      el("td", "", p.state || ""), el("td", "", who), el("td", "", alerts));
    const open = el("td", "open");
    // The access is mothership's answer: within the person's rights and the unit's policy.
    const link = p.access === "watch" ? "watch" : p.access === "use" || p.access === "manage" ? "open" : "";
    if (link) {
      const a = el("a", "button small", link);
      a.href = "/?open=" + encodeURIComponent(device) + ":" + ref;
      open.append(a);
    }
    // Every serial port the person is offered has its settings page (read-only unless they
    // manage it); a system's are on the unit.
    if (!system) {
      const set = el("a", "button small", "settings");
      set.href = "/d/" + encodeURIComponent(device) + "/p/" + ref + "/settings";
      open.append(" ", set);
      if (section.dataset.admin) {
        const t = el("a", "button small", "tags");
        t.href = "/d/" + encodeURIComponent(device) + "/tags?port=" + ref;
        open.append(" ", t);
      }
    }
    tr.append(open);
    return tr;
  }

  function draw(ports) {
    drawTagSection(ports);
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
