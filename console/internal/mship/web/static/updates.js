// SPDX-License-Identifier: GPL-2.0-only
// An update's page: its units' states, asked for again 5 s after each answer until it has ended.
// What units and people have written is put in as text, never as HTML.
"use strict";
(function () {
  const table = document.getElementById("jobunits"), state = document.getElementById("jobstate");
  if (!table || table.dataset.ended) return;
  const stopped = document.querySelector('form[action$="/resume"]') !== null;

  function cell(text, cls) {
    const td = document.createElement("td");
    td.textContent = text || "";
    if (cls) td.className = cls;
    return td;
  }
  function row(u) {
    const tr = document.createElement("tr"), a = document.createElement("a"), name = cell("");
    if (u.bad) tr.className = "bad";
    a.href = "/d/" + encodeURIComponent(u.id);
    a.textContent = u.name;
    name.append(a);
    tr.append(name, cell(u.state), cell(u.text, u.red ? "error" : ""));
    return tr;
  }
  async function ask() {
    let r, j;
    try {
      r = await fetch("/api/updates/" + encodeURIComponent(table.dataset.job), { cache: "no-store", credentials: "same-origin" });
      if (r.status === 401) { location.assign("/login"); return; }
      j = await r.json();
    } catch (e) { j = null; }
    table.classList.toggle("stale", !j || !r.ok);
    if (j && r.ok) {
      state.textContent = j.state;
      table.querySelector("tbody").replaceChildren(...(j.units || []).map(row));
      // Its forms are others now, unless somebody is filling one in.
      if ((j.ended || j.stopped !== stopped) && !document.activeElement.closest("form")) { location.reload(); return; }
    }
    setTimeout(ask, 5000);
  }
  setTimeout(ask, 5000);
})();
