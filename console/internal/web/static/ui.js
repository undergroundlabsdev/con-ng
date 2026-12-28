// SPDX-License-Identifier: GPL-2.0-only
// What the settings panels share: tabs, and list editors (a row per item, with +, -, up and
// down) for what used to be lists with commas. A list editor keeps its value, joined with
// commas, in a hidden input of its name, which the panels' code reads and fills as before;
// SLCUI.refresh(form) redraws the editors after the code fills a form.
"use strict";
var SLCUI = (function () {
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function btn(text, title) {
    var b = el("button", "plain small", text);
    b.type = "button";
    b.title = title;
    b.setAttribute("aria-label", title);
    return b;
  }

  // tabs: in root, buttons [data-tab=X] in a .tabbar show the [data-pane=X] in root and hide
  // the others. Only root's own tabs and panes count: those of a [data-tabs] nested in root
  // (in one of its panes) belong to that one. Returns show(X).
  function tabs(root) {
    function own(e) { return e.closest("[data-tabs]") === root; }
    function all(sel) { return Array.prototype.filter.call(root.querySelectorAll(sel), own); }
    var bar = all(".tabbar")[0];
    function show(name) {
      all("[data-pane]").forEach(function (p) { p.hidden = p.dataset.pane !== name; });
      all("[data-tab]").forEach(function (b) {
        var on = b.dataset.tab === name;
        b.classList.toggle("on", on);
        b.setAttribute("aria-selected", on ? "true" : "false");
      });
      if (root.onTab) root.onTab(name);
    }
    bar.setAttribute("role", "tablist");
    all("[data-tab]").forEach(function (b) {
      b.type = "button";
      b.setAttribute("role", "tab");
      b.addEventListener("click", function () { show(b.dataset.tab); });
    });
    var first = all("[data-tab]")[0];
    if (first) show(first.dataset.tab);
    root.showTab = show;
    return show;
  }

  // list: a .listedit (data-name: the hidden input's name; data-max: the most rows;
  // data-placeholder; data-sep: what joins them, ", " if not said).
  function list(box) {
    var form = box.closest("form");
    var hidden = form ? form.elements.namedItem(box.dataset.name) : null;
    if (!hidden) {
      hidden = el("input");
      hidden.type = "hidden";
      hidden.name = box.dataset.name;
      box.appendChild(hidden);
    }
    var max = Number(box.dataset.max) || 16;
    var rows = el("div", "rows");
    var add = btn("+ add", "Add one");
    box.appendChild(rows);
    box.appendChild(add);
    function items() {
      return Array.prototype.map.call(rows.querySelectorAll("input"), function (i) { return i.value.trim(); })
        .filter(function (x) { return x !== ""; });
    }
    function sync() {
      hidden.value = items().join(", ");
      add.disabled = box.disabled || rows.childElementCount >= max;
      hidden.dispatchEvent(new Event("change", { bubbles: true }));
    }
    function row(value) {
      var r = el("div", "lrow");
      var i = el("input");
      i.value = value;
      i.spellcheck = false;
      i.placeholder = box.dataset.placeholder || "";
      i.addEventListener("input", sync);
      var up = btn("↑", "Earlier"), down = btn("↓", "Later"), del = btn("−", "Remove");
      up.addEventListener("click", function () { if (r.previousSibling) { rows.insertBefore(r, r.previousSibling); sync(); } });
      down.addEventListener("click", function () { if (r.nextSibling) { rows.insertBefore(r.nextSibling, r); sync(); } });
      del.addEventListener("click", function () { r.remove(); sync(); });
      [i, up, down, del].forEach(function (c) { r.appendChild(c); });
      rows.appendChild(r);
      return i;
    }
    add.addEventListener("click", function () {
      if (rows.childElementCount < max) { row("").focus(); sync(); }
    });
    // load: the rows from the hidden input's value.
    box.load = function () {
      rows.textContent = "";
      hidden.value.split(",").map(function (x) { return x.trim(); }).filter(function (x) { return x !== ""; })
        .forEach(function (x) { row(x); });
      add.disabled = box.disabled || rows.childElementCount >= max;
    };
    // enable: on or off (a panel its user may only look at).
    box.enable = function (on) {
      box.disabled = !on;
      box.querySelectorAll("input, button").forEach(function (c) { if (c !== hidden) c.disabled = !on; });
      if (on) add.disabled = rows.childElementCount >= max;
    };
    box.load();
  }

  // refresh redraws the list editors in root from their hidden inputs.
  function refresh(root) {
    root.querySelectorAll(".listedit").forEach(function (b) { if (b.load) b.load(); });
  }

  // What the unit offers: the space-separated list in <body data-offers>, which the server
  // writes. A page without the attribute (the SLC's older pages, other servers') offers all.
  function offers() {
    var b = document.body;
    if (!b || !b.dataset || b.dataset.offers === undefined) return null;
    return b.dataset.offers.split(" ").filter(function (x) { return x !== ""; });
  }
  // offered: whether the unit offers the capability.
  function offered(name) {
    var o = offers();
    return o === null || o.indexOf(name) >= 0;
  }
  // applyOffers removes from root every element whose [data-needs] the unit does not offer
  // ("!name": every element the unit does offer, its wording for a unit without it; "a|b": that
  // offers neither), and
  // words what mentions doas for a unit without it.
  function applyOffers(root) {
    root.querySelectorAll("[data-needs]").forEach(function (e) {
      var n = e.dataset.needs;
      if (n.charAt(0) === "!" ? offered(n.slice(1)) : !n.split("|").some(offered)) e.remove();
    });
    // The text of an element that mentions doas, for a unit without it (an option cannot hold a span).
    root.querySelectorAll("[data-text-without-doas]").forEach(function (e) {
      if (!offered("doas")) e.textContent = e.dataset.textWithoutDoas;
    });
  }

  // look brings a line that has just got a text into view: an error, or a note marked data-seen,
  // is above or below what is shown of a long panel. The same text again moves nothing.
  var seen = typeof WeakMap === "function" ? new WeakMap() : null;
  function look(e) {
    var text = e.hidden ? "" : e.textContent, was = seen.get(e) || "";
    seen.set(e, text);
    if (text && text !== was) e.scrollIntoView({ block: "nearest" });
  }
  function watch(root) {
    if (typeof MutationObserver !== "function" || !seen) return;
    new MutationObserver(function (list) {
      list.forEach(function (m) {
        var e = m.target.closest ? m.target.closest(".error, [data-seen]") : null;
        if (e) look(e);
      });
    }).observe(root, { subtree: true, childList: true, attributes: true, attributeFilter: ["hidden"] });
  }

  // The scripts after this one (console.js) are written for the page as it is left: remove
  // now, while the parsed page is whole and no script has run on it (a deferred script runs
  // when the document is parsed). DOMContentLoaded does it again, for any other order.
  if (document.readyState === "interactive") applyOffers(document);

  document.addEventListener("DOMContentLoaded", function () {
    // Before the tabs below are set up for what is left.
    applyOffers(document);
    document.querySelectorAll(".listedit").forEach(list);
    document.querySelectorAll("[data-tabs]").forEach(tabs);
    document.querySelectorAll(".panel").forEach(watch);
  });
  return { tabs: tabs, list: list, refresh: refresh, offers: offers, offered: offered, applyOffers: applyOffers, look: look };
})();
if (typeof module === "object") module.exports = SLCUI;
