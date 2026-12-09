// SPDX-License-Identifier: GPL-2.0-only
// Tests of the tab helper (static/ui.js) with a small stand-in for the DOM: nested data-tabs
// must each handle only their own tabs and panes.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");

function node(attrs, kids) {
  const n = { attrs: attrs || {}, kids: kids || [], parent: null, hidden: false, cls: new Set(),
    dataset: {}, listeners: {}, tag: "div" };
  Object.keys(n.attrs).forEach(function (k) { if (k.indexOf("data-") === 0) n.dataset[k.slice(5)] = n.attrs[k]; });
  n.kids.forEach(function (k) { k.parent = n; });
  n.classList = { toggle: function (c, on) { if (on) n.cls.add(c); else n.cls.delete(c); } };
  n.setAttribute = function (k, v) { n.attrs[k] = v; };
  n.addEventListener = function (ev, f) { n.listeners[ev] = f; };
  n.matches = function (sel) {
    if (sel === ".tabbar") return n.cls.has("tabbar");
    if (sel === "[data-tab]") return "tab" in n.dataset;
    if (sel === "[data-pane]") return "pane" in n.dataset;
    if (sel === "[data-tabs]") return "tabs" in n.dataset;
    return false;
  };
  n.all = function () { return n.kids.reduce(function (a, k) { return a.concat([k], k.all()); }, []); };
  n.querySelectorAll = function (sel) { return n.all().filter(function (x) { return x.matches(sel); }); };
  n.querySelector = function (sel) { return n.querySelectorAll(sel)[0] || null; };
  n.closest = function (sel) { for (let x = n; x; x = x.parent) if (x.matches(sel)) return x; return null; };
  return n;
}
function bar(names) {
  const b = node({}, names.map(function (t) { return node({ "data-tab": t }); }));
  b.cls.add("tabbar");
  return b;
}
function tabsOf(names, panes) {
  const r = node({ "data-tabs": "" }, [bar(names)].concat(panes));
  return r;
}
function pane(name, kids) { return node({ "data-pane": name }, kids); }

global.document = { addEventListener: function () { } };
const UI = require("../static/ui.js");

function build() {
  const inner = tabsOf(["a", "b"], [pane("a"), pane("b")]);
  const outer = tabsOf(["net", "crypto"], [pane("net", [inner]), pane("crypto")]);
  return { outer, inner };
}
const shown = function (root, name) { return root.querySelectorAll("[data-pane]").find(function (p) { return p.dataset.pane === name; }); };

test("tabs: choosing an outer tab leaves the inner selection as it was", () => {
  const { outer, inner } = build();
  UI.tabs(inner); UI.tabs(outer);
  inner.showTab("b");
  outer.showTab("crypto");
  assert.equal(outer.kids[1].hidden, true);   // net
  assert.equal(outer.kids[2].hidden, false);  // crypto
  outer.showTab("net");
  assert.equal(shown(inner, "a").hidden, true);
  assert.equal(shown(inner, "b").hidden, false);
});

test("tabs: choosing an inner tab does not hide the outer pane", () => {
  const { outer, inner } = build();
  UI.tabs(inner); UI.tabs(outer);
  inner.showTab("b");
  assert.equal(outer.kids[1].hidden, false);
  assert.equal(shown(inner, "b").hidden, false);
  assert.equal(shown(inner, "a").hidden, true);
});

test("tabs: the order of setup does not matter", () => {
  const { outer, inner } = build();
  UI.tabs(outer); UI.tabs(inner);
  assert.equal(outer.kids[1].hidden, false);
  assert.equal(shown(inner, "a").hidden, false);
});

// console.js needs a real DOM, so this guards its source: a settings tab's loader runs after
// an await, and if it showed its own pane it would show it over whichever tab the admin has
// chosen meanwhile (the tab helper alone shows panes).
test("settings loaders do not show their pane themselves", () => {
  const src = require("fs").readFileSync(require("path").join(__dirname, "../static/console.js"), "utf8");
  const m = /async function loadNet\(\) \{[\s\S]*?\n  \}\n/.exec(src);
  assert.ok(m, "loadNet not found");
  assert.doesNotMatch(m[0], /panel\.hidden\s*=/);
});

// A change of the policy alone is sent to mothership on the live link: the links and the
// terminals through them go on. The note after saving must not say otherwise, or an admin
// may avoid lowering the policy while people work, believing it cuts them off.
test("saving the mothership policy says the links and terminals go on", () => {
  const src = require("fs").readFileSync(require("path").join(__dirname, "../static/console.js"), "utf8");
  const m = /"mship-pol-save"[\s\S]*?show\("mship-note", "([^"]+)"\)/.exec(src);
  assert.ok(m, "the note after saving the policy not found");
  assert.doesNotMatch(m[1], /made again/);
  assert.match(m[1], /go on/);
});
