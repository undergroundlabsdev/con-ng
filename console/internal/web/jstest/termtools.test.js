// SPDX-License-Identifier: GPL-2.0-only
// Tests of the terminals' tools (webterm's termtools.js): what attach hangs on the window
// is taken off again by detach, so that a closed terminal (the unit's closePort,
// mothership's ✕) leaves nothing behind.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const src = fs.readFileSync(path.join(__dirname, "../../webterm/term/termtools.js"), "utf8");

function node() {
  return { classList: { toggle() {}, remove() {} }, style: {}, setAttribute() {}, addEventListener() {}, focus() {}, select() {},
    parentNode: { insertBefore() {} } };
}

function setup() {
  const listeners = {};
  const store = {};
  let themed = 0;
  const win = {
    addEventListener(type, f) { (listeners[type] = listeners[type] || []).push(f); },
    removeEventListener(type, f) { listeners[type] = (listeners[type] || []).filter(function (g) { return g !== f; }); },
    dispatch(type, ev) { (listeners[type] || []).slice().forEach(function (f) { f(ev || {}); }); },
  };
  const ctx = {
    window: win,
    document: { createElement: node },
    localStorage: { getItem(k) { return store[k] || null; }, setItem(k, v) { store[k] = v; }, removeItem(k) { delete store[k]; } },
    SLC: { termTheme() { themed++; return { theme: { background: "#000" } }; } },
    SLCKeys: { button: node },
    setTimeout, clearTimeout,
  };
  vm.runInNewContext(src, ctx);
  const term = { options: {}, onSelectionChange() {} };
  const tools = ctx.SLCTerm.attach({ term, host: node(), n: "d1:1", fit: { fit() {} }, button: node(), label() { return ""; }, done() {} });
  return { listeners, win, tools, themed: function () { return themed; } };
}

test("termtools: detach takes off the window's listeners attach added", () => {
  const t = setup();
  const count = function () { return Object.keys(t.listeners).reduce(function (n, k) { return n + t.listeners[k].length; }, 0); };
  assert.ok(count() >= 3, "attach adds the theme, copy-select and storage listeners");
  const before = t.themed();
  t.win.dispatch("slc-termtheme");
  assert.equal(t.themed(), before + 1);
  assert.equal(typeof t.tools.detach, "function");
  t.tools.detach();
  assert.equal(count(), 0);
  t.win.dispatch("slc-termtheme");
  assert.equal(t.themed(), before + 1, "a detached terminal is coloured again");
  t.tools.detach(); // twice is harmless
});
