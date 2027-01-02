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

// A terminal with its View menu open: the bytes xterm would get, and the menu's two ticks.
function eolSetup(store) {
  const listeners = {}, made = [];
  function el(tag) {
    const n = { tag, on: {}, kids: [], classList: { toggle() {}, remove() {} }, style: {}, setAttribute() {}, focus() {}, select() {},
      addEventListener(t, f) { n.on[t] = f; }, appendChild(k) { n.kids.push(k); }, append(...k) { n.kids.push(...k); }, parentNode: { insertBefore() {} } };
    made.push(n);
    return n;
  }
  const win = {
    addEventListener(type, f) { (listeners[type] = listeners[type] || []).push(f); },
    removeEventListener(type, f) { listeners[type] = (listeners[type] || []).filter((g) => g !== f); },
    dispatchEvent(ev) { (listeners[ev.type] || []).slice().forEach((f) => f(ev)); },
  };
  const ctx = {
    window: win, Event: class { constructor(type) { this.type = type; } }, Uint8Array,
    document: { createElement: el, createTextNode(t) { return { text: t }; } },
    localStorage: { getItem(k) { return k in store ? store[k] : null; }, setItem(k, v) { store[k] = String(v); }, removeItem(k) { delete store[k]; } },
    SLC: { termTheme() { return { theme: { background: "#000" } }; }, termThemes: [] },
    SLCKeys: { button: el, head: el, popup(b, fill) { fill(el("menu")); } },
    setTimeout, clearTimeout,
  };
  vm.runInNewContext(src, ctx);
  const open = function (n) {
    const got = [], cbs = [];
    const term = { options: { convertEol: false, fontSize: 14 }, onSelectionChange() {},
      write(d, cb) { got.push(typeof d === "string" ? Buffer.from(d) : Buffer.from(d)); cbs.push(cb); } };
    const button = el("button");
    const tools = ctx.SLCTerm.attach({ term, host: el("div"), n, fit: { fit() {} }, button, label() { return ""; }, done() {} });
    const ticks = function () {
      const from = made.length;
      button.on.click({ stopPropagation() {} });
      return made.slice(from).filter((x) => x.type === "checkbox");
    };
    return { term, tools, ticks, cbs, text() { return Buffer.concat(got).toString("latin1"); } };
  };
  return { open, store, win, listeners };
}
const bytes = (s) => new Uint8Array(Buffer.from(s, "latin1"));

test("termtools: without the line end options nothing in the output changes", () => {
  const t = eolSetup({}).open("2");
  t.term.write(bytes("a\r\nb\nc\rd\xff"));
  assert.equal(t.text(), "a\r\nb\nc\rd\xff");
  assert.equal(t.term.options.convertEol, false);
});

test("termtools: implicit CR in every LF, kept for this port only", () => {
  const e = eolSetup({}), t = e.open("2"), other = e.open("3");
  const [lf] = t.ticks();
  assert.equal(lf.checked, false);
  lf.checked = true; lf.on.change();
  assert.equal(t.term.options.convertEol, true);
  assert.equal(other.term.options.convertEol, false, "another port's terminal changed");
  assert.equal(e.open("2").term.options.convertEol, true, "not kept for the next terminal on the port");
  assert.equal(t.ticks()[0].checked, true);
  lf.checked = false; lf.on.change();
  assert.equal(t.term.options.convertEol, false);
  assert.deepEqual(e.store, {}, "a switched off option leaves something behind");
});

test("termtools: implicit LF in every CR, but no empty line where the LF is there", () => {
  const e = eolSetup({}), t = e.open("2");
  const cr = t.ticks()[1];
  cr.checked = true; cr.on.change();
  const cb = function () {};
  t.term.write(bytes("one\rtwo\r\nthree\nfour\r"), cb);
  assert.equal(t.text(), "one\r\ntwo\r\nthree\nfour\r\n");
  assert.equal(t.cbs[0], cb, "write's callback is lost");
  t.term.write(bytes("\nfive")); // the CR's own LF, in the next piece
  assert.equal(t.text(), "one\r\ntwo\r\nthree\nfour\r\nfive");
  t.term.write("x\ry"); // text, as the page's own lines
  assert.ok(t.text().endsWith("fivex\r\ny"));
  t.term.write(bytes("\r")); t.term.write(bytes("")); t.term.write(bytes("\n\nz"));
  assert.ok(t.text().endsWith("y\r\n\nz"), "an empty piece loses the CR before it");
});

test("termtools: the line end options follow a change in another window", () => {
  const e = eolSetup({}), t = e.open("2");
  e.store["slc.lfcr.2"] = "1"; e.store["slc.crlf.2"] = "1";
  e.listeners.storage.forEach((f) => f({ key: "slc.lfcr.2" }));
  assert.equal(t.term.options.convertEol, true);
  t.term.write(bytes("a\rb"));
  assert.equal(t.text(), "a\r\nb");
  t.tools.detach();
  assert.equal(Object.values(e.listeners).reduce((n, l) => n + l.length, 0), 0);
});
