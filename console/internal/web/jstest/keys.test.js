// SPDX-License-Identifier: GPL-2.0-only
// Tests of pasting into a terminal (webterm's keys.js, on the unit's pages and mothership's): what
// is pasted goes in as copied and unasked, xterm.js doing it; a line at a time only for whoever
// switched that on in the Keys menu, remembered in the browser.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Document, event, storage } = require("../../mship/web/jstest/dom.js");

const src = fs.readFileSync(path.join(__dirname, "../../webterm/term/keys.js"), "utf8");

// page runs keys.js on a page with one terminal and its Keys button; p.slow is what was pasted slowly.
function page(kept) {
  const document = new Document(), p = { document, slow: [], store: kept || storage() };
  const asked = function () { throw new Error("the page asked a question"); };
  const ctx = { document, window: { innerWidth: 1000, innerHeight: 800 }, localStorage: p.store, confirm: asked, alert: asked, prompt: asked,
    SLC: require("../../webterm/term/logic.js"), setTimeout, clearTimeout };
  vm.runInNewContext(src + "\nglobalThis.K = SLCKeys;", ctx);
  p.K = ctx.K;
  p.host = document.createElement("div");
  p.btn = document.createElement("button");
  p.btn.getBoundingClientRect = function () { return { top: 0, bottom: 20, left: 0, right: 100 }; };
  document.body.appendChild(p.host);
  document.body.appendChild(p.btn);
  p.K.onPaste(p.host, function (lines, delay) { p.slow.push({ lines, delay }); });
  p.K.attach(p.btn, { send() {}, brk: null, done() {} });
  // paste says whether the event went on to xterm.js, untouched
  p.paste = function (text) {
    const ev = event("paste");
    let left = true;
    ev.clipboardData = { getData: function () { return text; } };
    ev.preventDefault = ev.stopPropagation = function () { left = false; };
    p.host.dispatchEvent(ev);
    return left;
  };
  p.menu = function () {
    if (!document.querySelector(".keymenu")) p.btn.dispatchEvent(event("click"));
    const inputs = document.querySelector(".keymenu").querySelectorAll("input");
    assert.equal(inputs.length, 2, "the switch and the pause");
    return { on: inputs[0], ms: inputs[1] };
  };
  return p;
}
function turn(p, on) { const m = p.menu(); m.on.checked = on; m.on.dispatchEvent(event("change")); return m; }

const many = "conf t\r\nhostname sw\n\x1b[201~\x03\tend\n\n";

test("paste: any text is left to xterm.js, without a question", () => {
  const p = page();
  for (const text of ["one", "one\n", "a\nb\n", many, "x\n".repeat(500)]) assert.equal(p.paste(text), true, JSON.stringify(text.slice(0, 20)));
  assert.deepEqual(p.slow, []);
  assert.equal(p.menu().on.checked, false, "slow paste is off at first");
});

test("paste: slowly only once switched on, whole, with the pause chosen, and off again", () => {
  const p = page();
  const m = turn(p, true);
  assert.equal(p.paste(many), false);
  m.ms.value = "50";
  m.ms.dispatchEvent(event("input"));
  assert.equal(p.paste("a\nb"), false);
  assert.equal(JSON.stringify(p.slow), JSON.stringify([
    { lines: ["conf t\r", "hostname sw\r", "\x1b[201~\x03\tend\r", "\r"], delay: 300 }, { lines: ["a\r", "b"], delay: 50 }]));
  assert.equal(p.paste("one line\n"), true, "one line has no pause to make: as always");
  turn(p, false);
  assert.equal(p.paste(many), true);
});

test("paste: the switch and the pause are remembered in this browser", () => {
  const p = page(), m = turn(p, true);
  m.ms.value = "120";
  m.ms.dispatchEvent(event("input"));
  const q = page(p.store);
  assert.equal(q.menu().on.checked, true);
  assert.equal(q.menu().ms.value, "120");
  q.paste("a\nb\n");
  assert.equal(q.slow[0].delay, 120);
  for (const [typed, used] of [["", 300], ["5", 20], ["99999", 10000], ["abc", 300]]) {
    const b = q.menu();
    b.ms.value = typed;
    b.ms.dispatchEvent(event("input"));
    q.paste("a\nb\n");
    assert.equal(q.slow.pop().delay, used, "a pause of " + JSON.stringify(typed));
  }
});
