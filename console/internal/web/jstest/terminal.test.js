// SPDX-License-Identifier: GPL-2.0-only
// Tests of the terminal page's script (webterm's terminal.js), run in a small stand-in for
// the browser: xterm.js, the WebSocket, fetch and the timers are fakes.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const src = fs.readFileSync(path.join(__dirname, "../../webterm/term/terminal.js"), "utf8");

function element(id, dataset) {
  return { id, dataset: dataset || {}, textContent: "", className: "", hidden: false, disabled: false, title: "",
    classList: { toggle() {} }, addEventListener() {} };
}

// page runs terminal.js on a page whose #terminal has the data attributes given, and gives
// what it did: the WebSocket, the timers, the requests for the who-list, the elements.
function page(dataset, ports) {
  const els = {};
  ["terminal", "status", "others", "paste", "watch", "view", "break", "keys", "portname"].forEach(function (id) {
    els[id] = element(id, id === "terminal" ? dataset : {});
  });
  const p = { els, fetched: 0, intervals: new Map(), nextTimer: 1, ws: null };
  const ctx = {
    document: { getElementById: function (id) { return els[id] || null; }, addEventListener() {}, body: { classList: { toggle() {} } },
      title: "mothership · unit-1 · port 1 · port 1" },
    window: { addEventListener() {} },
    location: { host: "mothership.example", href: "" },
    TextEncoder,
    Uint8Array,
    ArrayBuffer,
    Number,
    alert() {},
    Terminal: function () { return { loadAddon() {}, open() {}, focus() {}, write() {}, onData() {}, onBinary() {}, attachCustomKeyEventHandler() {} }; },
    FitAddon: { FitAddon: function () { return { fit() {} }; } },
    SLCKeys: { onPaste() {}, attach() {}, slowSend() {} },
    SLCTerm: { attach() { return { find() {} }; } },
    WebSocket: Object.assign(function (url) { p.ws = this; this.url = url; this.readyState = 1; this.close = function () {}; this.send = function () {}; },
      { OPEN: 1 }),
    fetch: async function () {
      p.fetched++;
      return { status: 200, ok: true, json: async function () { return ports; } };
    },
    setInterval: function (f, ms) { const id = p.nextTimer++; p.intervals.set(id, { f, ms }); return id; },
    clearInterval: function (id) { p.intervals.delete(id); },
  };
  ctx.globalThis = ctx;
  vm.runInNewContext(src, ctx);
  p.ctx = ctx;
  p.tick = async function () { for (const t of p.intervals.values()) t.f(); await new Promise(function (r) { setImmediate(r); }); };
  return p;
}

const mshipPage = { ws: "/ws/d/d1/p/1", port: "1", name: "port 1", who: "/api/d/d1/ports", login: "/login", access: "use" };
const twoPorts = [{ n: 1, label: "router", attached: [] }, { n: 2, label: "port 2", attached: [] }];

test("terminal: the who-list stops being asked once the WebSocket has closed", async () => {
  const p = page(Object.assign({}, mshipPage), twoPorts);
  await p.tick();
  const before = p.fetched;
  assert.ok(before >= 1, "the who-list was never asked");
  p.ws.onclose({ reason: "opened in another tab" });
  await p.tick();
  assert.equal(p.fetched, before, "asked again after the close");
  assert.equal(p.intervals.size, 0, "the interval is still set");
  assert.equal(p.els.status.textContent, "disconnected: opened in another tab");
});

// mothership renders the page at once, the port named "port N"; the first answer of the
// who-list gives its label.
test("terminal: the port's label comes from the who-list", async () => {
  const p = page(Object.assign({}, mshipPage), twoPorts);
  await p.tick();
  assert.equal(p.els.portname.textContent, "router");
  assert.equal(p.els.terminal.dataset.name, "router");
  assert.equal(p.ctx.document.title, "mothership · unit-1 · port 1 · router");
});
