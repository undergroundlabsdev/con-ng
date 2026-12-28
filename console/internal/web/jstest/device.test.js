// SPDX-License-Identifier: GPL-2.0-only
// Tests of mothership's device page script (internal/mship/web/static/device.js), run in a
// small stand-in for the browser: the page is drawn without the unit's ports, and the
// script asks for them at once.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const src = fs.readFileSync(path.join(__dirname, "../../mship/web/static/device.js"), "utf8");

function p(cls, text) { return { cls, textContent: text || "", hidden: !text }; }

function page(answer) {
  const parts = { "p.asking": p("asking", "Asking the unit for its ports…"), "p.why": p("why"), "p.error": p("error") };
  const appended = [];
  const section = { dataset: { device: "d1" }, classList: { add() {}, remove() {} },
    querySelector: function (sel) { return parts[sel] || null; }, append: function (x) { appended.push(x); } };
  const r = { parts, appended, fetched: [], timers: [] };
  function node(tag) {
    const n = { tag, kids: [], className: "", textContent: "", append: function () { n.kids.push(...arguments); },
      replaceChildren: function () { n.kids = Array.from(arguments); }, querySelector: function () { return n.body || (n.body = node("tbody")); } };
    return n;
  }
  const ctx = {
    document: { getElementById: function (id) { return id === "ports" ? section : null; }, createElement: node },
    location: { assign() {} },
    encodeURIComponent,
    Array,
    fetch: async function (url) { r.fetched.push(url); return answer; },
    setTimeout: function (f, ms) { r.timers.push({ f, ms }); },
    M: require("../../mship/web/static/mlogic.js"), // every mothership page loads it first (layout.html)
  };
  vm.runInNewContext(src, ctx);
  r.settle = function () { return new Promise(function (res) { setImmediate(res); }); };
  return r;
}

const ok = { ok: true, status: 200, headers: { get: function () { return ""; } },
  json: async function () { return [{ n: 1, label: "router", access: "use", attached: [] }]; } };

test("device page: the unit's ports are asked for at once, and the waiting note goes", async () => {
  const r = page(ok);
  await r.settle();
  assert.deepEqual(r.fetched, ["/api/d/d1/ports"], "not asked at once");
  assert.equal(r.parts["p.asking"].hidden, true);
  assert.equal(r.appended.length, 1, "no list drawn");
  assert.ok(r.timers.some(function (t) { return t.ms === 5000; }), "no next look");
});

test("device page: a refusal shows its reason, and the waiting note goes", async () => {
  const r = page({ ok: false, status: 409, headers: { get: function () { return ""; } },
    json: async function () { return { error: "this unit's policy offers no ports to mothership" }; } });
  await r.settle();
  assert.equal(r.parts["p.asking"].hidden, true);
  assert.equal(r.parts["p.why"].textContent, "this unit's policy offers no ports to mothership");
});
