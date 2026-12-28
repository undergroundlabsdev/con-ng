// SPDX-License-Identifier: GPL-2.0-only
// Tests of a unit's page (static/device.js): the ports' list, their tags in it, and the section of
// tags for what the list lacks.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Document, h } = require("./dom.js");

const read = function (p) { return fs.readFileSync(path.join(__dirname, p), "utf8"); };

function page(admin) {
  const doc = new Document();
  const tr = function (ref, tag) {
    return h(doc, "tr", { "data-ref": ref }, [h(doc, "td", {}, tag ? [h(doc, "span.tagchip", { title: "x" }, [tag])] : ["none"])]);
  };
  const ports = h(doc, "section#ports", Object.assign({ "data-device": "d1" }, admin ? { "data-admin": "1" } : {}),
    [h(doc, "p.asking"), h(doc, "p.why", { hidden: true }), h(doc, "p.error", { hidden: true })]);
  const kids = [h(doc, "table", {}, [h(doc, "tr"), tr("1", "firewall"), tr("2", ""), tr("20", "old")])];
  if (admin) kids.push(h(doc, "form"));
  const tags = h(doc, "section#porttags", {}, kids);
  doc.body.append(ports, tags);
  const r = { ports, tags, answer: null, next: null };
  const ctx = vm.createContext({ document: doc, encodeURIComponent, location: { assign: function () { } },
    setTimeout: function (f) { r.next = f; },
    fetch: function () { return Promise.resolve(r.answer); } });
  r.run = async function (status, body) {
    r.answer = { status, ok: status === 200, headers: { get: function () { return ""; } }, json: function () { return Promise.resolve(body); } };
    if (r.next) r.next(); else { vm.runInContext(read("../static/mlogic.js"), ctx); vm.runInContext(read("../static/device.js"), ctx); }
    for (let i = 0; i < 5; i++) await new Promise(function (f) { setImmediate(f); });
  };
  r.refs = function () { return tags.querySelectorAll("tr").filter(function (t) { return t.dataset.ref && !t.hidden; }).map(function (t) { return t.dataset.ref; }); };
  r.links = function (word) { return ports.querySelectorAll("a").filter(function (a) { return a.textContent === word; }).map(function (a) { return a.href; }); };
  return r;
}
const P = [{ n: 1, kind: "serial", label: "core", access: "manage" }, { n: 2, kind: "serial", label: "port 2", access: "manage" },
  { n: 201, kind: "usb", id: "ab", label: "adapter", access: "manage" }, { n: 101, kind: "system", label: "fw", access: "use" }];

test("unit's page: every port but a system has the button for its tags, and shows them", async () => {
  const r = page(true);
  await r.run(200, P);
  assert.deepEqual(r.links("tags"), ["/d/d1/tags?port=1", "/d/d1/tags?port=2", "/d/d1/tags?port=usb-ab"]);
  assert.deepEqual(r.ports.querySelectorAll(".tagchip").map(function (c) { return c.textContent; }), ["firewall"]);
  await r.run(200, P);
  assert.equal(r.ports.querySelectorAll(".tagchip").length, 1, "drawn again, the tag is there once");
});

test("unit's page: the section of tags holds what the list lacks, the form only without a list", async () => {
  const r = page(true);
  await r.run(200, P);
  assert.deepEqual(r.refs(), ["20"], "a tagged port that the unit does not have");
  assert.equal(r.tags.querySelector("form").hidden, true);
  assert.equal(r.tags.hidden, false);
  await r.run(200, P.concat([{ n: 20, kind: "serial", access: "manage" }]));
  assert.equal(r.tags.hidden, true, "nothing is left in it");
  await r.run(409, { error: "the unit is offline" });
  assert.equal(r.tags.hidden, false);
  assert.deepEqual(r.refs(), ["1", "2", "20"]);
  assert.equal(r.tags.querySelector("form").hidden, false);
});

test("unit's page: without the right there is no button for tags", async () => {
  const r = page(false);
  await r.run(200, P);
  assert.deepEqual(r.links("tags"), []);
  assert.equal(r.ports.querySelectorAll(".tagchip").length, 1);
});
