// SPDX-License-Identifier: GPL-2.0-only
// What a unit offers: ui.js removes the [data-needs] elements the unit does not offer, and
// logic.js words the status line and the texts for what it has. A small stand-in for the DOM.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");

function node(needs, kids, withoutDoas) {
  const n = { dataset: needs ? { needs } : {}, textContent: "", kids: kids || [], parent: null };
  n.kids.forEach(function (k) { k.parent = n; });
  n.remove = function () { n.parent.kids.splice(n.parent.kids.indexOf(n), 1); n.parent = null; };
  n.all = function () { return n.kids.reduce(function (a, k) { return a.concat([k], k.all()); }, []); };
  if (withoutDoas) { n.dataset.textWithoutDoas = withoutDoas; n.textContent = "root, with doas"; }
  n.querySelectorAll = function (sel) {
    const key = { "[data-needs]": "needs", "[data-text-without-doas]": "textWithoutDoas" }[sel];
    assert.ok(key, "unexpected selector " + sel);
    return n.all().filter(function (x) { return key in x.dataset; });
  };
  return n;
}
const body = { dataset: {} };
global.document = { addEventListener() { }, body };
const UI = require("../static/ui.js");
const L = require("../../webterm/term/logic.js");

function page() {
  const names = ["alerts", "aaa", "network", "mothership", "doas"];
  const marked = names.map(function (x) { return node(x); });
  const plain = node(null);
  const nested = node("network", [node("mothership")]);
  return { root: node(null, marked.concat([plain, nested])), marked, plain, nested };
}
const left = function (p) { return p.root.kids.map(function (k) { return k.dataset.needs || "-"; }); };

test("offers-remove-needs: data-offers empty removes every [data-needs] element", () => {
  body.dataset.offers = "";
  const p = page();
  UI.applyOffers(p.root);
  assert.deepEqual(left(p), ["-"]);
});

test("offers-remove-needs: data-offers=network keeps only the network ones", () => {
  body.dataset.offers = "network";
  const p = page();
  UI.applyOffers(p.root);
  assert.deepEqual(left(p), ["network", "-", "network"]);
  assert.equal(p.nested.kids.length, 0, "network's mothership child goes with its own need");
});

test("no-offers-attribute-keeps-all", () => {
  delete body.dataset.offers;
  assert.equal(UI.offers(), null);
  assert.equal(UI.offered("anything"), true);
  const p = page();
  UI.applyOffers(p.root);
  assert.equal(p.root.kids.length, 7);
});

test("offers: the list is read from the body's attribute, spaces as separators", () => {
  body.dataset.offers = "aaa  bank";
  assert.deepEqual(UI.offers(), ["aaa", "bank"]);
  assert.equal(UI.offered("bank"), true);
  assert.equal(UI.offered("bankx"), false);
});

test("offers-negated: a [data-needs=!name] element stays only where name is not offered", () => {
  const mk = function () {
    const kids = [node("!fips"), node("fips"), node("!network"), node("network"), node(null)];
    return node(null, kids);
  };
  const kept = function (r) { return r.kids.map(function (k) { return k.dataset.needs || "-"; }); };
  body.dataset.offers = "network";
  let r = mk();
  UI.applyOffers(r);
  assert.deepEqual(kept(r), ["!fips", "network", "-"]);
  body.dataset.offers = "";
  r = mk();
  UI.applyOffers(r);
  assert.deepEqual(kept(r), ["!fips", "!network", "-"]);
  delete body.dataset.offers; // a page without the attribute offers all: no "!" wording
  r = mk();
  UI.applyOffers(r);
  assert.deepEqual(kept(r), ["fips", "network", "-"]);
});

const status = { bank: 2, uptime: "3d", temp_c: 41.6, mem_used_pct: 20, logcard: { free_pct: 55 } };
const has = function (list) { return function (n) { return list.indexOf(n) >= 0; }; };

test("status-without-bank: no bank in the line unless offered", () => {
  assert.deepEqual(L.statusParts(status, has(["temperature", "logcard"])), ["up 3d", "42 °C", "mem 20%", "log card 55% free"]);
  assert.deepEqual(L.statusParts(status, has(["bank"])), ["bank 2", "up 3d", "mem 20%"]);
  assert.deepEqual(L.statusParts({ uptime: "1h", mem_used_pct: 5 }, has([])), ["up 1h", "mem 5%"]);
  // An ACM7000 runs from a volume of its flash, or from RAM.
  assert.deepEqual(L.statusParts({ volume: 3, uptime: "1h" }, has(["bank"])), ["volume 3", "up 1h"]);
  assert.deepEqual(L.statusParts({ volume: 0, uptime: "1h" }, has(["bank"])), ["up 1h"]);
  // The power supplies, only when the unit tells them.
  assert.deepEqual(L.statusParts({ uptime: "1h", supplies: { kind: "single", monitored: false, text: "one supply, not monitored" } }, has([])),
    ["one supply, not monitored", "up 1h"]);
  assert.deepEqual(L.statusParts({ uptime: "1h", notes: ["second image", "drive 90% free"] }, has(["notes"])), ["second image", "drive 90% free", "up 1h"]);
  assert.deepEqual(L.statusParts({ uptime: "1h", notes: ["x"] }, has([])), ["up 1h"]);
});

test("status: port logs that are off, or wait for the card's check, are said", () => {
  const st = function (o) { return L.statusParts(Object.assign({ uptime: "1h" }, o), has(["logcard"])); };
  assert.deepEqual(st({ logs: "off" }), ["port logs off", "up 1h"]);
  assert.deepEqual(st({ logs: "checking" }), ["log card being checked", "up 1h"]);
  assert.deepEqual(st({ logs: "on", logcard: { free_pct: 5 } }), ["up 1h", "log card 5% free"]);
  assert.deepEqual(st({}), ["up 1h"]); // the Opengear's service does not say
  assert.deepEqual(L.statusParts({ logs: "off" }, has([])), []);
});

test("texts: no-ports and no-storage follow what is offered", () => {
  assert.equal(L.noPortsText(true, has(["fpga"])), "This unit has no serial ports: the I/O board did not load. See /run/slc-fpga.status on the unit.");
  assert.equal(L.noPortsText(true, has([])), "This unit has no serial ports.");
  assert.equal(L.noPortsText(false, has([])), "You have not been given any ports yet: ask an administrator.");
  assert.equal(L.noStorageText(has(["logcard"])), "This unit has no log storage yet: the logs will be kept on the log card once it is in use.");
  assert.equal(L.noStorageText(has([])), "The unit has no log storage: the logs are not kept.");
});

test("log-drive: an ACM7004-2's words are of a USB drive", () => {
  const drive = has(["logcard", "log-drive"]);
  assert.deepEqual(L.statusParts({ logs: "checking" }, drive), ["log drive being checked"]);
  assert.deepEqual(L.statusParts({ logs: "on", logcard: { free_pct: 5 } }, drive), ["log drive 5% free"]);
  assert.equal(L.noStorageText(drive), "This unit has no log storage yet: the logs will be kept on the log drive once it is in use.");
  assert.match(L.snapshotState({ count: 1, where: "storage", bytes: 1, most: 2 }, drive), /^1 kept on the log drive: /);
});

test("doas-text: the role option's text is today's with doas offered, without the clause otherwise", () => {
  const opt = node(null, [], "root");
  const root = node(null, [opt]);
  body.dataset.offers = "doas aaa";
  UI.applyOffers(root);
  assert.equal(opt.textContent, "root, with doas");
  body.dataset.offers = "aaa";
  UI.applyOffers(root);
  assert.equal(opt.textContent, "root");
  delete body.dataset.offers;
  opt.textContent = "root, with doas";
  UI.applyOffers(root);
  assert.equal(opt.textContent, "root, with doas", "no data-offers: nothing changes");
});

test("offers: the Recovery tab and its pane need recovery-tftp", () => {
  const html = require("fs").readFileSync(require("path").join(__dirname, "../templates/console.html"), "utf8");
  const marks = ['<button data-tab="usb" data-needs="usb-consoles">USB consoles</button><button data-tab="recovery" data-needs="recovery-tftp">Recovery (TFTP)</button>',
    '<div data-pane="recovery" id="recovery" data-needs="recovery-tftp">'];
  marks.forEach(function (m) { assert.ok(html.indexOf(m) >= 0, "not in the template: " + m); });
  [["network", []], ["network recovery-tftp", ["recovery-tftp"]]].forEach(function (c) {
    body.dataset.offers = c[0];
    const root = node(null, [node("recovery-tftp")]);
    UI.applyOffers(root);
    assert.deepEqual(root.kids.map(function (k) { return k.dataset.needs; }), c[1]);
  });
  delete body.dataset.offers;
});
