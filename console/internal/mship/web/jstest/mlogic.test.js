// SPDX-License-Identifier: GPL-2.0-only
// Tests of mothership's page logic (static/mlogic.js): pure helpers, no DOM.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const M = require("../static/mlogic.js");
const { storage } = require("./dom.js");

test("mlogic: portLabel is Device – Port name (N), port N without a name", () => {
  assert.equal(M.portLabel("slc16", "core-sw1", 1), "slc16 – core-sw1 (1)");
  assert.equal(M.portLabel("slc16", "", 3), "slc16 – port 3 (3)");
  assert.equal(M.portLabel("slc16", undefined, 3), "slc16 – port 3 (3)");
});

// A defined system is called NET-A to NET-P (101 to 116), as on the unit's page: the table
// is the unit's logic.js portLabel's, case for case; a serial port keeps its number.
test("mlogic: portNumberLabel: the sixteen systems' labels, as the unit's page has them", () => {
  const L = require("../../../webterm/term/logic.js");
  const want = ["NET-A", "NET-B", "NET-C", "NET-D", "NET-E", "NET-F", "NET-G", "NET-H",
    "NET-I", "NET-J", "NET-K", "NET-L", "NET-M", "NET-N", "NET-O", "NET-P"];
  for (let i = 0; i < 16; i++) {
    assert.equal(M.portNumberLabel(101 + i, "system"), want[i]);
    assert.equal(M.portNumberLabel(101 + i), want[i]);
    assert.equal(M.portNumberLabel(101 + i, "system"), L.portLabel(101 + i, "system"));
  }
  for (const [n, kind] of [[1, "serial"], [48, undefined], [100, undefined], [117, "system"], [101, "serial"], ["101", undefined], ["d1:1", undefined], [0, undefined]]) {
    assert.equal(M.portNumberLabel(n, kind), L.portLabel(n, kind), String(n) + " " + kind);
  }
  assert.equal(M.portNumberLabel(3, "serial"), "3");
});

// The same cases as the server's portLabel (TestPortLabelCases reads this file too).
test("mlogic: portLabel agrees with the server's cases", () => {
  require("./portlabels.json").forEach(function (c) {
    assert.equal(M.portLabel(c.unit, c.name, c.n), c.want);
  });
});

test("mlogic: colorOK takes #rrggbb only", () => {
  assert.equal(M.colorOK("#c0392b"), true);
  assert.equal(M.colorOK("#C0392B"), true);
  for (const bad of ["red;x", "red", "#c0392", "#c0392bb", "", null, undefined, 7, "#c0392b;background:url(x)", " #c0392b"]) {
    assert.equal(M.colorOK(bad), false, String(bad));
  }
});

test("mlogic: filterNote says what the answer leaves out", () => {
  assert.equal(M.filterNote(null), "");
  assert.equal(M.filterNote({ matches: [{}], more: false, note: "" }), "");
  assert.equal(M.filterNote({ matches: [], more: false, note: "" }), "Nothing matches.");
  assert.equal(M.filterNote({ matches: [{}], more: true, note: "" }), "More ports match than are shown: narrow the filter.");
  assert.equal(M.filterNote({ matches: [{}], more: false, note: "More units than one search asks: narrow the filter" }),
    "More units than one search asks: narrow the filter.");
  assert.equal(M.filterNote({ matches: [], more: false, note: "More units than one search asks: narrow the filter" }),
    "Nothing matches. More units than one search asks: narrow the filter.");
});

test("mlogic: treeState offers only what the page uses", () => {
  assert.deepEqual(Object.keys(M.treeState(storage(), "root")).sort(), ["isOpen", "set"]);
});

test("mlogic: treeState keeps the open branches in sessionStorage under ms.tree.open", () => {
  const s = storage();
  const t = M.treeState(s, "root");
  assert.equal(t.isOpen("root"), true, "Root starts open");
  assert.equal(t.isOpen("a"), false);
  t.set("a", true);
  t.set("b", true);
  assert.deepEqual(JSON.parse(s.getItem("ms.tree.open")).sort(), ["a", "b", "root"]);
  t.set("b", false);
  t.set("root", false);
  assert.deepEqual(JSON.parse(s.getItem("ms.tree.open")), ["a"]);
  // Read again, as after a reload: what was stored, Root no longer opened by itself.
  const again = M.treeState(s, "root");
  assert.equal(again.isOpen("a"), true);
  assert.equal(again.isOpen("root"), false);
});

test("mlogic: treeState survives a damaged or missing store", () => {
  const bad = storage({ "ms.tree.open": "{not json" });
  assert.equal(M.treeState(bad, "root").isOpen("root"), true);
  const odd = storage({ "ms.tree.open": JSON.stringify(["a", 5, null, { x: 1 }]) });
  const t0 = M.treeState(odd, "root");
  assert.equal(t0.isOpen("a"), true);
  assert.equal(t0.isOpen("5"), false);
  assert.equal(t0.isOpen("root"), false);
  const throwing = { getItem: function () { throw new Error("no"); }, setItem: function () { throw new Error("no"); } };
  const t = M.treeState(throwing, "root");
  t.set("a", true);
  assert.equal(t.isOpen("a"), true);
  assert.equal(M.treeState(null, "root").isOpen("root"), true);
});

test("mlogic: pathText joins the names with ›", () => {
  assert.equal(M.pathText([{ id: "r", name: "Root" }, { id: "d", name: "Datacenters" }, { id: "p", name: "Primary" }]),
    "Root › Datacenters › Primary");
  assert.equal(M.pathText([]), "");
});

test("mlogic: portMark is the dot of a port in the tree", () => {
  assert.deepEqual(M.portMark({ access: "use", alert: false }), { cls: "up", glyph: "●", text: "online" });
  assert.deepEqual(M.portMark({ access: "watch", alert: true }), { cls: "bad", glyph: "●", text: "alert" });
  assert.deepEqual(M.portMark({ access: "", alert: false }), { cls: "off", glyph: "○", text: "offline" });
});

test("mlogic: a window's key is ID:N; parseWinKey takes only a device id and a port 1 to 48", () => {
  assert.equal(M.winKey("d1", 3), "d1:3");
  assert.deepEqual(M.parseWinKey("60a83845a8e6:12"), { device: "60a83845a8e6", port: 12, key: "60a83845a8e6:12" });
  assert.deepEqual(M.parseWinKey("d1:48"), { device: "d1", port: 48, key: "d1:48" });
  for (const bad of ["d1:0", "d1:49", "d1:01", "d1:1x", "d1:", ":1", "d1", "d/1:1", "d1:1:2", "a b:1", "<b>:1", "", null, undefined, 7]) {
    assert.equal(M.parseWinKey(bad), null, String(bad));
  }
});

test("mlogic: windowsKept reads ms.windows as saved, dropping what is not a window", () => {
  const kept = JSON.stringify({ view: "2v", wins: [{ device: "d1", port: 1, label: "slc16 – core-sw1 (1)" },
    { device: "d1", port: 1, label: "twice" }, { device: "d/x", port: 1 }, { device: "d2", port: 49 }, "junk", null,
    { device: "d2", port: 3, label: 7 }], mru: ["d2:3", "zz:1", "d1:1", 5], panes: ["d1:1", "gone:2", null, "d2:3"] });
  assert.deepEqual(M.windowsKept(kept), {
    user: "",
    view: "2v",
    wins: [{ device: "d1", port: 1, key: "d1:1", label: "slc16 – core-sw1 (1)" }, { device: "d2", port: 3, key: "d2:3", label: "" }],
    mru: ["d2:3", "d1:1"],
    panes: ["d1:1", null, null, "d2:3"],
  });
  const empty = { user: "", view: "1", wins: [], mru: [], panes: [] };
  for (const bad of [null, "", "{", "[]", "7", JSON.stringify({ wins: "x" })]) assert.deepEqual(M.windowsKept(bad), empty, String(bad));
  assert.equal(M.windowsKept(JSON.stringify({ view: 4, wins: [] })).view, "4", "a number kept by an older page");
});

// The browser notification (alerts.js): what one summary (GET /api/alerts/summary) gives,
// with notifications on or off and the id notified last ("" for none yet).
const summary = (id, more) => ({ count: 1 + (more || 0), newest: { id: id, device: "d1", port: 2, label: "slc16 – core-sw1 (2)", text: "kernel panic" }, more: more || 0 });

test("alerts: notify once for a new newest id", () => {
  let s = M.alertStep(true, "", summary(7));
  assert.deepEqual(s, { last: "7", note: null }, "the first look after turning on only remembers");
  s = M.alertStep(true, s.last, summary(7));
  assert.deepEqual(s, { last: "7", note: null }, "the same newest again");
  s = M.alertStep(true, s.last, summary(9));
  assert.equal(s.last, "9");
  assert.deepEqual(s.note, { title: "mothership alert", body: "slc16 – core-sw1 (2): kernel panic", tag: "mothership-alert" });
  s = M.alertStep(true, s.last, summary(9));
  assert.equal(s.note, null, "once");
  // An older newest (the newer ones acknowledged) notifies nothing and keeps the last.
  s = M.alertStep(true, "9", summary(4));
  assert.deepEqual(s, { last: "9", note: null });
  // No alert at all.
  assert.deepEqual(M.alertStep(true, "9", { count: 0, newest: null, more: 0 }), { last: "9", note: null });
  // What is not a summary changes nothing.
  assert.deepEqual(M.alertStep(true, "9", null), { last: "9", note: null });
  assert.deepEqual(M.alertStep(true, "9", { newest: { id: "x" } }), { last: "9", note: null });
});

test("alerts: no notify when off", () => {
  assert.deepEqual(M.alertStep(false, "3", summary(9)), { last: "3", note: null });
  assert.deepEqual(M.alertStep(false, "", summary(9, 4)), { last: "", note: null });
});

test("alerts: several → \"and N more\"", () => {
  const s = M.alertStep(true, "3", summary(9, 2));
  assert.equal(s.note.body, "slc16 – core-sw1 (2): kernel panic and 2 more");
  assert.equal(s.note.tag, "mothership-alert");
});

test("alerts: the keys are the user's own", () => {
  assert.deepEqual(M.alertKeys("u1"), { on: "ms.alerts.on.u1", last: "ms.alerts.last.u1" });
  assert.notDeepEqual(M.alertKeys("u1"), M.alertKeys("u2"));
});

test("mlogic: a defined system is port 101 to 116; its window's key is ID:N as a serial port's", () => {
  for (const n of [101, 108, 116]) assert.equal(M.isSystem(n), true, String(n));
  for (const n of [0, 1, 48, 49, 100, 117, "101", null]) assert.equal(M.isSystem(n), false, String(n));
  assert.deepEqual(M.parseWinKey("d1:101"), { device: "d1", port: 101, key: "d1:101" });
  assert.deepEqual(M.parseWinKey("d1:116"), { device: "d1", port: 116, key: "d1:116" });
  for (const bad of ["d1:100", "d1:117", "d1:0101", "d1:999", "d1:49"]) assert.equal(M.parseWinKey(bad), null, bad);
});

test("mlogic: a USB console is named by its id, never by its number", () => {
  const id = "0123456789abcdef0123456789abcdef";
  assert.equal(M.portRef(201, id), "usb-" + id);
  assert.equal(M.portRef(3, undefined), 3);
  assert.equal(M.refOf("3"), 3);
  assert.equal(M.refOf("usb-" + id), "usb-" + id);
  assert.deepEqual(M.parseWinKey("d1:usb-" + id), { device: "d1", port: "usb-" + id, key: "d1:usb-" + id });
  for (const bad of ["d1:201", "d1:usb-", "d1:usb-" + id + "0", "d1:usb-" + id.toUpperCase()]) assert.equal(M.parseWinKey(bad), null, bad);
  assert.equal(M.portNumberLabel(201), "USB-1");
  assert.equal(M.portNumberLabel(216, "usb"), "USB-16");
  assert.ok(M.isUSB("usb-" + id) && !M.isUSB(201));
});
