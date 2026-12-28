// SPDX-License-Identifier: GPL-2.0-only
// Tests of mothership's front page script (static/home.js, with static/mlogic.js), run in a
// small stand-in for the browser (dom.js): the page as home.html draws it, a fetch that
// answers from a table, timers that run only when the test moves the clock.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Document, CustomEvent, event, h, storage } = require("./dom.js");

const logic = fs.readFileSync(path.join(__dirname, "../static/mlogic.js"), "utf8");
const home = fs.readFileSync(path.join(__dirname, "../static/home.js"), "utf8");

// --- The answers. ---
const ROOT = {
  id: "root", name: "Root", color: "", path_only: true, admin: false,
  branches: [{ id: "dc", name: "Datacenters", color: "#336699", path_only: false, admin: true, count: "1/2" },
    { id: "lab", name: "Lab", color: "#2e9e5b", path_only: false, admin: false, count: "0/0" }],
  constellations: [], units: [], note: "",
};
const DC = {
  id: "dc", name: "Datacenters", color: "#336699", path_only: false, admin: true, branches: [],
  note: "Rack 4, row B.\nCall ops on 555-0100 <b>first</b>.",
  constellations: [{ id: "c1", name: "Load Balancers", count: "2 ports" }],
  units: [{
    id: "d1", name: "slc16", online: true, since: "", answered: true, ports: [
      { n: 1, name: "core-sw1", label: "slc16 – core-sw1 (1)", state: "idle", alert: false, access: "use",
        tags: [{ name: "firewall", color: "#c0392b", ink: "#ffffff" }], bookmarked: false },
      { n: 3, name: "", label: "slc16 – port 3 (3)", state: "no answer yet", alert: false, access: "",
        tags: [], bookmarked: true },
    ],
  }],
};
const MARKS = [
  { device: "d1", unit: "slc16", port: 1, label: "slc16 – core-sw1 (1)", online: true, state: "idle", alert: false, access: "use",
    tags: [{ name: "firewall", color: "#c0392b", ink: "#ffffff" }, { name: "<b>odd</b>", color: "red;x", ink: "#000000" }] },
  { device: "d2", unit: "rack-b", port: 3, label: "rack-b – port 3 (3)", online: false, state: "offline since 2026-12-06 10:01 UTC",
    alert: false, access: "", tags: [] },
];
const PINNED = [{ id: "c9", name: "Pinned C", color: "#2e86c1", count: "2 ports", bad: false }];

function answer(status, body) {
  return { status: status, ok: status >= 200 && status < 300,
    json: function () { return body === undefined ? Promise.reject(new Error("no body")) : Promise.resolve(JSON.parse(JSON.stringify(body))); } };
}

// page builds the front page as home.html has it and runs the scripts. routes maps a URL
// (with method for anything but GET: "POST /api/bookmarks") to an answer, or to a function
// of the request giving one.
function page(routes, opts) {
  opts = opts || {};
  const doc = new Document();
  const btn = h(doc, "a#branchesbtn.treebtn", { href: "/?tree=", "aria-expanded": "false", "aria-controls": "tree" }, ["🌳 Branches ▾"]);
  const header = h(doc, "header", {}, [btn]);
  const nav = h(doc, "nav#tree.tree", { "data-root": "root", "data-root-name": "Root",
    "data-show": opts.show ? "1" : "", "data-open": opts.open || "" }, [
    h(doc, "input#treeq", { type: "search" }),
    h(doc, "p#treenote", { hidden: true }),
    h(doc, "p#treemsg", { hidden: true }),
    h(doc, "ul#treelist", { role: "tree" }),
  ]);
  const marks = h(doc, "div#marks.marks");
  const pinned = h(doc, "div#pinnedc.pinnedc", {}, [h(doc, "a.mtile.constellation", { href: "/c/c9" }, [h(doc, "span.name", {}, ["Pinned C"])])]);
  const strip = h(doc, "section#strip.mstrip", {}, [h(doc, "div.row", {}, [marks, pinned])]);
  const main = h(doc, "main", {}, [strip]);
  doc.body.append(header, h(doc, "div.treewrap", {}, [nav]), main);

  const r = { doc, btn, nav, strip, marks, main, fetched: [], assigned: [], now: 0, timers: [], seq: 0 };
  r.store = opts.store || storage();
  function fetch(url, init) {
    const method = (init && init.method) || "GET";
    r.fetched.push({ url, method, init });
    let a = routes[method === "GET" ? url : method + " " + url];
    if (typeof a === "function") a = a({ url, method, init });
    if (!a) a = answer(404, { error: "no such page in the test" });
    return Promise.resolve(a);
  }
  function setTimer(f, ms, every) { const t = { id: ++r.seq, f, at: r.now + ms, every: every ? ms : 0 }; r.timers.push(t); return t.id; }
  function clearTimer(id) { r.timers = r.timers.filter(function (t) { return t.id !== id; }); }
  r.ctx = vm.createContext({
    document: doc, fetch, sessionStorage: r.store, CustomEvent,
    location: { assign: function (u) { r.assigned.push(u); } },
    setTimeout: function (f, ms) { return setTimer(f, ms, false); },
    setInterval: function (f, ms) { return setTimer(f, ms, true); },
    clearTimeout: clearTimer, clearInterval: clearTimer,
  });
  vm.runInContext(logic, r.ctx);
  vm.runInContext(home, r.ctx);
  r.Home = r.ctx.Home;
  r.settle = async function () { for (let i = 0; i < 10; i++) await new Promise(function (res) { setImmediate(res); }); };
  // tick moves the clock on by ms, running the timers due on the way, then lets fetches answer.
  r.tick = async function (ms) {
    const end = r.now + ms;
    for (;;) {
      const due = r.timers.filter(function (t) { return t.at <= end; }).sort(function (a, b) { return a.at - b.at || a.id - b.id; })[0];
      if (!due) break;
      r.now = due.at;
      if (due.every) due.at += due.every; else clearTimer(due.id);
      due.f();
      await r.settle();
    }
    r.now = end;
    await r.settle();
  };
  r.gets = function (url) { return r.fetched.filter(function (f) { return f.method === "GET" && f.url === url; }).length; };
  r.key = function (target, key) { const ev = event("keydown", { key }); target.dispatchEvent(ev); return ev; };
  r.down = function (target) { const ev = event("mousedown"); target.dispatchEvent(ev); return ev; };
  r.click = function (target, props) { const ev = event("click", props); target.dispatchEvent(ev); return ev; };
  r.item = function (key) { return doc.querySelectorAll("li").find(function (li) { return li.dataset.key === key; }) || null; };
  r.isOpen = function () { return nav.classList.contains("open"); };
  return r;
}

const treeRoutes = function (extra) {
  return Object.assign({ "/api/tree/root": answer(200, ROOT), "/api/tree/dc": answer(200, DC), "/api/bookmarks": answer(200, MARKS),
    "/api/pinned": answer(200, PINNED) }, extra || {});
};

// tiles are the strip's tiles, in order: the class and the text of each.
function tiles(r) {
  return r.strip.querySelectorAll(".mtile").map(function (a) { return a; });
}

test("home: the strip draws bookmarks (label, tag chips, state), then the pinned constellations", async () => {
  const r = page(treeRoutes());
  r.Home.refreshStrip();
  await r.settle();
  const t = tiles(r);
  assert.equal(t.length, 3);
  assert.ok(t[0].classList.contains("port") && t[1].classList.contains("port"), "bookmarks first");
  assert.ok(t[2].classList.contains("constellation"), "then the pinned constellation");
  assert.equal(t[0].querySelector(".name").textContent, "slc16 – core-sw1 (1)");
  assert.equal(t[0].querySelector(".state").textContent, "idle", "the port's state, as its unit answered");
  assert.equal(t[0].tagName, "A");
  assert.equal(t[0].getAttribute("href"), "/d/d1/p/1");
  const chips = t[0].querySelectorAll(".tagchip");
  assert.equal(chips.length, 2);
  assert.equal(chips[0].textContent, "firewall");
  assert.equal(chips[0].style.background, "#c0392b");
  assert.equal(chips[0].style.color, "#ffffff");
  // A name is text; a colour that is not #rrggbb is not put in.
  assert.equal(chips[1].textContent, "<b>odd</b>");
  assert.equal(chips[1].style.background, undefined);
  assert.equal(t[1].querySelectorAll(".tagchip").length, 0);
});

test("home: an offline bookmark shows offline, and cannot be opened", async () => {
  const r = page(treeRoutes());
  r.Home.refreshStrip();
  await r.settle();
  const off = tiles(r)[1];
  assert.equal(off.querySelector(".state").textContent, "offline since 2026-12-06 10:01 UTC");
  assert.ok(off.classList.contains("down") && off.classList.contains("closed"));
  assert.ok(!off.classList.contains("up"));
  assert.equal(off.tagName, "DIV", "a port with no access is not a link");
  assert.equal(off.getAttribute("href"), null);
  assert.ok(tiles(r)[0].classList.contains("up"));
  assert.ok(!tiles(r)[0].classList.contains("closed"));
});

test("home: a bookmark with an alert is marked", async () => {
  const marks = JSON.parse(JSON.stringify(MARKS));
  marks[0].alert = true;
  const r = page(treeRoutes({ "/api/bookmarks": answer(200, marks) }));
  r.Home.refreshStrip();
  await r.settle();
  assert.ok(tiles(r)[0].classList.contains("bad"));
  assert.ok(!tiles(r)[1].classList.contains("bad"));
});

test("home: the pinned constellations are drawn again with the strip", async () => {
  let pinned = PINNED;
  const r = page(treeRoutes({ "/api/pinned": function () { return answer(200, pinned); } }));
  await r.settle();
  let c = r.doc.getElementById("pinnedc").querySelectorAll(".mtile");
  assert.equal(c.length, 1);
  assert.equal(c[0].getAttribute("href"), "/c/c9");
  assert.equal(c[0].querySelector(".count").textContent, "2 ports");
  assert.equal(c[0].style.getPropertyValue("--c"), "#2e86c1");
  pinned = [{ id: "c9", name: "Pinned C", color: "red;x", count: "2 ports, 1 offline", bad: true },
    { id: "c10", name: "<i>New</i>", color: "#000000", count: "no tags", bad: false }];
  await r.tick(10000);
  c = r.doc.getElementById("pinnedc").querySelectorAll(".mtile");
  assert.equal(c.length, 2);
  assert.ok(c[0].classList.contains("bad"));
  assert.equal(c[0].querySelector(".count").textContent, "2 ports, 1 offline");
  assert.equal(c[0].style.getPropertyValue("--c"), "", "a colour that is not #rrggbb");
  assert.equal(c[1].querySelector(".name").textContent, "<i>New</i>");
  assert.equal(r.gets("/api/pinned"), 2);
});

test("home: no bookmarks gives a hint, the pinned constellations stay", async () => {
  const r = page(treeRoutes({ "/api/bookmarks": answer(200, []) }));
  r.Home.refreshStrip();
  await r.settle();
  assert.equal(r.marks.querySelectorAll(".mtile").length, 0);
  assert.match(r.marks.textContent, /☆/);
  assert.equal(tiles(r).length, 1);
});

test("home: the strip asks /api/bookmarks at once, then every 10 s; a failed poll marks it stale", async () => {
  let fail = false;
  const r = page(treeRoutes({ "/api/bookmarks": function () { return fail ? answer(500, { error: "x" }) : answer(200, MARKS); } }));
  await r.settle();
  assert.equal(r.gets("/api/bookmarks"), 1, "not asked at once (the page's tiles have no answer yet)");
  assert.equal(r.gets("/api/pinned"), 1);
  await r.tick(9999);
  assert.equal(r.gets("/api/bookmarks"), 1);
  await r.tick(1);
  assert.equal(r.gets("/api/bookmarks"), 2);
  fail = true;
  await r.tick(10000);
  assert.equal(r.gets("/api/bookmarks"), 3);
  assert.ok(r.strip.classList.contains("stale"));
  fail = false;
  await r.tick(10000);
  assert.ok(!r.strip.classList.contains("stale"));
  assert.equal(r.gets("/api/tree/root"), 0, "the hidden tree is not asked");
});

test("home: 401 goes to login once", async () => {
  const gone = answer(401, { error: "not logged in" });
  const r = page({ "/api/bookmarks": gone, "/api/tree/root": gone, "/api/tree/dc": gone });
  r.Home.openTree();
  r.Home.refreshStrip();
  await r.settle();
  await r.tick(30000);
  assert.deepEqual(r.assigned.slice(), ["/login"]);
  const n = r.fetched.length;
  await r.tick(60000);
  assert.equal(r.fetched.length, n, "the page goes on polling after the session ended");
});

test("home: the tree opens and closes with the button, Escape and a click outside", async () => {
  // A press outside (mousedown) closes it: a click's own handler may have drawn the tree
  // again by the time the click reaches the document.
  const r = page(treeRoutes());
  assert.equal(r.isOpen(), false);
  const ev = r.click(r.btn);
  assert.equal(ev.defaultPrevented, true, "the button followed its link");
  assert.equal(r.isOpen(), true);
  assert.equal(r.btn.getAttribute("aria-expanded"), "true");
  await r.settle();
  assert.equal(r.gets("/api/tree/root"), 1);
  r.click(r.btn);
  assert.equal(r.isOpen(), false);
  assert.equal(r.btn.getAttribute("aria-expanded"), "false");

  r.click(r.btn);
  await r.settle();
  r.down(r.doc.getElementById("treelist")); // inside: stays
  assert.equal(r.isOpen(), true);
  r.key(r.doc.getElementById("treeq"), "Escape");
  assert.equal(r.isOpen(), false);
  assert.equal(r.doc.activeElement, r.btn, "focus goes back to the button");

  r.click(r.btn);
  await r.settle();
  r.down(r.main); // outside
  assert.equal(r.isOpen(), false);
});

test("home: the tree shows branches, ports and constellations; a branch's ⚙ only when admin", async () => {
  const r = page(treeRoutes(), { store: storage({ "ms.tree.open": JSON.stringify(["root", "dc"]) }) });
  r.Home.openTree();
  await r.settle();
  const root = r.item("b:root"), dc = r.item("b:dc");
  assert.ok(root && dc, "the branches are drawn");
  assert.equal(root.getAttribute("aria-expanded"), "true");
  assert.equal(root.querySelector(".trow").querySelector("a.gear"), null, "⚙ for a branch the person does not administer");
  const gear = dc.querySelector(".trow").querySelector("a.gear");
  assert.ok(gear, "no ⚙ for a branch the person administers");
  assert.equal(gear.getAttribute("href"), "/b/dc/edit");
  const p1 = r.item("p:d1:1"), p3 = r.item("p:d1:3");
  assert.equal(p1.querySelector(".plabel").textContent, "slc16 – core-sw1 (1)");
  assert.equal(p1.querySelector("a.plabel").getAttribute("href"), "/d/d1/p/1");
  assert.equal(p1.querySelector(".tagchip").textContent, "firewall");
  assert.equal(p1.querySelector(".pstate").textContent, "idle");
  // A port that cannot be opened is shown, without a link; its ☆ is there.
  assert.equal(p3.querySelector("a.plabel"), null);
  assert.equal(p3.querySelector(".plabel").textContent, "slc16 – port 3 (3)");
  assert.equal(p3.querySelector("button.star").textContent, "★");
  assert.equal(p1.querySelector("button.star").textContent, "☆");
  const c = r.item("c:c1");
  assert.equal(c.querySelector("a").getAttribute("href"), "/c/c1");
  assert.match(c.textContent, /Load Balancers/);
  assert.match(c.textContent, /2 ports/);
  // The colour of the branch, as checked.
  assert.equal(dc.querySelector(".swatch").style.background, "#336699");
});

test("home: a branch's ⚙ shows before it is opened, from its parent's answer", async () => {
  const r = page(treeRoutes());
  r.Home.openTree();
  await r.settle();
  assert.equal(r.item("b:dc").getAttribute("aria-expanded"), "false");
  assert.equal(r.gets("/api/tree/dc"), 0);
  const gear = r.item("b:dc").querySelector(".trow").querySelector("a.gear");
  assert.ok(gear, "no ⚙ on a closed branch the person administers");
  assert.equal(gear.getAttribute("href"), "/b/dc/edit");
  assert.equal(r.item("b:lab").querySelector("a.gear"), null);
});

test("home: an open branch shows its note as text; none when the answer has none", async () => {
  const r = page(treeRoutes(), { store: storage({ "ms.tree.open": JSON.stringify(["root", "dc"]) }) });
  r.Home.openTree();
  await r.settle();
  const notes = r.doc.getElementById("treelist").querySelectorAll(".bnote");
  assert.equal(notes.length, 1, "Root (path-only, no note) has none, Datacenters one");
  assert.equal(notes[0].textContent, "Rack 4, row B.\nCall ops on 555-0100 <b>first</b>.");
  assert.equal(notes[0].closest("li.tbranch"), r.item("b:dc"));
  assert.equal(notes[0].getAttribute("role"), "none");
});

test("home: a branch opens and closes on a click, kept in ms.tree.open", async () => {
  const r = page(treeRoutes());
  r.Home.openTree();
  await r.settle();
  assert.equal(r.item("p:d1:1"), null);
  r.click(r.item("b:dc").querySelector(".twisty"));
  await r.settle();
  assert.equal(r.gets("/api/tree/dc"), 1);
  assert.ok(r.item("p:d1:1"));
  assert.deepEqual(JSON.parse(r.store.getItem("ms.tree.open")).sort(), ["dc", "root"]);
  r.click(r.item("b:dc").querySelector(".twisty"));
  assert.equal(r.item("p:d1:1"), null);
  assert.deepEqual(JSON.parse(r.store.getItem("ms.tree.open")), ["root"]);
});

test("home: the tree polls its open branches every 10 s while it is shown, and only then", async () => {
  const r = page(treeRoutes(), { store: storage({ "ms.tree.open": JSON.stringify(["root", "dc"]) }) });
  r.Home.openTree();
  await r.settle();
  assert.equal(r.gets("/api/tree/root"), 1);
  assert.equal(r.gets("/api/tree/dc"), 1);
  await r.tick(10000);
  assert.equal(r.gets("/api/tree/root"), 2);
  assert.equal(r.gets("/api/tree/dc"), 2);
  r.Home.closeTree();
  await r.tick(30000);
  assert.equal(r.gets("/api/tree/root"), 2);
  assert.equal(r.gets("/api/tree/dc"), 2);
  // An open branch under a closed one is not on screen: not asked.
  const s = page(treeRoutes(), { store: storage({ "ms.tree.open": JSON.stringify(["dc"]) }) });
  s.Home.openTree();
  await s.settle();
  await s.tick(10000);
  assert.equal(s.gets("/api/tree/dc"), 0);
});

test("home: openTree(id) opens the tree at that branch; so does the page given ?tree=ID", async () => {
  const r = page(treeRoutes());
  r.Home.openTree("root");
  await r.settle();
  r.Home.closeTree();
  r.Home.openTree("dc"); // its parent is known now
  await r.settle();
  assert.equal(r.isOpen(), true);
  assert.ok(r.item("p:d1:1"));
  assert.equal(r.doc.activeElement, r.item("b:dc"));

  const s = page(treeRoutes(), { show: true, open: "root dc" });
  await s.settle();
  assert.equal(s.isOpen(), true);
  assert.ok(s.item("p:d1:1"), "the branch given is open");
});

test("home: the filter debounces 300 ms and shows the answer's note", async () => {
  const found = { matches: [{ path: [{ id: "root", name: "Root" }, { id: "dc", name: "Datacenters" }], unit: { id: "d1", name: "slc16" },
    port: DC.units[0].ports[0] }], more: false, note: "More units than one search asks: narrow the filter" };
  const r = page(treeRoutes({ "/api/tree?q=core": answer(200, found), "/api/tree?q=zz": answer(200, { matches: [], more: false, note: "" }) }));
  r.Home.openTree();
  await r.settle();
  const q = r.doc.getElementById("treeq");
  for (const v of ["c", "co", "cor", "core"]) {
    q.value = v;
    q.dispatchEvent(event("input"));
    await r.tick(100);
  }
  await r.tick(199);
  assert.equal(r.fetched.filter(function (f) { return f.url.indexOf("/api/tree?") === 0; }).length, 0, "asked before 300 ms of quiet");
  await r.tick(1);
  assert.deepEqual(r.fetched.filter(function (f) { return f.url.indexOf("/api/tree?") === 0; }).map(function (f) { return f.url; }), ["/api/tree?q=core"]);
  const note = r.doc.getElementById("treenote");
  assert.equal(note.hidden, false);
  assert.equal(note.textContent, "More units than one search asks: narrow the filter.");
  const list = r.doc.getElementById("treelist");
  assert.match(list.textContent, /Root › Datacenters/);
  assert.ok(r.item("p:d1:1"));
  assert.equal(r.item("b:root"), null, "the tree itself is not drawn while filtering");

  q.value = "zz";
  q.dispatchEvent(event("input"));
  await r.tick(300);
  assert.equal(note.textContent, "Nothing matches.");
  // Emptied: the tree again, the note gone.
  q.value = " ";
  q.dispatchEvent(event("input"));
  await r.tick(300);
  assert.ok(r.item("b:root"));
  assert.equal(note.hidden, true);
  assert.equal(r.fetched.filter(function (f) { return f.url === "/api/tree?q="; }).length, 0, "a blank filter is not asked");
});

test("home: a port row's ☆ posts to /api/bookmarks, then the strip is drawn again", async () => {
  let posted = null;
  const r = page(treeRoutes({ "POST /api/bookmarks": function (req) { posted = req.init; return answer(204); } }),
    { store: storage({ "ms.tree.open": JSON.stringify(["root", "dc"]) }) });
  r.Home.openTree();
  await r.settle();
  const before = r.gets("/api/bookmarks");
  r.click(r.item("p:d1:1").querySelector("button.star"));
  await r.settle();
  assert.ok(posted, "nothing posted");
  assert.deepEqual(JSON.parse(posted.body), { device: "d1", port: 1, on: true });
  assert.equal(posted.credentials, "same-origin");
  assert.equal(posted.headers["Content-Type"], "application/json");
  assert.equal(r.item("p:d1:1").querySelector("button.star").textContent, "★");
  assert.equal(r.gets("/api/bookmarks"), before + 1, "the strip was not drawn again");
  assert.equal(r.isOpen(), true, "the tree closed");
  // Off again, on the port that cannot be opened.
  r.click(r.item("p:d1:3").querySelector("button.star"));
  await r.settle();
  assert.deepEqual(JSON.parse(posted.body), { device: "d1", port: 3, on: false });
  assert.equal(r.item("p:d1:3").querySelector("button.star").textContent, "☆");
});

test("home: a refused bookmark says why", async () => {
  const r = page(treeRoutes({ "POST /api/bookmarks": answer(400, { error: "You have 256 bookmarks, the most there may be." }) }),
    { store: storage({ "ms.tree.open": JSON.stringify(["root", "dc"]) }) });
  r.Home.openTree();
  await r.settle();
  r.click(r.item("p:d1:1").querySelector("button.star"));
  await r.settle();
  const msg = r.doc.getElementById("treemsg");
  assert.equal(msg.hidden, false);
  assert.equal(msg.textContent, "You have 256 bookmarks, the most there may be.");
  assert.equal(r.item("p:d1:1").querySelector("button.star").textContent, "☆");
});

test("home: clicking a port fires ms:open (with its label); with nobody listening, its link is followed", async () => {
  const r = page(treeRoutes(), { store: storage({ "ms.tree.open": JSON.stringify(["root", "dc"]) }) });
  const got = [];
  const listener = function (ev) { got.push(JSON.parse(JSON.stringify(ev.detail))); ev.preventDefault(); };
  r.doc.addEventListener("ms:open", listener);
  r.Home.openTree();
  await r.settle();
  const ev = r.click(r.item("p:d1:1").querySelector("a.plabel"));
  assert.equal(ev.defaultPrevented, true);
  assert.deepEqual(got, [{ device: "d1", port: 1, label: "slc16 – core-sw1 (1)" }]);
  assert.equal(r.isOpen(), false, "the tree stays over the window");
  assert.deepEqual(r.assigned.slice(), []);
  // A port that cannot be opened fires nothing.
  r.Home.openTree();
  await r.settle();
  r.click(r.item("p:d1:3").querySelector(".plabel"));
  assert.equal(got.length, 1);
  // A bookmark in the strip; one that cannot be opened fires nothing.
  r.Home.refreshStrip();
  await r.settle();
  r.click(tiles(r)[0].querySelector(".name"));
  assert.deepEqual(got[1], { device: "d1", port: 1, label: "slc16 – core-sw1 (1)" });
  r.click(tiles(r)[1].querySelector(".name"));
  assert.equal(got.length, 2);
  // A click with a modifier is the browser's (a new tab).
  const mod = r.click(tiles(r)[0], { ctrlKey: true });
  assert.equal(mod.defaultPrevented, false);
  assert.equal(got.length, 2);

  r.doc.removeEventListener("ms:open", listener);
  r.click(tiles(r)[0]);
  assert.deepEqual(r.assigned.slice(), ["/d/d1/p/1"]);
});

test("home: arrow keys and Enter move through the tree and open it", async () => {
  const r = page(treeRoutes());
  const got = [];
  r.doc.addEventListener("ms:open", function (ev) { got.push(ev.detail.port); ev.preventDefault(); });
  r.Home.openTree();
  await r.settle();
  r.key(r.doc.getElementById("treeq"), "ArrowDown");
  assert.equal(r.doc.activeElement, r.item("b:root"));
  r.key(r.doc.activeElement, "ArrowDown");
  assert.equal(r.doc.activeElement, r.item("b:dc"));
  r.key(r.doc.activeElement, "ArrowRight"); // opens it
  await r.settle();
  assert.equal(r.item("b:dc").getAttribute("aria-expanded"), "true");
  assert.equal(r.doc.activeElement, r.item("b:dc"));
  r.key(r.doc.activeElement, "ArrowRight"); // into it
  assert.equal(r.doc.activeElement, r.item("p:d1:1"));
  r.key(r.doc.activeElement, "ArrowDown");
  assert.equal(r.doc.activeElement, r.item("p:d1:3"));
  r.key(r.doc.activeElement, "ArrowUp");
  r.key(r.doc.activeElement, "Enter");
  assert.deepEqual(got, [1]);
  r.Home.openTree();
  await r.settle();
  r.item("p:d1:1").focus();
  r.key(r.doc.activeElement, "ArrowLeft"); // to its branch
  assert.equal(r.doc.activeElement, r.item("b:dc"));
  r.key(r.doc.activeElement, "ArrowLeft"); // closes it
  assert.equal(r.item("b:dc").getAttribute("aria-expanded"), "false");
  r.key(r.doc.activeElement, "Enter"); // opens it again
  await r.settle();
  assert.equal(r.item("b:dc").getAttribute("aria-expanded"), "true");
});

test("home: the Branches link is a button on the front page: Enter's click and Space open it", async () => {
  const r = page(treeRoutes());
  assert.equal(r.btn.getAttribute("role"), "button");
  assert.equal(r.btn.getAttribute("aria-expanded"), "false");
  const ev = r.key(r.btn, " ");
  assert.equal(ev.defaultPrevented, true, "the page would scroll");
  assert.equal(r.isOpen(), true);
  r.key(r.btn, " ");
  assert.equal(r.isOpen(), false);
});

test("home: closing the tree drops a pending search; opening it again asks the filter again", async () => {
  const found = { matches: [{ path: [{ id: "root", name: "Root" }], unit: { id: "d1", name: "slc16" }, port: DC.units[0].ports[0] }],
    more: false, note: "" };
  const r = page(treeRoutes({ "/api/tree?q=core": answer(200, found) }));
  const asked = function () { return r.fetched.filter(function (f) { return f.url.indexOf("/api/tree?") === 0; }).length; };
  r.Home.openTree();
  await r.settle();
  const q = r.doc.getElementById("treeq");
  q.value = "co";
  q.dispatchEvent(event("input"));
  r.Home.closeTree();
  await r.tick(1000);
  assert.equal(asked(), 0, "a search went out after the tree closed");

  q.value = "";
  r.Home.openTree();
  q.value = "core";
  q.dispatchEvent(event("input"));
  await r.tick(300);
  assert.equal(asked(), 1);
  r.Home.closeTree();
  await r.tick(60000);
  r.Home.openTree();
  assert.equal(r.item("p:d1:1"), null, "the old answer is shown again");
  await r.settle();
  assert.equal(asked(), 2, "the filter was not asked again");
  assert.ok(r.item("p:d1:1"));
});

test("home: a branch to focus that is not drawn does not take the focus later", async () => {
  // Root kept closed: openTree("dc") cannot draw Datacenters (its parent is not known).
  const r = page(treeRoutes(), { store: storage({ "ms.tree.open": JSON.stringify(["x"]) }) });
  r.Home.openTree("dc");
  await r.settle();
  assert.equal(r.item("b:dc"), null);
  const q = r.doc.getElementById("treeq");
  q.focus();
  r.click(r.item("b:root").querySelector(".twisty")); // Root opens: Datacenters is drawn (and open)
  await r.settle();
  assert.ok(r.item("b:dc"));
  assert.equal(r.doc.activeElement, q, "the focus was taken from the filter box");
  // Filtering drops a pending focus too: here Root's answer, which draws Datacenters, comes
  // after the person started filtering.
  const s = page(treeRoutes({ "/api/tree?q=dc": answer(200, { matches: [], more: false, note: "" }) }));
  s.Home.openTree("dc"); // Root is being asked: Datacenters may yet be drawn
  const sq = s.doc.getElementById("treeq");
  sq.focus();
  sq.value = "dc";
  sq.dispatchEvent(event("input"));
  await s.tick(300);
  sq.value = "";
  sq.dispatchEvent(event("input"));
  await s.tick(300);
  assert.ok(s.item("b:dc"));
  assert.equal(s.doc.activeElement, sq);
});

test("home: the scripts are ES5 and put text in as text", () => {
  for (const [name, src] of [["home.js", home], ["mlogic.js", logic]]) {
    for (const bad of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "=>", "`", "async ", "await "]) {
      assert.ok(src.indexOf(bad) < 0, name + " uses " + bad);
    }
    assert.ok(!/(^|[\s;(])(let|const|class)\s/m.test(src), name + " uses let, const or class");
  }
  assert.ok(logic.trim().endsWith('if (typeof module !== "undefined") module.exports = M;'));
});

test("home: a defined system in the tree opens as a port, with no ☆; b does nothing on it", async () => {
  const dc = JSON.parse(JSON.stringify(DC));
  dc.units[0].ports.push({ n: 101, name: "core-router", label: "slc16 – core-router (101)", state: "connected", alert: false,
    access: "use", tags: [], bookmarked: false, kind: "system" });
  let posted = 0;
  const r = page(treeRoutes({ "/api/tree/dc": answer(200, dc), "POST /api/bookmarks": function () { posted++; return answer(204); } }),
    { store: storage({ "ms.tree.open": JSON.stringify(["root", "dc"]) }) });
  const got = [];
  r.doc.addEventListener("ms:open", function (ev) { got.push(ev.detail.port); ev.preventDefault(); });
  r.Home.openTree();
  await r.settle();
  const s = r.item("p:d1:101");
  assert.ok(s, "the system is not in the tree");
  assert.equal(s.querySelector("a.plabel").getAttribute("href"), "/d/d1/p/101");
  assert.equal(s.querySelector("button.star"), null, "a ☆ on a system");
  s.focus();
  r.key(r.doc.activeElement, "b");
  await r.settle();
  assert.equal(posted, 0, "a bookmark was asked for a system");
  r.key(r.doc.activeElement, "Enter");
  assert.deepEqual(got, [101]);
});
