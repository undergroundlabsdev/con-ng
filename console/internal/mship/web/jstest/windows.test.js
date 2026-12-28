// SPDX-License-Identifier: GPL-2.0-only
// Tests of the front page's terminal windows (static/windows.js), with home.js and the
// unit's pane logic (webterm's logic.js) as the page loads them, in the stand-in for the
// browser (dom.js). xterm, the fit addon, termtools.js and keys.js are stand-ins that
// record what they are given; the WebSocket is a fake the test opens and closes.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { Document, CustomEvent, event, h, storage } = require("./dom.js");

const read = function (p) { return fs.readFileSync(path.join(__dirname, p), "utf8"); };
const paneLogic = read("../../../webterm/term/logic.js");
const logic = read("../static/mlogic.js");
const home = read("../static/home.js");
const windows = read("../static/windows.js");

function answer(status, body) {
  return { status: status, ok: status >= 200 && status < 300,
    json: function () { return body === undefined ? Promise.reject(new Error("no body")) : Promise.resolve(JSON.parse(JSON.stringify(body))); } };
}

// portAnswer is GET /api/d/{id}/p/{n}'s answer for a port.
function portAnswer(device, port, more) {
  return Object.assign({ device: device, unit: "slc16", port: port, label: "slc16 – port " + port + " (" + port + ")", online: true,
    state: "idle", alert: false, access: "use", tags: [], bookmarked: false, attached: [] }, more || {});
}
const P1 = portAnswer("d1", 1, { label: "slc16 – core-sw1 (1)", state: "up",
  tags: [{ name: "firewall", color: "#c0392b", ink: "#ffffff" }, { name: "<b>odd</b>", color: "red;x", ink: "#000000" }],
  attached: [{ user: "bob", via: "ssh" }, { user: "oscar", via: "mothership" }] });
const DC = {
  id: "dc", name: "Datacenters", color: "#336699", path_only: false, admin: false, branches: [], note: "", constellations: [],
  units: [{ id: "d1", name: "slc16", online: true, since: "", answered: true, ports: [
    { n: 1, name: "core-sw1", label: "slc16 – core-sw1 (1)", state: "up", alert: false, access: "use", tags: [], bookmarked: false }] }],
};
const ROOT = { id: "root", name: "Root", color: "", path_only: true, admin: false, note: "", constellations: [], units: [],
  branches: [{ id: "dc", name: "Datacenters", color: "#336699", path_only: false, admin: false, count: "1/1" }] };

function routes(extra) {
  return Object.assign({
    "/api/bookmarks": answer(200, []), "/api/pinned": answer(200, []),
    "/api/tree/root": answer(200, ROOT), "/api/tree/dc": answer(200, DC),
    "/api/d/d1/p/1": answer(200, P1), "/api/d/d1/p/2": answer(200, portAnswer("d1", 2)),
    "/api/d/d2/p/3": answer(200, portAnswer("d2", 3, { unit: "rack-b", label: "rack-b – port 3 (3)" })),
    "/api/d/d3/p/2": answer(200, portAnswer("d3", 2, { unit: "lab", label: "lab – port 2 (2)" })),
  }, extra || {});
}

// page builds the front page as home.html has it and runs its scripts. opts: session (what
// sessionStorage holds: the tree's open branches, the windows), search (location.search).
// localStorage is webterm's alone: what asks it for ms.windows is recorded.
function page(table, opts) {
  opts = opts || {};
  let r_logout;
  const doc = new Document();
  const btn = h(doc, "a#branchesbtn.treebtn", { href: "/?tree=" }, ["🌳 Branches ▾"]);
  const nav = h(doc, "nav#tree.tree", { "data-root": "root", "data-root-name": "Root", "data-show": "", "data-open": "" }, [
    h(doc, "input#treeq", { type: "search" }), h(doc, "p#treenote", { hidden: true }), h(doc, "p#treemsg", { hidden: true }),
    h(doc, "ul#treelist", { role: "tree" })]);
  const strip = h(doc, "section#strip.mstrip", {}, [h(doc, "div.row", {}, [h(doc, "div#marks.marks"), h(doc, "div#pinnedc.pinnedc")])]);
  const views = ["1", "2", "2v", "4"].map(function (v) { return h(doc, "button.view", { type: "button", "data-view": v }); });
  const panes = h(doc, "div#panes.panes.view-1", {}, [h(doc, "p#hint.hint", {}, ["Open a port"])]);
  const wins = h(doc, "section#wins.wins", { "data-user": opts.user || "u1" }, [h(doc, "div.bar", {}, [h(doc, "div#tabs.tabs"), h(doc, "div.views", {}, views)]), panes]);
  r_logout = h(doc, "form", { method: "post", action: "/logout" });
  doc.body.append(h(doc, "header", {}, [btn, r_logout]), h(doc, "div.treewrap", {}, [nav]), h(doc, "main", {}, [strip]), wins);

  const r = { doc, panes, strip, fetched: [], assigned: [], replaced: [], sockets: [], terms: [], attached: [], keys: [], timers: [], now: 0, seq: 0 };
  r.logout = r_logout;
  r.session = storage(opts.session || {});
  if (opts.tree) r.session.setItem("ms.tree.open", JSON.stringify(opts.tree));
  r.local = storage();
  r.localWindows = 0;
  const local = {
    getItem: function (k) { if (k === "ms.windows") r.localWindows++; return r.local.getItem(k); },
    setItem: function (k, v) { if (k === "ms.windows") r.localWindows++; r.local.setItem(k, v); },
    removeItem: function (k) { r.local.removeItem(k); },
  };
  r.detached = [];
  r.pastes = [];
  r.pasteSlow = [];
  function fetch(url, init) {
    const method = (init && init.method) || "GET";
    r.fetched.push({ url, method, init });
    let a = table[method === "GET" ? url : method + " " + url];
    if (typeof a === "function") a = a({ url, method, init });
    if (!a) a = answer(404, { error: "no such page in the test" });
    return Promise.resolve(a);
  }
  function setTimer(f, ms, every) { const t = { id: ++r.seq, f, at: r.now + ms, every: every ? ms : 0 }; r.timers.push(t); return t.id; }
  function clearTimer(id) { r.timers = r.timers.filter(function (t) { return t.id !== id; }); }

  class WebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.sent = [];
      this.closed = false;
      r.sockets.push(this);
    }
    send(d) { this.sent.push(d); }
    close() { this.closed = true; this.readyState = 3; }
    // opened and ended are the server's doing.
    opened() { this.readyState = 1; this.onopen({}); }
    ended(reason, code) { this.readyState = 3; this.onclose({ code: code || 1000, reason: reason || "" }); }
  }
  WebSocket.OPEN = 1;
  class Terminal {
    constructor(o) { this.options = o; this.written = []; this.disposed = false; r.terms.push(this); }
    loadAddon() { }
    open(host) { this.host = host; }
    focus() { this.focused = true; }
    write(d) { this.written.push(typeof d === "string" ? d : Buffer.from(d).toString()); }
    dispose() { this.disposed = true; }
    onData(f) { this.data = f; }
    onBinary(f) { this.binary = f; }
    attachCustomKeyEventHandler() { }
  }
  r.ctx = vm.createContext({
    document: doc, fetch, sessionStorage: r.session, localStorage: local, CustomEvent, WebSocket, Terminal, TextEncoder,
    FitAddon: { FitAddon: class { fit() { } } },
    SLCTerm: { attach: function (o) {
      r.attached.push(o);
      return { find: function () { }, detach: function () { r.detached.push(o.n); } };
    } },
    SLCKeys: { attach: function (b, t) { r.keys.push({ button: b, t: t }); }, onPaste: function (host, paste) { r.pasteSlow.push(paste); },
      slowSend: function (lines, delay, send, progress) {
        const p = { lines: lines, send: send, stopped: false, stop: function () { p.stopped = true; progress(0, lines.length, true); } };
        r.pastes.push(p);
        return p;
      } },
    location: { host: "ms.example", search: opts.search || "", assign: function (u) { r.assigned.push(u); } },
    history: { replaceState: function (s, t, u) { r.replaced.push(u); } },
    window: { addEventListener: function () { } },
    requestAnimationFrame: function (f) { f(); },
    alert: function () { }, confirm: function () { return true; },
    setTimeout: function (f, ms) { return setTimer(f, ms, false); },
    setInterval: function (f, ms) { return setTimer(f, ms, true); },
    clearTimeout: clearTimer, clearInterval: clearTimer,
  });
  vm.runInContext(paneLogic, r.ctx);
  if (opts.spy) opts.spy(r.ctx.SLC);
  vm.runInContext(logic, r.ctx);
  vm.runInContext(home, r.ctx);
  vm.runInContext(windows, r.ctx);
  r.Home = r.ctx.Home;
  r.Windows = r.ctx.Windows;
  r.settle = async function () { for (let i = 0; i < 10; i++) await new Promise(function (res) { setImmediate(res); }); };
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
  r.click = function (target, props) { const ev = event("click", props); target.dispatchEvent(ev); return ev; };
  // open fires ms:open as the tree and the strip do.
  r.open = function (device, port, label) {
    const ev = new CustomEvent("ms:open", { detail: { device: device, port: port, label: label }, cancelable: true });
    doc.dispatchEvent(ev);
    return ev;
  };
  // win is a window's pane, by its key.
  r.win = function (key) { return panes.querySelectorAll("section.pane").find(function (p) { return p.dataset.key === key; }) || null; };
  r.shown = function () {
    return panes.querySelectorAll("section.pane").filter(function (p) { return !p.hidden; }).map(function (p) { return p.dataset.key; }).sort();
  };
  r.view = function (v) { return r.click(views.find(function (b) { return b.dataset.view === v; })); };
  r.kept = function () { return JSON.parse(r.session.getItem("ms.windows")); };
  return r;
}

test("windows: open twice is one window (one socket, brought forward)", async () => {
  const r = page(routes(), { tree: ["root", "dc"] });
  const ev = r.open("d1", 1, "slc16 – core-sw1 (1)");
  assert.equal(ev.defaultPrevented, true, "the window takes the click: no terminal page");
  await r.settle();
  assert.equal(r.sockets.length, 1);
  assert.equal(r.sockets[0].url, "wss://ms.example/ws/d/d1/p/1");
  assert.equal(r.Windows.has("d1:1"), true);
  r.open("d2", 3, "rack-b – port 3 (3)");
  await r.settle();
  assert.equal(r.sockets.length, 2);
  assert.deepEqual(r.shown(), ["d2:3"], "one view: the newer window in front");

  // From the tree, the same port again: the window comes forward, no second socket.
  r.Home.openTree();
  await r.settle();
  const li = r.doc.querySelectorAll("li").find(function (x) { return x.dataset.key === "p:d1:1"; });
  const click = r.click(li.querySelector("a.plabel"));
  await r.settle();
  assert.equal(click.defaultPrevented, true);
  assert.equal(r.sockets.length, 2, "a second socket for the same port");
  assert.deepEqual(r.shown(), ["d1:1"]);
  assert.equal(r.panes.querySelectorAll("section.pane").length, 2);
  assert.equal(r.doc.getElementById("tabs").querySelectorAll("button.tab").length, 2);
  r.Windows.open("d1", 1);
  assert.equal(r.sockets.length, 2);
  assert.deepEqual(r.assigned, [], "no page was left");
});

test("windows: close ends the socket", async () => {
  const r = page(routes());
  r.open("d1", 1, "slc16 – core-sw1 (1)");
  r.open("d2", 3, "rack-b – port 3 (3)");
  await r.settle();
  const ws = r.sockets[0];
  ws.opened();
  r.click(r.win("d1:1").querySelector("button.wclose"));
  assert.equal(ws.closed, true, "the socket is open still");
  assert.equal(r.terms[0].disposed, true);
  assert.deepEqual(r.detached, ["d1:1"], "webterm's tools keep their listeners");
  assert.equal(r.win("d1:1"), null);
  assert.equal(r.Windows.has("d1:1"), false);
  assert.deepEqual(r.kept().wins.map(function (w) { return w.device + ":" + w.port; }), ["d2:3"]);
  ws.ended("closed in the browser"); // the browser's own close comes after: nothing to do
  assert.deepEqual(r.shown(), ["d2:3"]);
  r.Windows.close("d2:3");
  assert.equal(r.sockets[1].closed, true);
  assert.equal(r.doc.getElementById("hint").hidden, false, "no window: the hint again");
  assert.deepEqual(r.kept().wins, []);
});

test("windows: the header shows the label, the tag chips and ☆; ☆ sets ★ through /api/bookmarks and the strip is drawn again", async () => {
  let posted = null;
  const r = page(routes({ "POST /api/bookmarks": function (req) { posted = JSON.parse(req.init.body); return answer(204); } }));
  r.open("d1", 1, "slc16 – core-sw1 (1)");
  const w = r.win("d1:1");
  assert.equal(w.querySelector(".plabel").textContent, "slc16 – core-sw1 (1)", "the label at once, as the tree gave it");
  await r.settle();
  const chips = w.querySelectorAll(".tagchip");
  assert.deepEqual(chips.map(function (c) { return c.textContent; }), ["firewall", "<b>odd</b>"]);
  assert.equal(chips[0].style.background, "#c0392b");
  assert.equal(chips[1].style.background, undefined, "a colour that is not #rrggbb stays out");
  assert.equal(w.querySelector(".pwho").textContent, "on: bob (ssh), oscar (mothership)");
  assert.equal(w.querySelector("a.plabel").getAttribute("href"), "/d/d1", "the label leads to the unit's page");
  const gear = w.querySelector("a.gear");
  assert.equal(gear.getAttribute("href"), "/d/d1/p/1/settings", "⚙ leads to the port's settings");
  for (const a of [w.querySelector("a.plabel"), gear]) { // leaving the page would end every terminal
    assert.equal(a.target, "_blank");
    assert.equal(a.rel, "noopener");
  }
  const star = w.querySelector("button.star");
  assert.equal(star.textContent, "☆");
  assert.equal(star.getAttribute("aria-pressed"), "false");
  const before = r.gets("/api/bookmarks");
  r.click(star);
  await r.settle();
  assert.deepEqual(posted, { device: "d1", port: 1, on: true });
  assert.equal(star.textContent, "★");
  assert.equal(star.getAttribute("aria-pressed"), "true");
  assert.equal(r.gets("/api/bookmarks"), before + 1, "the strip was not drawn again");
  // A poll that says so keeps it; one from the tree changes it.
  await r.tick(5000);
  r.doc.dispatchEvent(new CustomEvent("ms:bookmark", { detail: { device: "d1", port: 1, on: false } }));
  assert.equal(star.textContent, "☆");
});

test("windows: a refused bookmark says why in the header", async () => {
  const r = page(routes({ "POST /api/bookmarks": answer(400, { error: "You have 256 bookmarks, the most there may be." }) }));
  r.open("d1", 1, "slc16 – core-sw1 (1)");
  await r.settle();
  const w = r.win("d1:1");
  r.click(w.querySelector("button.star"));
  await r.settle();
  assert.equal(w.querySelector("button.star").textContent, "☆");
  const note = w.querySelector(".pnote");
  assert.equal(note.hidden, false);
  assert.equal(note.textContent, "You have 256 bookmarks, the most there may be.");
});

test("windows: the tree's ☆ shows in an open window", async () => {
  const r = page(routes({ "POST /api/bookmarks": answer(204) }), { tree: ["root", "dc"] });
  r.open("d1", 1, "slc16 – core-sw1 (1)");
  await r.settle();
  r.Home.openTree();
  await r.settle();
  const li = r.doc.querySelectorAll("li").find(function (x) { return x.dataset.key === "p:d1:1"; });
  r.click(li.querySelector("button.star"));
  await r.settle();
  assert.equal(r.win("d1:1").querySelector("button.star").textContent, "★");
  const again = r.doc.querySelectorAll("li").find(function (x) { return x.dataset.key === "p:d1:1"; });
  assert.equal(again.querySelector("button.star").textContent, "★");
});

// sendAll tries every way a window sends: typing, binary, Break, the Keys menu and its
// slow paste.
function sendAll(r, i) {
  r.sockets[i].readyState = 1;
  r.terms[i].data("ls\r");
  r.terms[i].binary("\x01");
  r.click(r.panes.querySelectorAll("button.brk")[i]);
  r.keys[i].t.send("x");
  r.keys[i].t.brk();
  r.pasteSlow[i](["a", "b", "c"], 10);
  r.pastes.forEach(function (p) { p.send("pasted"); });
}

test("windows: a window starts watching: nothing goes out before an answer says use or manage", async () => {
  let n = 0;
  const r = page(routes({ "/api/d/d1/p/1": function () { n++; return n === 1 ? answer(502, { error: "the unit could not be asked" }) : answer(200, P1); } }));
  r.open("d1", 1, "slc16 – core-sw1 (1)");
  const watch = r.win("d1:1").querySelector("button.watch");
  assert.equal(watch.disabled, true, "Watch can be cleared before the answer");
  assert.ok(watch.classList.contains("on"));
  sendAll(r, 0); // before the answer
  assert.deepEqual(r.sockets[0].sent, [], "sent before the answer");
  await r.settle(); // an error answer
  assert.equal(r.win("d1:1").querySelector(".pnote").textContent, "the unit could not be asked");
  sendAll(r, 0);
  assert.deepEqual(r.sockets[0].sent, [], "sent after an error answer");
  await r.tick(5000); // now "use"
  assert.equal(watch.disabled, false);
  assert.equal(watch.classList.contains("on"), false, "still watching after use");
  r.terms[0].data("ls\r");
  assert.equal(Buffer.from(r.sockets[0].sent[0]).toString(), "ls\r");

  // An empty access (the unit offline, say) watches too.
  const e = page(routes({ "/api/d/d1/p/1": answer(200, Object.assign({}, P1, { access: "", state: "the unit is offline" })) }));
  e.open("d1", 1, "slc16 – core-sw1 (1)");
  await e.settle();
  sendAll(e, 0);
  assert.deepEqual(e.sockets[0].sent, []);
  assert.ok(e.win("d1:1").querySelector("button.watch").disabled);
});

test("windows: access raised while open (watch to use) connects again at the new level", async () => {
  let access = "watch";
  const r = page(routes({ "/api/d/d1/p/1": function () { return answer(200, Object.assign({}, P1, { access: access })); } }));
  r.open("d1", 1, "slc16 – core-sw1 (1)");
  await r.settle();
  r.sockets[0].opened();
  await r.tick(5000);
  assert.equal(r.sockets.length, 1, "connected again without a change");
  access = "use";
  await r.tick(5000);
  assert.equal(r.sockets.length, 2, "not connected again");
  assert.equal(r.sockets[0].closed, true);
  const status = r.win("d1:1").querySelector("button.status");
  assert.equal(status.textContent, "reconnecting to type…");
  r.sockets[0].ended("opened in another tab"); // the old one's end says nothing now
  assert.equal(status.textContent, "reconnecting to type…");
  r.sockets[1].opened();
  assert.equal(status.textContent, "live");
  r.terms[0].data("x");
  assert.equal(r.sockets[0].sent.length, 0);
  assert.equal(r.sockets[1].sent.length, 1);
  await r.tick(5000);
  assert.equal(r.sockets.length, 2, "connected again for the same level");
});

test("windows: Esc stops a slow paste", async () => {
  const r = page(routes());
  r.open("d1", 1, "a");
  await r.settle();
  r.pasteSlow[0](["a", "b", "c"], 10);
  assert.equal(r.pastes.length, 1);
  const prog = r.win("d1:1").querySelector("button.pprog");
  assert.equal(prog.hidden, false);
  r.doc.dispatchEvent(event("keydown", { key: "Escape" }));
  assert.equal(r.pastes[0].stopped, true);
  assert.equal(prog.hidden, true);
});

test("windows: who is on shows only when someone else is", async () => {
  const r = page(routes({ "/api/d/d1/p/1": answer(200, Object.assign({}, P1, { attached: [{ user: "oscar", via: "mothership" }] })) }));
  r.open("d1", 1, "a");
  await r.settle();
  assert.equal(r.win("d1:1").querySelector(".pwho").textContent, "");
});

test("windows: watch access hides Break and Keys and sends nothing", async () => {
  const r = page(routes({ "/api/d/d1/p/1": answer(200, Object.assign({}, P1, { access: "watch" })) }));
  r.open("d1", 1, "slc16 – core-sw1 (1)");
  const w = r.win("d1:1");
  assert.equal(w.querySelector("button.brk").hidden, true, "Break before the answer");
  assert.equal(w.querySelector("button.keys").hidden, true, "Keys before the answer");
  await r.settle();
  assert.equal(w.querySelector("button.brk").hidden, true);
  assert.equal(w.querySelector("button.keys").hidden, true);
  const watch = w.querySelector("button.watch");
  assert.equal(watch.disabled, true);
  assert.ok(watch.classList.contains("on"));
  r.sockets[0].opened();
  r.terms[0].data("ls\r");
  assert.deepEqual(r.sockets[0].sent, [], "a watcher sent something");

  const u = page(routes());
  u.open("d1", 1, "slc16 – core-sw1 (1)");
  await u.settle();
  const uw = u.win("d1:1");
  assert.equal(uw.querySelector("button.brk").hidden, false);
  assert.equal(uw.querySelector("button.keys").hidden, false);
  assert.equal(u.keys[0].button, uw.querySelector("button.keys"));
  u.sockets[0].opened();
  u.click(uw.querySelector("button.brk"));
  u.terms[0].data("ls\r");
  assert.equal(u.sockets[0].sent[0], "break");
  assert.equal(Buffer.from(u.sockets[0].sent[1]).toString(), "ls\r");
  // Watch by choice: nothing sent until clicked again.
  u.click(uw.querySelector("button.watch"));
  u.terms[0].data("x");
  assert.equal(u.sockets[0].sent.length, 2);
});

test("windows: the view modes 1/2/2v/4 place the panes with SLC.placePanes", async () => {
  const placed = [];
  const r = page(routes(), { spy: function (SLC) {
    const real = SLC.placePanes;
    SLC.placePanes = function (panes, mru, k, port) { placed.push({ k, port }); return real(panes, mru, k, port); };
  } });
  r.view("2");
  assert.equal(r.panes.className, "panes view-2");
  r.open("d1", 1, "a");
  r.open("d1", 2, "b");
  r.open("d2", 3, "c");
  await r.settle();
  assert.deepEqual(placed.map(function (p) { return p.k + " " + p.port; }), ["2 d1:1", "2 d1:2", "2 d2:3"]);
  assert.deepEqual(r.shown(), ["d1:2", "d2:3"], "the least recently used gives way");
  r.view("4");
  assert.equal(r.panes.className, "panes view-4");
  assert.deepEqual(r.shown(), ["d1:1", "d1:2", "d2:3"]);
  r.view("2v");
  assert.equal(r.panes.className, "panes view-2v");
  assert.equal(r.shown().length, 2);
  r.view("1");
  assert.equal(r.shown().length, 1);
  assert.equal(r.kept().view, "1");
  // The tab brings its window forward.
  const tab = r.doc.getElementById("tabs").querySelectorAll("button.tab").find(function (t) { return t.dataset.key === "d1:1"; });
  r.click(tab);
  assert.deepEqual(r.shown(), ["d1:1"]);
  assert.equal(placed[placed.length - 1].port, "d1:1");
});

test("windows: a closed socket shows its reason in the header; a click connects again", async () => {
  const r = page(routes());
  r.open("d1", 1, "slc16 – core-sw1 (1)");
  await r.settle();
  const w = r.win("d1:1");
  const status = w.querySelector("button.status");
  assert.equal(status.textContent, "connecting…");
  r.sockets[0].opened();
  assert.equal(status.textContent, "live");
  r.sockets[0].ended("the unit ended the terminal");
  assert.equal(status.textContent, "the unit ended the terminal · reconnect");
  assert.ok(status.classList.contains("gone"));
  assert.ok(r.terms[0].written.join("").indexOf("the unit ended the terminal") >= 0);
  r.click(status);
  assert.equal(r.sockets.length, 2);
  assert.equal(status.textContent, "connecting…");
  r.sockets[1].ended("opened in another tab");
  assert.equal(status.textContent, "opened in another tab · reconnect");

  // Refused before it opened (no reason in the close): the port's answer says why.
  const o = page(routes({ "/api/d/d1/p/1": answer(200, Object.assign({}, P1, { access: "", state: "not offered by this unit's version" })) }));
  o.open("d1", 1, "slc16 – core-sw1 (1)");
  await o.settle();
  o.sockets[0].ended("", 1006);
  assert.equal(o.win("d1:1").querySelector("button.status").textContent, "not offered by this unit's version · reconnect");
});

test("windows: SLCTerm keeps the view per (unit, port): n is ID:N", async () => {
  const r = page(routes());
  r.open("d1", 1, "slc16 – core-sw1 (1)");
  await r.settle();
  assert.equal(r.attached[0].n, "d1:1");
  assert.equal(r.attached[0].button, r.win("d1:1").querySelector("button.viewbtn"));
  assert.equal(r.attached[0].label(), "slc16 – core-sw1 (1)");
});

test("windows: open windows are kept in ms.windows and come back; ?open=ID:N opens one", async () => {
  const kept = { user: "u1", view: "2", wins: [{ device: "d1", port: 1, label: "slc16 – core-sw1 (1)" }, { device: "d2", port: 3, label: "rack-b – port 3 (3)" }],
    mru: ["d2:3", "d1:1"], panes: ["d1:1", "d2:3"] };
  const r = page(routes(), { session: { "ms.windows": JSON.stringify(kept) }, search: "?open=d3:2" });
  await r.settle();
  assert.deepEqual(r.sockets.map(function (s) { return s.url; }),
    ["wss://ms.example/ws/d/d1/p/1", "wss://ms.example/ws/d/d2/p/3", "wss://ms.example/ws/d/d3/p/2"]);
  assert.equal(r.panes.className, "panes view-2");
  assert.ok(r.shown().indexOf("d3:2") >= 0, "the ?open= window is in front");
  assert.equal(r.win("d3:2").querySelector(".plabel").textContent, "lab – port 2 (2)", "its label as the answer gives it");
  assert.deepEqual(r.replaced, ["/"], "?open= is taken off the address");
  assert.deepEqual(r.kept().wins.map(function (w) { return w.device + ":" + w.port; }), ["d1:1", "d2:3", "d3:2"]);

  // ?open= of a window kept already: no second one.
  const s = page(routes(), { session: { "ms.windows": JSON.stringify(kept) }, search: "?open=d1:1" });
  await s.settle();
  assert.equal(s.sockets.length, 2);
  assert.equal(r.localWindows + s.localWindows, 0, "ms.windows was asked of localStorage");
  // A new tab (an empty sessionStorage) starts with no windows, whatever another tab kept.
  const n = page(routes());
  n.local.setItem("ms.windows", JSON.stringify(kept));
  await n.settle();
  assert.equal(n.sockets.length, 0);
  // A bad ?open= opens nothing.
  const b = page(routes(), { search: "?open=d1:99" });
  await b.settle();
  assert.equal(b.sockets.length, 0);
});

test("windows: only the windows on screen are asked about, every 5 s", async () => {
  const r = page(routes());
  r.open("d1", 1, "a");
  r.open("d2", 3, "b");
  await r.settle();
  const a = r.gets("/api/d/d1/p/1"), b = r.gets("/api/d/d2/p/3");
  await r.tick(5000);
  assert.equal(r.gets("/api/d/d1/p/1"), a, "a window not on screen was asked");
  assert.equal(r.gets("/api/d/d2/p/3"), b + 1);
});

test("windows: a session that ends goes to /login once, and the sockets close", async () => {
  const r = page(routes({ "/api/d/d1/p/1": answer(401, { error: "not logged in" }), "/api/bookmarks": answer(401, { error: "not logged in" }) }));
  r.open("d1", 1, "a");
  await r.settle();
  await r.tick(20000);
  assert.deepEqual(r.assigned, ["/login"]);
  assert.equal(r.sockets[0].closed, true);
  assert.deepEqual(r.kept().wins.map(function (w) { return w.device + ":" + w.port; }), ["d1:1"], "the windows come back after the login");
  r.sockets[0].ended("logged out");
  assert.deepEqual(r.assigned, ["/login"]);

  // The socket's own "logged out" goes to /login too.
  const s = page(routes());
  s.open("d1", 1, "a");
  await s.settle();
  s.sockets[0].ended("logged out");
  assert.deepEqual(s.assigned, ["/login"]);
});

test("windows: the script is ES5 and puts text in as text", () => {
  for (const bad of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "=>", "`", "async ", "await "]) {
    assert.ok(windows.indexOf(bad) < 0, "windows.js uses " + bad);
  }
  assert.ok(!/(^|[\s;(])(let|const|class)\s/m.test(windows), "windows.js uses let, const or class");
});

test("windows: a kept window whose port is no longer seen says so and sends nothing", async () => {
  const kept = { user: "u1", view: "1", wins: [{ device: "d9", port: 1, label: "old – core (1)" }], mru: ["d9:1"], panes: ["d9:1"] };
  const r = page(routes({ "/api/d/d9/p/1": answer(404, { error: "no such port" }) }), { session: { "ms.windows": JSON.stringify(kept) } });
  await r.settle();
  assert.equal(r.sockets.length, 1);
  r.sockets[0].ended("", 1006); // refused: no reason
  const w = r.win("d9:1");
  assert.equal(w.querySelector(".pnote").textContent, "no such port");
  assert.equal(w.querySelector(".pnote").hidden, false);
  assert.equal(w.querySelector("button.status").textContent, "disconnected · reconnect");
  sendAll(r, 0);
  assert.deepEqual(r.sockets[0].sent, []);
});

test("windows: another person's kept windows are dropped, and their labels never reach the page", async () => {
  const kept = { user: "u2", view: "1", wins: [{ device: "d1", port: 1, label: "secret-unit – console (3)" }], mru: ["d1:1"], panes: ["d1:1"] };
  const r = page(routes(), { session: { "ms.windows": JSON.stringify(kept) } });
  await r.settle();
  assert.equal(r.sockets.length, 0, "a socket for the other person's window");
  assert.equal(r.Windows.has("d1:1"), false);
  assert.ok(r.doc.body.textContent.indexOf("secret-unit") < 0, "the label reached the page");
  // The same person's windows come back, and are saved with their id.
  kept.user = "u1";
  const s = page(routes(), { session: { "ms.windows": JSON.stringify(kept) } });
  await s.settle();
  assert.equal(s.Windows.has("d1:1"), true);
  assert.equal(s.kept().user, "u1");
  // Windows kept without an id (an older page) are no one's.
  delete kept.user;
  const t = page(routes(), { session: { "ms.windows": JSON.stringify(kept) } });
  assert.equal(t.Windows.has("d1:1"), false);
});

test("windows: Log out clears the kept windows", async () => {
  const r = page(routes());
  r.open("d1", 1, "a");
  await r.settle();
  assert.equal(r.kept().wins.length, 1);
  r.logout.dispatchEvent(event("submit"));
  assert.equal(r.session.getItem("ms.windows"), null);
  r.Windows.close("d1:1"); // a save after the click must not bring them back
  assert.equal(r.session.getItem("ms.windows"), null);
});

test("windows: a Watch chosen by hand survives a failed poll and the answer that follows", async () => {
  let n = 0;
  const r = page(routes({ "/api/d/d1/p/1": function () { n++; return n === 2 ? answer(502, { error: "the unit could not be asked" }) : answer(200, P1); } }));
  r.open("d1", 1, "a");
  await r.settle();
  const watch = r.win("d1:1").querySelector("button.watch");
  assert.equal(watch.classList.contains("on"), false);
  r.click(watch); // by hand
  assert.equal(watch.classList.contains("on"), true);
  await r.tick(5000); // the failed poll
  assert.equal(watch.disabled, true);
  await r.tick(5000); // "use" again
  assert.equal(watch.disabled, false);
  assert.equal(watch.classList.contains("on"), true, "the person's Watch was cleared");
  sendAll(r, 0);
  assert.deepEqual(r.sockets[0].sent, []);
  r.click(watch); // and by hand again: typing
  assert.equal(watch.classList.contains("on"), false);
  r.terms[0].data("ls\r");
  assert.equal(Buffer.from(r.sockets[0].sent[0]).toString(), "ls\r");
});

test("windows: a defined system's window offers no Break (nor in Keys) and no bookmark; it types at use", async () => {
  const sys = portAnswer("d1", 101, { label: "slc16 – core-router (101)", kind: "system", access: "use" });
  const r = page(routes({ "/api/d/d1/p/101": answer(200, sys) }));
  r.open("d1", 101, "slc16 – core-router (101)");
  await r.settle();
  const w = r.win("d1:101");
  assert.ok(w, "no window for the system");
  assert.equal(w.querySelector("button.brk").hidden, true, "Break offered on a system");
  assert.equal(w.querySelector("button.star").hidden, true, "a bookmark offered on a system");
  assert.equal(w.querySelector("button.keys").hidden, false, "Keys hidden at use");
  assert.equal(r.keys[0].t.brk, null, "Keys offers a break on a system");
  assert.equal(r.sockets[0].url, "wss://ms.example/ws/d/d1/p/101");
  r.sockets[0].opened();
  r.click(w.querySelector("button.brk"));
  r.terms[0].data("show version\r");
  assert.equal(r.sockets[0].sent.length, 1, "a break went out");
  assert.equal(Buffer.from(r.sockets[0].sent[0]).toString(), "show version\r");
  // Opened without a label (?open=ID:N): named by its label until the answer names it.
  r.open("d1", 102);
  assert.equal(r.win("d1:102").querySelector(".plabel").textContent, "NET-B");
  assert.equal(r.win("d1:102").querySelector("a.gear"), null, "a system's settings are on the unit");
});

const USB = "usb-0123456789abcdef0123456789abcdef";
const AWAY = "this USB console is not there";

test("windows: an unplugged USB console's window asks again for the same adapter, and throws away what is typed", async () => {
  let there = true, status = 200;
  const url = "/api/d/d1/p/" + USB;
  const r = page(routes({ [url]: function () {
    return status !== 200 ? answer(status, { error: "not logged in" }) : answer(200, portAnswer("d1", 201, { usb: USB.slice(4),
      label: "slc16 – lab (USB-1)", state: there ? "up" : AWAY, access: there ? "use" : "" }));
  } }));
  r.open("d1", USB, "slc16 – lab (USB-1)");
  await r.settle();
  assert.equal(r.sockets[0].url, "wss://ms.example/ws/d/d1/p/" + USB);
  r.sockets[0].opened();
  assert.equal(r.win("d1:" + USB).querySelector("button.brk").hidden, false, "a break, as a serial port");
  there = false;
  r.sockets[0].ended("unplugged");
  const st = r.win("d1:" + USB).querySelector("button.status");
  assert.match(st.textContent, /^unplugged; goes on when the same adapter is back/);
  assert.match(r.terms[0].written.join(""), /thrown away/);
  for (let i = 0; i < 100; i++) r.terms[0].data("k");
  const asked = r.gets(url);
  await r.tick(1999);
  assert.equal(r.gets(url), asked);
  await r.tick(60001);
  assert.equal(r.sockets.length, 1, "no socket while it is not there");
  assert.ok(r.gets(url) > asked + 5);
  there = true;
  await r.tick(10000);
  assert.equal(r.sockets.length, 2);
  assert.equal(r.sockets[1].url, "wss://ms.example/ws/d/d1/p/" + USB + "?again=1");
  r.sockets[1].opened();
  await r.settle();
  assert.equal(st.textContent, "live");
  assert.equal(r.sockets[1].sent.length, 0, "what was typed meanwhile arrived");
  r.terms[0].data("x");
  assert.equal(r.sockets[1].sent.length, 1);

  // Unplugged again, and the login runs out: the asking stops.
  there = false;
  r.sockets[1].ended("unplugged");
  status = 401;
  await r.tick(10000);
  assert.deepEqual(r.assigned, ["/login"]);
  const n = r.gets(url);
  await r.tick(60000);
  assert.equal(r.gets(url), n);
  assert.equal(r.sockets.length, 2);
});

test("windows: an unplugged window in the background asks too; closed, it stops; another reason waits for a click", async () => {
  const url = "/api/d/d1/p/" + USB;
  const r = page(routes({ [url]: answer(200, portAnswer("d1", 0, { usb: USB.slice(4), state: AWAY, access: "" })) }));
  r.open("d1", USB, "x");
  await r.settle();
  r.sockets[0].opened();
  r.sockets[0].ended(AWAY, 1013);
  r.open("d1", 1, "core");
  await r.settle();
  const n = r.gets(url);
  await r.tick(30000);
  assert.ok(r.gets(url) >= n + 3);
  r.Windows.close("d1:" + USB);
  const m = r.gets(url);
  await r.tick(30000);
  assert.equal(r.gets(url), m);
  // A serial port's window never asks by itself, whatever its unit says.
  const k = r.sockets.length;
  r.sockets[k - 1].opened();
  r.sockets[k - 1].ended("unplugged");
  await r.tick(30000);
  assert.equal(r.sockets.length, k);
  assert.match(r.win("d1:1").querySelector("button.status").textContent, /reconnect/);
});
