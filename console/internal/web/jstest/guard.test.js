// SPDX-License-Identifier: GPL-2.0-only
// Tests of the login guard's script (internal/webterm/term/guard.js) in a small stand-in for
// the browser. tests/guard_browser has the same with real browsers.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const src = fs.readFileSync(path.join(__dirname, "../../webterm/term/guard.js"), "utf8");
const T = "ab".repeat(32), KEY = "cd".repeat(32), NEW = "ef".repeat(32);

function storage(start, broken) {
  const m = new Map(Object.entries(start || {}));
  const no = function () { throw new Error("SecurityError"); };
  return broken ? { getItem: no, setItem: no, removeItem: no, map: m }
    : { getItem: (k) => m.has(k) ? m.get(k) : null, setItem: (k, v) => { m.set(k, String(v)); }, removeItem: (k) => { m.delete(k); }, map: m };
}

// page runs guard.js at address. o: data (its attributes), local, broken (no storage), session,
// answers (of /api/ticket and fetch: a function of the request, or a list used up in turn).
function page(address, o) {
  o = o || {};
  const u = new URL(address);
  const r = { went: [], sent: [], sockets: [], timers: [], on: {}, alerts: [], replaced: [], submitted: [], clicked: [] };
  r.local = storage(o.local === undefined ? { "con-ng.key": KEY } : o.local, o.broken);
  r.session = o.session || storage({});
  const say = { textContent: "", style: {}, kids: [], appendChild: (k) => say.kids.push(k) };
  r.say = say;
  const me = { dataset: o.data || {}, removeAttribute: (n) => { r.dropped = n; } };
  const form = { kids: [], insertBefore: (n) => { r.note = n; } };
  function Sock(url, protocols) { this.url = url; r.sockets.push({ url, protocols }); }
  Sock.OPEN = 1;
  const answers = o.answers || (() => ({ status: 200, json: { ticket: T } }));
  const win = {
    document: { currentScript: me, addEventListener: (n, f) => { r.on["doc:" + n] = f; }, body: { appendChild() {} },
      getElementById: (id) => id === "guard" && o.data && o.data.guard ? say : null,
      querySelector: (s) => s === "form" ? form : s === ".error" ? (o.error || null) : null,
      createElement: (tag) => ({ tag, attrs: {}, style: {}, setAttribute(k, v) { this.attrs[k] = v; }, remove() {},
        click() { r.clicked.push(this); r.on.click({ button: 0, target: { closest: () => this }, preventDefault() { r.stopped = true; } }); },
        hasAttribute(k) { return k in this.attrs; }, getAttribute(k) { return k === "href" ? this.href : this.attrs[k]; } }) },
    location: { origin: u.origin, protocol: u.protocol, host: u.host, href: u.href, pathname: u.pathname, search: u.search, hash: u.hash,
      replace: (a) => r.went.push("replace " + a), assign: (a) => r.went.push("assign " + a), reload: () => r.went.push("reload") },
    history: { state: null, replaceState: (s, t, a) => r.replaced.push(a) },
    navigator: { cookieEnabled: true }, localStorage: r.local, sessionStorage: r.session, WebSocket: Sock,
    alert: (t) => r.alerts.push(t), URL, Headers, Request, Date, JSON, Promise, WeakSet, Error, Object, String,
    HTMLFormElement: { prototype: { submit() { r.submitted.push({ action: this.getAttribute("action"), kids: this.kids.map((k) => [k.name, k.value]) }); } } },
    setTimeout: (f, ms) => { r.timers.push(ms); return setImmediate(() => { if (o.tick) o.tick(r, ms); f(); }); },
    clearTimeout: (t) => clearImmediate(t),
    addEventListener: (n, f) => { r.on[n] = f; },
    fetch: async function (url, init) {
      const q = { url: url instanceof Request ? url.url : String(url), init: init || {}, h: new Headers(init && init.headers) };
      q.key = q.h.get("X-Con-Ng-Key");
      if (q.url === "/api/ticket") q.ask = JSON.parse(init.body);
      r.sent.push(q);
      const a = Array.isArray(answers) ? answers.shift() : answers(q);
      if (a === "none yet") await new Promise((f) => setTimeout(f, 20));
      if (!a || a === "none yet") throw new TypeError("Failed to fetch");
      return { status: a.status, redirected: !!a.redirected, json: async () => a.json };
    },
  };
  win.window = win;
  vm.runInNewContext(src, win);
  r.win = win;
  r.settle = async function () { for (let i = 0; i < 60; i++) await new Promise((f) => setImmediate(f)); };
  return r;
}

const U = "https://unit:8443";

test("fetch: the key goes to our own origin only, whatever the call gives", async function () {
  const p = page(U + "/", { answers: () => ({ status: 200 }) });
  for (const init of [undefined, { headers: { A: "1" } }, { headers: [["A", "1"]] }, { headers: new Headers({ A: "1" }) }]) {
    p.sent.length = 0;
    await p.win.fetch("/api/ports", init);
    assert.equal(p.sent[0].key, KEY);
    if (init) assert.equal(p.sent[0].h.get("A"), "1");
    assert.equal(p.sent[0].init.mode, "same-origin");
  }
  p.sent.length = 0;
  await p.win.fetch(new Request(U + "/api/x", { method: "POST", headers: { B: "2" }, body: "x" }));
  assert.equal(p.sent[0].key, KEY);
  assert.equal(p.sent[0].h.get("B"), "2");
  for (const other of ["https://unit:3099/", "https://unit/", "http://unit:8443/", "https://unit.example:8443/", "//unit:3099/x"]) {
    p.sent.length = 0;
    await p.win.fetch(other, { headers: { A: "1" } });
    await p.win.fetch(new Request(new URL(other, U)));
    assert.deepEqual(p.sent.map((s) => s.key), [null, null], other);
  }
});

test("WebSocket: the key goes to our own origin only", function () {
  const p = page(U + "/port/3");
  new p.win.WebSocket("wss://unit:8443/ws/port/3");
  new p.win.WebSocket("wss://unit:8443/ws/port/3", "x");
  assert.deepEqual(JSON.parse(JSON.stringify(p.sockets.map((s) => s.protocols))), [["con-ng", "key." + KEY], ["con-ng", "key." + KEY, "x"]]);
  p.sockets.length = 0;
  for (const other of ["wss://unit:3099/", "wss://unit/", "ws://unit:8443/", "wss://other:8443/"]) new p.win.WebSocket(other);
  assert.deepEqual(p.sockets.map((s) => s.protocols), [undefined, undefined, undefined, undefined]);
  assert.equal(p.win.WebSocket.OPEN, 1);
});

test("the key is read at each call", async function () {
  const p = page(U + "/", { answers: () => ({ status: 200 }) });
  p.local.setItem("con-ng.key", NEW);
  await p.win.fetch("/api/me");
  assert.equal(p.sent[0].key, NEW);
});

test("a refusal while another tab logs in is asked again with its key, a real one is given", async function () {
  let p = page(U + "/", { answers: (q) => ({ status: q.key === NEW ? 200 : 401 }), tick: (r) => r.local.setItem("con-ng.key", NEW) });
  assert.equal((await p.win.fetch("/api/ports")).status, 200);
  assert.equal(p.sent.length, 2);
  p = page(U + "/", { answers: () => ({ status: 401 }) });
  assert.equal((await p.win.fetch("/api/ports")).status, 401);
  assert.equal(p.sent.length, 1);
  p = page(U + "/", { answers: () => ({ status: 401 }), tick: (r) => r.local.setItem("con-ng.key", NEW) });
  await p.win.fetch("/api/ports/1", { method: "PUT", body: "{}" }); // never twice what changes something
  assert.equal(p.sent.length, 1);
});

const load = { guard: "load" };

test("load: no key", async function () {
  const p = page(U + "/port/3", { data: load, local: {} });
  await p.settle();
  assert.deepEqual(p.went, ["replace " + U + "/login"]);
  assert.equal(p.sent.length, 0);
});

test("load: a ticket, the query and the fragment kept", async function () {
  for (const [at, target, to] of [
    ["/port/3#x", "/port/3", "/port/3?ticket=" + T + "#x"],
    ["/?open=a:3#y", "/?open=a:3", "/?open=a:3&ticket=" + T + "#y"],
    ["/port/3?ticket=" + KEY, "/port/3", "/port/3?ticket=" + T],
    ["/?a=1&ticket=" + KEY, "/?a=1", "/?a=1&ticket=" + T],
    ["//evil//x", "/evil/x", "/evil/x?ticket=" + T],
    ["/port//3?a=//%2b", "/port/3?a=//%2b", "/port/3?a=//%2b&ticket=" + T],
  ]) {
    const p = page(U + at, { data: load });
    await p.settle();
    assert.equal(p.sent[0].key, KEY);
    assert.deepEqual(p.sent[0].ask, { method: "GET", target });
    assert.equal(p.went[0], "replace " + U + to);
  }
});

test("load: a refusal forgets the key and goes to the login page", async function () {
  const p = page(U + "/", { data: load, answers: () => ({ status: 401 }) });
  await p.settle();
  assert.deepEqual(p.went, ["replace " + U + "/login"]);
  assert.equal(p.local.getItem("con-ng.key"), null);
});

test("load: the key another tab has just stored is not forgotten", async function () {
  const p = page(U + "/", { data: load, answers: (q) => q.key === NEW ? { status: 200, json: { ticket: T } } : { status: 401 },
    tick: (r) => r.local.setItem("con-ng.key", NEW) });
  await p.settle();
  assert.deepEqual(p.went, ["replace " + U + "/?ticket=" + T]);
  assert.equal(p.local.getItem("con-ng.key"), NEW);
});

test("load: no answer, or a busy one, is no logout: asked again until there is one", async function () {
  const p = page(U + "/", { data: load, answers: [null, { status: 503 }, null, { status: 200, json: { ticket: T } }] });
  await p.settle();
  assert.deepEqual(p.went, ["replace " + U + "/?ticket=" + T]);
  assert.equal(p.local.getItem("con-ng.key"), KEY);
  assert.match(p.say.textContent, /No answer/);
});

test("load: what may be wrong is said: at once for 431, else at the second try, or when nothing comes at all", async function () {
  const good = { status: 200, json: { ticket: T } };
  for (const [answers, hint] of [[[{ status: 431 }, good], true], [[null, good], false], [[null, null, good], true], [["none yet", good], true]]) {
    const texts = [], said = (r) => { if (texts.at(-1) !== r.say.textContent) texts.push(r.say.textContent); };
    const p = page(U + "/", { data: load, answers, tick: said });
    for (let i = 0; i < 5; i++) { await p.settle(); said(p); await new Promise((f) => setTimeout(f, 10)); }
    said(p);
    assert.equal(texts.some((t) => /No answer.*cookies.*private window.*remove/.test(t)), hint, texts.join("|"));
    assert.deepEqual(p.went, ["replace " + U + "/?ticket=" + T]);
  }
});

test("load: a file is fetched on a click only: a device's page can send the browser here", async function () {
  const p = page(U + "/api/settings/backup", { data: load });
  await p.settle();
  assert.equal(p.sent.length, 0);
  assert.deepEqual(p.went, []);
  assert.match(p.say.textContent, /\/api\/settings\/backup.*only if you/);
  assert.equal(p.say.kids[0].textContent, "Download");
  assert.equal(p.say.kids[0].disabled, false);
  assert.ok(p.timers.includes(1000)); // not under a double click meant for another page
  p.say.kids[0].onclick();
  await p.settle();
  assert.deepEqual(p.went, ["replace " + U + "/api/settings/backup?ticket=" + T]);
  assert.match(p.say.textContent, /has begun/);
});

test("a login that the browser did not keep is said, not taken for a wrong password", async function () {
  const no = () => ({ status: 401 }), text = /The password was right.*did not keep.*private window/;
  const session = storage({});
  let p = page(U + "/login", { data: { guard: "take", key: NEW, next: "/" }, answers: no, session }); // the cookie gone at once
  await p.settle();
  assert.deepEqual(p.went, []);
  assert.match(p.say.textContent, text);
  assert.equal(p.say.kids[0].href, "/login");
  p = page(U + "/login", { session }); // said once
  await p.on["doc:DOMContentLoaded"]();
  assert.equal(p.note, undefined);
  async function taken(s) { const q = page(U + "/login", { data: { guard: "take", key: NEW, next: "/" }, session: s }); await q.settle(); }
  let s = storage({});
  await taken(s);
  p = page(U + "/", { data: load, answers: no, session: s }); // gone before the page came
  await p.settle();
  assert.match(p.say.textContent, text);
  s = storage({});
  await taken(s);
  page(U + "/?ticket=" + T, { session: s }); // gone just after: the page's script went to /login
  p = page(U + "/login", { answers: no, session: s });
  await p.on["doc:DOMContentLoaded"]();
  assert.match(p.note.textContent, text);
  // Not after a logout, here or in another tab, nor long after.
  s = storage({});
  await taken(s);
  p = page(U + "/", { session: s });
  submit(p, form("/logout"));
  await p.settle();
  p = page(U + "/login", { answers: no, session: s });
  await p.on["doc:DOMContentLoaded"]();
  assert.equal(p.note, undefined);
  s = storage({});
  await taken(s);
  p = page(U + "/", { data: load, local: {}, session: s });
  await p.settle();
  assert.deepEqual(p.went, ["replace " + U + "/login"]);
  s = storage({ "con-ng.key.new": String(Date.now() - 31000) });
  p = page(U + "/", { data: load, answers: no, session: s });
  await p.settle();
  assert.deepEqual(p.went, ["replace " + U + "/login"]);
});

test("load: a unit gone back to a version without tickets", async function () {
  for (const a of [{ status: 404 }, { status: 200, redirected: true }]) {
    const p = page(U + "/", { data: load, answers: () => a });
    await p.settle();
    assert.deepEqual(p.went, ["reload"]);
  }
});

test("load: an address no ticket is for", async function () {
  const p = page(U + "/", { data: load, answers: () => ({ status: 400 }) });
  await p.settle();
  assert.deepEqual(p.went, []);
  assert.match(p.say.textContent, /cannot be opened/);
});

test("load: the fourth time within 10 s stops, unless the page came in between", async function () {
  const session = storage({});
  for (let i = 0; i < 3; i++) {
    const p = page(U + "/", { data: load, session });
    await p.settle();
    assert.equal(p.went.length, 1);
  }
  let p = page(U + "/", { data: load, session });
  await p.settle();
  assert.equal(p.went.length, 0);
  assert.match(p.say.textContent, /Log in again/);
  page(U + "/?ticket=" + T, { session }); // the page itself
  p = page(U + "/", { data: load, session });
  await p.settle();
  assert.equal(p.went.length, 1);
});

test("take: stored first, then on", async function () {
  const p = page(U + "/login", { data: { guard: "take", key: NEW, next: "/password" }, local: {} });
  assert.equal(p.local.getItem("con-ng.key"), NEW);
  assert.equal(p.dropped, "data-key");
  await p.settle();
  assert.deepEqual(p.went, ["replace " + U + "/password?ticket=" + T]);
});

test("take: next is a path of ours or /", async function () {
  for (const next of ["https://evil/", "//evil", "/\\evil", "\\\\evil", "javascript:1", "/a\nb", ""]) {
    const p = page(U + "/login", { data: { guard: "take", key: NEW, next } });
    await p.settle();
    assert.deepEqual(p.went, ["replace " + U + "/?ticket=" + T], next);
  }
});

test("another store's name (mothership)", async function () {
  const p = page(U + "/login", { data: { guard: "take", key: NEW, next: "/", store: "mothership.key" }, local: {} });
  assert.deepEqual([...p.local.map.keys()], ["mothership.key"]);
});

test("a page: the ticket goes from the address", function () {
  const p = page(U + "/?open=a:3&ticket=" + T + "#x");
  assert.deepEqual(p.replaced, [U + "/?open=a:3#x"]);
  assert.deepEqual(page(U + "/?open=a:3").replaced, []);
});

// form is one as the submit handler sees it; by its pressed button.
function form(action, attrs) {
  const a = Object.assign({ action, method: "post" }, attrs);
  return { kids: [], getAttribute: (k) => k in a ? a[k] : null, setAttribute: (k, v) => { a[k] = v; }, removeAttribute: (k) => { delete a[k]; },
    appendChild(k) { k.remove = () => { this.kids = this.kids.filter((x) => x !== k); }; this.kids.push(k); } };
}
function submit(p, f, by) {
  const ev = { target: f, submitter: by || null, defaultPrevented: false, preventDefault() { ev.defaultPrevented = true; } };
  p.on.submit(ev);
  return ev;
}
const button = (o) => Object.assign({ hasAttribute: (k) => k in (o.attrs || {}), getAttribute: (k) => o.attrs[k] }, o);

test("a form: a ticket for its address, the button kept, once for a double click", async function () {
  const p = page(U + "/password");
  const f = form("/password"), by = button({ name: "do", value: "it" });
  assert.equal(submit(p, f, by).defaultPrevented, true);
  submit(p, f, by);
  await p.settle();
  assert.deepEqual(p.sent.map((s) => s.ask), [{ method: "POST", target: "/password" }]);
  assert.deepEqual(p.submitted, [{ action: U + "/password?ticket=" + T, kids: [["do", "it"]] }]);
  assert.equal(f.getAttribute("action"), "/password");
  assert.equal(f.kids.length, 0);
  submit(p, f, by); // later, once more
  await p.settle();
  assert.equal(p.submitted.length, 2);
});

test("forms that are left alone", async function () {
  const p = page(U + "/");
  assert.equal(submit(p, form("/login")).defaultPrevented, false);
  assert.equal(submit(p, form("/d/1/events", { method: "get" })).defaultPrevented, false);
  assert.equal(submit(p, form("https://unit:3099/x")).defaultPrevented, false);
  const own = { target: form("/x"), defaultPrevented: true, preventDefault() { assert.fail(); } };
  p.on.submit(own);
  await p.settle();
  assert.equal(p.sent.length, 0);
});

test("a form with no answer: nothing sent, what was typed stays; refused: the login page", async function () {
  let p = page(U + "/password", { answers: () => null });
  submit(p, form("/password"));
  await p.settle();
  assert.equal(p.alerts.length, 1);
  assert.deepEqual([p.submitted.length, p.went.length], [0, 0]);
  p = page(U + "/password", { answers: () => ({ status: 401 }) });
  submit(p, form("/password"));
  await p.settle();
  assert.deepEqual(p.went, ["assign /login"]);
});

test("logout: the key goes; the other tabs notice", async function () {
  let p = page(U + "/");
  submit(p, form("/logout"));
  await p.settle();
  assert.equal(p.submitted[0].action, U + "/logout?ticket=" + T);
  assert.equal(p.local.getItem("con-ng.key"), null);
  p = page(U + "/", { local: {} });
  p.on.storage({ key: "slc.theme" });
  assert.deepEqual(p.went, []);
  p.on.storage({ key: "con-ng.key" });
  assert.deepEqual(p.went, ["assign /login"]);
  p = page(U + "/"); // a new login in another tab
  p.on.storage({ key: "con-ng.key" });
  assert.deepEqual(p.went, []);
  p = page(U + "/", { local: {} }); // Back after a logout
  p.on.pageshow({ persisted: true });
  assert.deepEqual(p.went, ["replace /login"]);
});

function link(href, o) {
  o = o || {};
  const l = { target: o.target || "", hasAttribute: (k) => k === "download" && !!o.download, getAttribute: (k) => k === "href" ? href : o.download };
  const ev = Object.assign({ button: 0, target: { closest: () => l }, defaultPrevented: false, preventDefault() { ev.defaultPrevented = true; } }, o.ev);
  return ev;
}

test("a download: a ticket on a plain click only", async function () {
  let p = page(U + "/");
  p.on.click(link("/api/recovery/files/a%20b", { download: "a b" }));
  await p.settle();
  assert.deepEqual(p.sent.map((s) => s.ask), [{ method: "GET", target: "/api/recovery/files/a%20b" }]);
  assert.equal(p.clicked[0].href, U + "/api/recovery/files/a%20b?ticket=" + T);
  assert.equal(p.clicked[0].attrs.download, "a b");
  assert.equal(p.stopped, undefined); // its own click goes through
  p = page(U + "/"); // an alert snapshot, whose address has a query
  p.on.click(link("/api/ports/3/snapshots/000001-0eba2a57?download=1", { download: true }));
  await p.settle();
  assert.equal(p.clicked[0].href, U + "/api/ports/3/snapshots/000001-0eba2a57?download=1&ticket=" + T);
  p = page(U + "/");
  for (const ev of [link("/api/settings/backup", { ev: { ctrlKey: true } }), link("/api/settings/backup", { ev: { button: 1 } }),
    link("/api/settings/backup", { target: "_blank" }), link("/port/3"), link("https://unit:3099/api/x")]) {
    p.on.click(ev);
    assert.equal(ev.defaultPrevented, false);
  }
  await p.settle();
  assert.equal(p.sent.length, 0);
});

test("the login page: storage refused is said, and the form not sent", async function () {
  const p = page(U + "/login", { broken: true });
  await p.on["doc:DOMContentLoaded"]();
  assert.match(p.note.textContent, /Allow site data/);
  assert.equal(submit(p, form("/login")).defaultPrevented, true);
  assert.equal(p.sent.length, 0);
});

test("the login page: on with a login that holds; not after an error, nor in a circle", async function () {
  let p = page(U + "/login");
  await p.on["doc:DOMContentLoaded"]();
  assert.deepEqual(p.went, ["replace " + U + "/login?ticket=" + T]); // the server says where to
  p = page(U + "/login?ticket=" + T);
  await p.on["doc:DOMContentLoaded"]();
  assert.deepEqual(p.went, []);
  p = page(U + "/login", { error: {} });
  await p.on["doc:DOMContentLoaded"]();
  assert.deepEqual(p.went, []);
  p = page(U + "/login", { answers: () => ({ status: 401 }) });
  await p.on["doc:DOMContentLoaded"]();
  assert.deepEqual(p.went, []);
  assert.equal(p.local.getItem("con-ng.key"), null);
  p = page(U + "/login"); // somebody is quicker
  const asked = p.on["doc:DOMContentLoaded"]();
  submit(p, form("/login"));
  await asked;
  assert.deepEqual(p.went, []);
});

test("ConNG.ticketed", async function () {
  const p = page(U + "/");
  assert.equal(await p.win.ConNG.ticketed("GET", "/api/x?a=1"), U + "/api/x?a=1&ticket=" + T);
  await assert.rejects(page(U + "/", { answers: () => null }).win.ConNG.ticketed("GET", "/x"));
});
