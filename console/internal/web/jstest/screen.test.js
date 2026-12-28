// SPDX-License-Identifier: GPL-2.0-only
// Tests of the locked frame's port (webterm/screen/src/port.js) and of what the page takes
// from the frame (logic.js), run with: node --test
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../../webterm/term/logic.js");
const P = require("../../webterm/screen/src/port.js");
if (typeof CloseEvent === "undefined") global.CloseEvent = class extends Event { constructor(t, o) { super(t); Object.assign(this, o); } };

const tick = () => new Promise((r) => setTimeout(r, 5));
const bytes = (d) => Array.from(new Uint8Array(d));

// frame is a window with a parent, and the port's far end as the page has it.
function frame() {
  const win = new EventTarget(), sent = [];
  win.parent = { it: "the page" };
  const port = { onmessage: null, postMessage: (m) => sent.push(m) };
  const post = (source, data, ports) => { const e = new Event("message"); Object.assign(e, { source, data, ports: ports || [] }); win.dispatchEvent(e); };
  return { win, port, sent, post, page: (m) => port.onmessage({ data: m }), s: P.start(win) };
}
async function opened(binaryType) {
  const f = frame();
  f.post(f.win.parent, { t: "port" }, [f.port]);
  assert.deepEqual(f.sent.splice(0), [{ t: "say", word: "here" }], "the page is told at once that the frame was loaded");
  f.ws = new (await f.s.ready).Socket("wss://anything/");
  f.ws.binaryType = binaryType || "arraybuffer";
  f.page({ t: "open" });
  await tick();
  return f;
}

test("port: taken from the parent only, once, and as it has to be", async () => {
  const f = frame();
  let got = null;
  f.s.ready.then((r) => { got = r; });
  const other = { postMessage() { throw new Error("used"); } };
  f.post({ it: "another window" }, { t: "port" }, [other]);
  f.post(f.win, { t: "port" }, [other]);
  f.post(null, { t: "port" }, [other]);
  f.post(f.win.parent, { t: "port" }, []);
  f.post(f.win.parent, { t: "port" }, [other, other]);
  f.post(f.win.parent, "port", [other]);
  f.post(f.win.parent, null, [other]);
  await tick();
  assert.equal(got, null);
  const wasm = new ArrayBuffer(4);
  f.post(f.win.parent, { t: "port", wasm, options: { view_only: true } }, [f.port]);
  f.post(f.win.parent, { t: "port", options: { view_only: false } }, [other]);
  await tick();
  assert.equal(got.wasm, wasm);
  assert.deepEqual(got.options, { view_only: true });
  got.say("size", { w: 800, h: 600 });
  assert.deepEqual(f.sent.slice(1), [{ t: "say", word: "size", value: { w: 800, h: 600 } }]);
});

test("socket: opens, takes bytes and closes as a WebSocket does", async () => {
  const f = frame();
  f.post(f.win.parent, { t: "port" }, [f.port]);
  f.sent.length = 0;
  const { Socket } = await f.s.ready;
  f.page({ t: "open" }); // before the socket is there
  f.page({ t: "data", d: new Uint8Array([1, 2]).buffer });
  const ws = new Socket("wss://x/", ["binary"]), log = [];
  assert.equal(ws.readyState, 0);
  assert.throws(() => ws.send(new Uint8Array(1)), { name: "InvalidStateError" });
  ws.binaryType = "arraybuffer";
  ws.onopen = () => log.push("open");
  ws.addEventListener("open", () => log.push("open too"));
  ws.onmessage = (e) => log.push(bytes(e.data));
  ws.onclose = (e) => log.push(["close", e.code, e.wasClean]);
  f.page({ t: "data", d: new Uint8Array([3]).buffer });
  await tick();
  assert.deepEqual(log, ["open", "open too", [1, 2], [3]]);
  assert.equal(ws.readyState, Socket.OPEN);
  assert.equal(ws.OPEN, 1);
  f.page({ t: "close", code: 1000 });
  f.page({ t: "data", d: new ArrayBuffer(1) });
  f.page({ t: "close", code: 1000 });
  assert.deepEqual(log.slice(4), [["close", 1000, true]]);
  assert.equal(ws.readyState, 3);
  ws.send(new Uint8Array(1)); // nothing, as with a WebSocket
  assert.equal(f.sent.length, 0);
  assert.throws(() => new Socket("wss://x/"), /one connection/);
});

test("socket: send takes buffers, views and Blobs, copies them, and keeps their order", async () => {
  const f = await opened();
  const b = new Uint8Array([9, 1, 2, 9]);
  f.ws.send(b.subarray(1, 3));
  b.fill(7);
  f.ws.send(new Blob([new Uint8Array([3])]));
  f.ws.send(new Uint8Array([4]).buffer);
  f.ws.send(new DataView(new Uint8Array([5]).buffer));
  assert.equal(f.ws.bufferedAmount, 3);
  await tick();
  f.ws.send(new Uint8Array([6]));
  assert.equal(f.ws.bufferedAmount, 0);
  assert.deepEqual(f.sent.map((m) => [m.t, bytes(m.d)]), [["data", [1, 2]], ["data", [3]], ["data", [4]], ["data", [5]], ["data", [6]]]);
  assert.throws(() => f.ws.send("text"), TypeError);
  assert.throws(() => f.ws.send({}), TypeError);
});

test("socket: close waits for what was sent before it", async () => {
  const f = await opened();
  f.ws.send(new Blob([new Uint8Array([1])]));
  f.ws.close();
  f.ws.close();
  f.ws.send(new Uint8Array([2]));
  assert.equal(f.ws.readyState, 2);
  await tick();
  assert.deepEqual(f.sent.map((m) => m.t), ["data", "close"]);
});

test("socket: without another word its bytes come as a Blob", async () => {
  const f = await opened("blob");
  let got;
  f.ws.onmessage = (e) => { got = e.data; };
  f.page({ t: "data", d: new Uint8Array([1, 2]).buffer });
  assert.ok(got instanceof Blob);
  assert.deepEqual(bytes(await got.arrayBuffer()), [1, 2]);
});

test("screenSays: fixed words, numbers with limits, and nothing else", () => {
  assert.deepEqual(L.screenSays({ t: "say", word: "ready", value: "<b>x</b>" }), { word: "ready" });
  assert.deepEqual(L.screenSays({ t: "say", word: "failed", value: "x".repeat(1e6) }), { word: "failed" });
  assert.deepEqual(L.screenSays({ t: "say", word: "power" }), { word: "power" });
  assert.deepEqual(L.screenSays({ t: "say", word: "exit", value: 1 }), { word: "exit" });
  assert.deepEqual(L.screenSays({ t: "say", word: "cipher", value: "x" }), { word: "cipher" });
  assert.deepEqual(L.screenSays({ t: "say", word: "size", value: { w: 1024, h: 768, html: "<b>" } }), { word: "size", w: 1024, h: 768 });
  for (const m of [null, undefined, 1, "ready", [], {}, { word: "ready" }, { t: "say" }, { t: "say", word: "login" }, { t: "say", word: ["ready"] }, { t: "say", word: "x".repeat(1e6) },
    { t: "say", word: "<img src=x onerror=alert(1)>" }, { t: "say", word: "size" }, { t: "say", word: "size", value: "1x1" }]) assert.equal(L.screenSays(m), null);
  for (const [w, h] of [[0, 600], [800, 0], [-1, 600], [1e6, 600], [800, 16385], [1.5, 600], ["800", 600], [NaN, 1], [Infinity, 1], [[800], 600], [800]]) {
    assert.equal(L.screenSays({ t: "say", word: "size", value: { w, h } }), null, `${w} x ${h}`);
  }
});

test("deviceSays: clipped, printable, and said to be the device's", () => {
  assert.equal(L.deviceSays("Too many\r\n\x1b[31m sessions\u202e\0"), "The device says: Too many [31m sessions");
  assert.equal(L.deviceSays("<b>x</b>"), "The device says: <b>x</b>"); // put in as text by the page
  assert.equal(L.deviceSays("é".repeat(201)), "The device says: " + "é".repeat(200) + "…");
  assert.equal(L.deviceSays("x".repeat(1e6)).length, 17 + 201);
  for (const t of ["", " \n", null, undefined, 5, {}]) assert.equal(L.deviceSays(t), "");
});

test("the page's buttons: done in order, those before the viewer too, and no other word", async () => {
  const f = frame(), done = [];
  f.post(f.win.parent, { t: "port" }, [f.port]);
  const c = await f.s.ready;
  f.page({ t: "do", word: "fit" });
  f.page({ t: "do", word: "toString" });
  c.does({ fit: () => done.push("fit"), cad: () => done.push("cad") });
  f.page({ t: "do", word: "cad" });
  f.page({ t: "do", word: "nothing" });
  f.page({ t: "do" });
  assert.deepEqual(done, ["fit", "cad"]);
});

test("screen.js: words for every login that the unit has, places, and what a viewer may send", () => {
  const S = require("../static/screen.js");
  const go = require("fs").readFileSync(require("path").join(__dirname, "../../systems/screen.go"), "utf8");
  const has = go.slice(go.indexOf("VNC: {"), go.indexOf("ILO4: {")).match(/"[a-z0-9]+(-[a-z]+)?":/g).map((s) => s.slice(1, -2));
  assert.deepEqual(Object.keys(L.SCREEN_WAYS).sort(), has.sort());
  assert.match(L.SCREEN_WAYS["tls-plain"][1], /cannot be saved/);
  assert.deepEqual(Object.keys(L.SCREEN_WAYS).filter(L.screenUser), ["x509-plain", "tls-plain", "nla", "nla-old"]);
  assert.deepEqual(Object.keys(L.SCREEN_WAYS).filter(L.screenCert).sort(), ["nla", "nla-old", "tls", "x509-none", "x509-plain", "x509-vnc"]);
  assert.match(L.screenMark("nla-old"), /old login \(server not updated\)/);
  assert.match(L.screenMark("tls"), /no NLA/);
  assert.match(L.screenStrength("old"), /Old encryption/);
  assert.equal(L.screenStrength("new") + L.screenStrength(""), "");
  assert.match(S.busyText({ busy: "yours", others: 0 }), /two screens open/);
  assert.match(S.busyText({ busy: "rdp", others: 0 }), /One RDP screen/);
  assert.match(S.busyText({ busy: "screens", others: 2 }), /2 more/);
  assert.equal(S.openText({ name: "desk", who: "anna", since_s: 7200, idle_s: 3100, view: true }), "desk: anna, open for 120 min, no key for 52 min, only looks");
  const ok = S.flow();
  assert.equal(ok(5000, 70000), false, "one message is too long");
  let n = 0;
  while (ok(7000, 10)) n++;
  assert.equal(n, 1000);
  assert.equal(ok(8001, 10), true, "a new second");
  assert.equal(ok(9002, 10, 1 << 20), true);
  assert.equal(ok(9003, 10, (1 << 20) + 1), false, "the unit does not take what waits for it");
});

test("another login than the accepted one: said before the yes", () => {
  const was = { sec: "x509-vnc", tls: "new" };
  const say = function (w, sec, tls, saved) { return L.screenChange(w, sec, tls, saved).join(" "); };
  assert.equal(say({ sec: "", tls: "" }, "vnc", "", true), "", "nothing was accepted yet");
  assert.equal(say(was, "x509-vnc", "new", true), "", "nothing changes");
  assert.match(say(was, "vnc", "", true), /Until now: VNC password, encrypted, with a certificate\. From now on: VNC password, not encrypted\..*weaker.*records the login.*saved password goes on being used/);
  assert.match(say(was, "x509-plain", "new", true), /another login/);
  assert.doesNotMatch(say(was, "x509-plain", "new", true), /weaker/);
  const account = { sec: "x509-plain", tls: "new" };
  for (const sec of ["x509-vnc", "tls-vnc", "vnc"]) {
    assert.match(say(account, sec, sec === "vnc" ? "" : "new", true), /one of an account.*first 8 characters are used as the VNC password/, sec);
    assert.doesNotMatch(say(account, sec, "", false), /first 8/, "nothing is saved");
  }
  assert.doesNotMatch(say(was, "vnc", "", true), /first 8/);
  assert.match(say(was, "x509-vnc", "old", true), /weaker.*TLS 1\.0.*saved password goes on being used/);
  assert.doesNotMatch(say(was, "vnc", "", false), /saved password/);
  for (const sec of ["tls-plain", "x509-none", "tls-none", "none"]) {
    assert.match(say(was, sec, sec === "none" ? "" : "new", true), /saved password is removed/, sec);
  }
});

test("a Windows' own words for the end: numbers in, our text out", () => {
  for (const v of [undefined, "5", -1, 1.5, 2 ** 32, null, {}, NaN]) assert.equal(L.screenSays({ t: "say", word: "over", value: v }), null, String(v));
  assert.deepEqual(L.screenSays({ t: "say", word: "over", value: 5 }), { word: "over", reason: 5 });
  assert.deepEqual(L.screenSays({ t: "say", word: "heavy", value: "<b>" }), { word: "heavy" });
  assert.deepEqual(L.screenSays({ t: "say", word: "redirected" }), { word: "redirected" });
  assert.match(L.rdpOver(5), /Somebody else/);
  assert.match(L.rdpOver(0), /The server ended the session\./);
  assert.match(L.rdpOver(0x102), /no licence.*0x102/);
  assert.match(L.rdpOver(0x10d9), /reason 0x10d9/);
});

test("the form of an RDP system", () => {
  const f = Object.assign(L.systemForm(null), { type: "rdp", name: "win", host: "10.0.0.1", tcp_port: "", username: "anna", domain: "OFFICE", view_only: true });
  const b = L.systemBody(f, 101, { kex: [], ciphers: [], macs: [], hostkeys: [] }).body;
  assert.equal(b.protocol, "rdp");
  assert.equal(b.tcp_port, 3389);
  assert.deepEqual(b.screen, { user: "anna", domain: "OFFICE", view_only: false });
  assert.equal(L.systemForm(Object.assign({ n: 101 }, b)).domain, "OFFICE");
  assert.match(L.systemState({ n: 101, protocol: "rdp", cert_ends: "2026-03-01", screen: { sec: "nla" } }), /certificate ends soon/);
});

// --- Paste: the text copied on the person's own computer, typed as keys ---

const S = require("../static/screen.js"), V = require("../../webterm/screen/src/vnc.js");

// pasted types text and gives what went to the frame; more: what the test wants to do on the way.
function pasted(text, more) {
  const did = { typed: [], waits: [], end: null, missed: 0, count: 0 }, todo = [];
  const p = S.paster(text, Object.assign({
    type: (s) => did.typed.push(s), full: () => false, wait: (f, ms) => { did.waits.push(ms); todo.push(f); return f; }, unwait: (f) => { const i = todo.indexOf(f); if (i >= 0) todo.splice(i, 1); },
    shown: () => {}, ended: (r) => { assert.equal(did.end, null, "it ends once"); did.end = r.why; did.missed = r.missed; did.count = r.typed; },
  }, more && more(did)));
  did.p = p;
  did.step = () => { const f = todo.shift(); if (f) f(); return !!f; };
  did.all = () => { while (did.step()); return did; };
  return did;
}

test("paste: every character as copied, one at a time; each line end is one Enter", () => {
  for (const [text, want] of [["show version", "show version"], ["a\nb", "a\nb"], ["a\r\nb\r\n", "a\nb\n"], ["a\rb\n\nc", "a\nb\n\nc"], ["\tx  \n", "\tx  \n"], ["Ab!\u00e9\u20ac\u0436\u6f22", "Ab!\u00e9\u20ac\u0436\u6f22"],
    ["rm -rf /\n", "rm -rf /\n"], ["\x1b\b", "\x1b\b"]]) {
    const d = pasted(text).all();
    assert.equal(d.typed.join(""), want);
    assert.deepEqual([d.end, d.missed, d.count], ["done", 0, d.typed.length]);
    assert.ok(d.typed.every((s) => Array.from(s).length === 1));
  }
  assert.deepEqual(pasted("a\u{1f600}b").all().typed, ["a", "\u{1f600}", "b"], "a letter of two halves is one");
});

test("paste: what has no key is counted, not dropped without a word", () => {
  const d = pasted("a\0b\x03\x7f\x85\ud800c\udc00").all();
  assert.deepEqual([d.typed.join(""), d.missed, d.count, d.end], ["abc", 6, 3, "done"]);
  assert.match(S.pasteText({ why: "done", missed: 6, typed: 3 }), /^6 characters could not be sent/);
  assert.match(S.pasteText({ why: "done", missed: 1, typed: 3 }), /^1 character could not be sent/);
  assert.equal(S.pasteText({ why: "done", missed: 0, typed: 3 }), "");
  assert.match(S.pasteText({ why: "stopped", missed: 2, typed: 1 }), /stopped after 1 character\..*2 characters could not/);
  assert.match(S.pasteText({ why: "closed", missed: 0, typed: 40 }), /cut off after 40 characters/);
  assert.match(S.pasteText({ why: "notext", missed: 0, typed: 1 }), /takes no text/);
});

test("paste: a long text at an even pace, within what a viewer may send, and it waits for the unit", () => {
  const long = "0123456789 abcdefghij\n".repeat(5000), flow = S.flow();
  let now = 0, full = 0;
  const d = pasted(long, (did) => ({ type: (s) => { did.typed.push(s); assert.ok(flow(now, 32, 0)); }, full: () => full > 0 }));
  const step = () => { const more = d.step(); now += d.waits[d.waits.length - 1]; return more; };
  while (d.typed.length <= 70000) step();
  assert.ok(d.waits.every((ms) => ms >= 10 && ms <= 50));
  const n = d.typed.length;
  full = 1;
  for (let i = 0; i < 100; i++) step();
  assert.equal(d.typed.length, n, "nothing more while the unit does not take it");
  full = 0;
  while (step());
  assert.equal(d.typed.join(""), long);
});

test("paste: stopped, and closed in the middle: nothing is typed after it", () => {
  for (const why of ["stopped", "closed"]) {
    const d = pasted("abcdefgh");
    d.step();
    d.step();
    const n = d.typed.length;
    d.p.stop(why);
    d.p.stop("stopped");
    d.all();
    assert.equal(d.typed.length, n);
    assert.deepEqual([d.end, d.count], [why, n]);
  }
});

test("paste, VNC: key presses, Shift only round the key that needs it, all let go", () => {
  const SHIFT = 0xffe1;
  assert.deepEqual(V.strokes("a"), [[0x61, null, true], [0x61, null, false]]);
  assert.deepEqual(V.strokes("A"), [[SHIFT, "ShiftLeft", true], [0x41, null, true], [0x41, null, false], [SHIFT, "ShiftLeft", false]]);
  assert.deepEqual(V.strokes("\n"), [[0xff0d, "Enter", true], [0xff0d, "Enter", false]]);
  assert.deepEqual(V.strokes("\t"), [[0xff09, "Tab", true], [0xff09, "Tab", false]]);
  assert.equal(V.strokes("\u00e9")[0][0], 0xe9);
  assert.equal(V.strokes("\u20ac")[0][0], 0x010020ac);
  assert.equal(V.strokes("\u{1f600}")[0][0], 0x0101f600);
  const shifted = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i)).filter((c) => V.strokes(c).length === 4).join("");
  assert.equal(shifted, '!"#$%&()*+:<>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ^_{|}~');
  for (let i = 32; i < 0x250; i++) {
    const down = new Set();
    for (const [k, , on] of V.strokes(String.fromCodePoint(i))) on ? down.add(k) : assert.ok(down.delete(k));
    assert.equal(down.size, 0);
  }
});

test("the frame while text is typed: the person's keys wait, Esc stops, a key held before is let go", async () => {
  const f = await opened(), c = await f.s.ready, typed = [], seen = [];
  f.win.addEventListener("keydown", (e) => seen.push(e.key));
  f.win.addEventListener("keyup", (e) => seen.push("up " + e.key));
  const key = (type, k) => { const e = new Event(type, { cancelable: true }); e.key = k; f.win.dispatchEvent(e); };
  c.does({ text: (s) => typed.push(s), hold: () => typed.push("(let go)") });
  key("keydown", "a");
  f.page({ t: "hold", on: true });
  f.page({ t: "do", word: "text", value: "x" });
  key("keydown", "b");
  key("keyup", "a");
  key("keydown", "Escape");
  f.page({ t: "hold", on: false });
  key("keydown", "c");
  assert.deepEqual(typed, ["(let go)", "x"]);
  assert.deepEqual(seen, ["a", "up a", "c"]);
  assert.deepEqual(f.sent, [{ t: "say", word: "stop", value: undefined }]);
  assert.deepEqual(L.screenSays({ t: "say", word: "stop", value: "x" }), { word: "stop" });
  assert.deepEqual(L.screenSays({ t: "say", word: "notext" }), { word: "notext" });
});

test("gather: the messages of one key go to the unit as one", async () => {
  const f = await opened(), c = await f.s.ready;
  c.gather(() => { f.ws.send(new Uint8Array([1, 2])); f.ws.send(new Uint8Array([3])); });
  c.gather(() => {});
  f.ws.send(new Uint8Array([4]));
  assert.deepEqual(f.sent.map((m) => [m.t, bytes(m.d)]), [["data", [1, 2, 3]], ["data", [4]]]);
});

test("screen.js: the viewer's program is kept, and used only if it is what its address says", async () => {
  const { keeper } = require("../static/screen.js"), { createHash, webcrypto } = require("node:crypto");
  const sites = new Map();
  const store = {
    async open(n) {
      if (!sites.has(n)) sites.set(n, new Map());
      const m = sites.get(n);
      return { async match(u) { return m.has(u) ? new Response(m.get(u)) : undefined; }, async delete(u) { return m.delete(u); }, async put(u, r) { m.set(u, await r.arrayBuffer()); } };
    },
    async delete(n) { return sites.delete(n); }
  };
  const file = (s) => { const b = new TextEncoder().encode(s); return { b: b.buffer, url: "/static/screen/" + createHash("sha256").update(b).digest("hex").slice(0, 32) + "/v.wasm", n: b.length }; };
  const k = keeper(store, webcrypto.subtle), a = file("the first"), b = file("the second one");
  assert.equal(await k.get(a.url, a.n), null, "nothing yet");
  await k.put(a.url, a.b);
  assert.deepEqual(bytes(await k.get(a.url, a.n)), bytes(a.b));
  await k.put(b.url, b.b);
  assert.equal(await k.get(a.url, a.n), null, "only the newest is kept");
  assert.deepEqual(bytes(await k.get(b.url, b.n)), bytes(b.b));
  await k.put(a.url, b.b);
  assert.equal(await k.get(a.url, b.n), null, "not kept: not what the address says");
  const held = [...sites.values()][0];
  held.set(b.url, new TextEncoder().encode("the sec0nd one").buffer);
  assert.equal(await k.get(b.url, b.n), null, "changed since: not used");
  assert.equal(held.size, 0, "and thrown away");
  for (const none of [keeper(undefined, webcrypto.subtle), keeper(store, undefined), keeper({ open() { throw new Error("no"); }, delete() { throw new Error("no"); } }, webcrypto.subtle)]) {
    await none.put(a.url, a.b);
    assert.equal(await none.get(a.url, a.n), null, "a browser without a store, or with one that fails");
  }
});
