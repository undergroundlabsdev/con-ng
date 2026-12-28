// SPDX-License-Identifier: GPL-2.0-only
// The iLO 4's viewer in its frame (webterm/screen/src/ilo4.js), with a window that has only what
// it uses, and a clock of the test's.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const DVC = require("../../../webterm/screen/src/ilo4/dvc.js");
const Input = require("../../../webterm/screen/src/ilo4/input.js");
const { start } = require("../../../webterm/screen/src/ilo4.js");

const P = (s) => {
  s = s.replace(/[^01]/g, "");
  const a = new Uint8Array(Math.ceil(s.length / 8));
  for (let i = 0; i < s.length; i++) if (s[i] === "1") a[i >> 3] |= 1 << (i & 7);
  return a;
};
const B = (v, n) => v.toString(2).padStart(n, "0"), TIMEOUT = "101101";
const line = (...parts) => { // each part ends at a byte
  const all = parts.map((p) => Array.from(P(p + TIMEOUT)));
  return Uint8Array.from(all.flat());
};
const MODE = (w, h) => "101100" + B(w, 7) + B(h, 7) + "0000", FW = (...b) => "10111" + b.map((v, i) => B(v, 8) + (i < b.length - 1 ? "1" : "0")).join("");
const HEADER = FW(0, 0, 7, 9, 13), grey = (v) => "0" + "000" + B(v, 5) + "1111111111111", WHITE = grey(31), END = FW(128), CLEAR = FW(6);
const LATCH = Uint8Array.from([2, 255, 255]), SYNC = Uint8Array.from([0, 0, 0, 0, 0, 128]);

class El extends EventTarget {
  constructor(tag) { super(); this.tag = tag; this.style = {}; this.children = []; this.hidden = false; this.clientWidth = 800; this.clientHeight = 300; this.focused = 0; this.puts = []; this.width = 300; this.height = 150; }
  append(...c) { this.children.push(...c); }
  focus() { this.focused++; }
  setPointerCapture() {}
  getContext() { return { putImageData: (im, x, y, ...r) => this.puts.push(r) }; }
  getBoundingClientRect() { return { left: 10, top: 20, width: 80, height: 40 }; }
}
function viewer(options = {}, platform = "Linux x86_64") {
  const f = { said: [], sent: [], closed: 0, time: 0, timers: [], frames: [], stage: new El("div"), posted: 0 };
  const win = new EventTarget(), doc = new EventTarget();
  Object.assign(doc, { hidden: false, head: new El("head"), getElementById: () => f.stage, createElement: (t) => new El(t) });
  let n = 0;
  const timer = (fn, ms, every) => { f.timers.push({ id: ++n, at: f.time + Math.max(0, ms || 0), fn, every }); return n; };
  Object.assign(win, {
    document: doc, navigator: { platform }, performance: { now: () => f.slow ? f.time += f.slow : f.time }, focus() { f.windowFocus = true; },
    setTimeout: (fn, ms) => timer(fn, ms), setInterval: (fn, ms) => timer(fn, ms, ms),
    clearTimeout: (id) => { f.timers = f.timers.filter((t) => t.id !== id); }, clearInterval: (id) => win.clearTimeout(id),
    requestAnimationFrame: (fn) => { f.frames.push(fn); }, ImageData: class { constructor(p, w, h) { assert.equal(p.length, w * h * 4); this.p = p; } },
    MessageChannel: class { constructor() { this.port1 = {}; this.port2 = { postMessage: () => { f.posted++; timer(() => this.port1.onmessage({}), 0); } }; } },
  });
  f.win = win; f.doc = doc;
  // pass lets time go by, in order; draw is the browser's next picture
  f.pass = (ms) => {
    const to = f.time + ms;
    for (;;) {
      const t = f.timers.filter((q) => q.at <= to).sort((a, b) => a.at - b.at || a.id - b.id)[0];
      if (!t) break;
      f.time = Math.max(f.time, t.at);
      if (t.every) t.at += t.every; else f.timers = f.timers.filter((q) => q !== t);
      t.fn();
    }
    f.time = Math.max(f.time, to);
  };
  f.draw = () => f.frames.splice(0).forEach((g) => g());
  class Socket extends EventTarget { send(b) { assert.ok(b instanceof Uint8Array); f.sent.push(Array.from(b)); } close() { f.closed++; } }
  const c = { Socket: class extends Socket { constructor(u) { super(u); f.ws = this; } }, options, say: (w, v) => f.said.push(v ? [w, v.w, v.h] : w), does: (o) => { f.does = o; } };
  start(win, c, DVC, Input);
  f.canvas = f.stage.children[0]; f.note = f.stage.children[1];
  f.data = (...b) => b.forEach((x) => f.ws.dispatchEvent(Object.assign(new Event("message"), { data: Uint8Array.from(x).buffer })));
  const event = (type, v) => Object.assign(new Event(type, { cancelable: true }), v);
  f.key = (type, code, v) => { const e = event(type, { code, key: "", repeat: false, ...v }); win.dispatchEvent(e); return e.defaultPrevented; };
  f.pointer = (type, v) => { const e = event(type, { clientX: 10, clientY: 20, buttons: 0, pointerId: 1, deltaMode: 0, ...v }); f.canvas.dispatchEvent(e); return e.defaultPrevented; };
  f.take = () => f.sent.splice(0);
  return f;
}
function opened(options, platform) {
  const f = viewer(options, platform);
  f.data(line(HEADER, MODE(50, 25)));
  f.pass(0);
  f.draw();
  f.pass(6000);
  f.draw();
  f.take();
  return f;
}
const A = [1, 0, 4, 0, 0, 0, 0, 0], NONE = [1, 0, 0, 0, 0, 0, 0, 0];

test("frame: starts, asks for the picture, says its size, draws what changed once", () => {
  const f = viewer();
  assert.deepEqual([f.said, f.canvas.hidden, f.note.hidden], [["ready"], true, true]);
  f.data(line(HEADER, MODE(50, 25)));
  f.pass(0);
  assert.deepEqual(f.take(), [[3]]);
  f.draw();
  assert.deepEqual([f.said, f.canvas.width, f.canvas.height, f.canvas.puts], [["ready", ["size", 800, 400]], 800, 400, [[0, 0, 800, 400]]]);
  assert.deepEqual([f.canvas.style.width, f.canvas.style.height], ["600px", "300px"]);
  f.pass(300);
  f.draw();
  f.does.real();
  assert.deepEqual([f.canvas.style.width, f.stage.style.overflow], ["800px", "auto"]);
  f.canvas.puts = [];
  for (let k = 0; k < 9; k++) f.data(line(grey(k), END));
  assert.equal(f.frames.length, 1);
  f.draw();
  assert.equal(f.canvas.puts.length, 9);
  f.canvas.puts = [];
  for (let k = 0; k < 100; k++) f.data(line("11" + B(k % 50, 7) + B(3 + k % 7, 7), grey(k % 32), END));
  f.draw();
  assert.ok(f.canvas.puts.length > 0 && f.canvas.puts.length <= 64, f.canvas.puts.length + " places");
});

test("frame: what came without an end of the frame is drawn when the line is quiet", () => {
  const f = opened();
  f.canvas.puts = [];
  f.data(line(WHITE));
  f.pass(100);
  f.draw();
  assert.equal(f.canvas.puts.length, 0);
  f.pass(100);
  f.draw();
  assert.deepEqual(f.canvas.puts, [[0, 0, 16, 16]]);
});

test("frame: power off clears the picture at once and says so, power on takes the words away", () => {
  const f = opened();
  f.data(line(WHITE, END));
  f.draw();
  f.canvas.puts = [];
  f.data(line(FW(5)));
  f.draw();
  assert.deepEqual([f.canvas.puts, f.note.textContent, f.note.hidden], [[[0, 0, 800, 400]], "The server is switched off.", false]);
  f.data(line(FW(4)));
  f.draw();
  assert.equal(f.note.hidden, true);
  f.data(line(MODE(0, 0)));
  f.draw();
  assert.deepEqual([f.canvas.hidden, f.note.textContent], [true, "The iLO sends no picture."]);
});

test("frame: the iLO's words, as text, for 15 s", () => {
  const f = opened();
  f.data(line(FW(2) + B(4, 8) + [..."<b>Hi"].map((ch) => B(ch.charCodeAt(0), 8)).join("") + B(0, 8)));
  f.draw();
  assert.equal(f.note.textContent, "The iLO says: <b>Hi");
  f.pass(15000);
  f.draw();
  assert.equal(f.note.hidden, true);
});

test("frame: answers the iLO, once each", () => {
  const f = opened();
  f.data(line(FW(16), FW(16)));
  assert.deepEqual(f.take(), [[4], [4]]);
});

test("frame: asks for the full picture after LATCHED and while it lasts, 5 s apart at least", () => {
  const f = opened();
  f.data(LATCH, SYNC, LATCH, SYNC, LATCH);
  f.pass(0);
  assert.deepEqual(f.take(), [[3]]);
  f.pass(4999);
  assert.deepEqual(f.take(), []);
  f.pass(1);
  assert.deepEqual(f.take(), [[3]]);
  f.pass(20000);
  assert.ok(f.sent.length >= 3 && f.sent.length <= 4 && f.sent.every((m) => m[0] === 3), JSON.stringify(f.sent));
  f.data(SYNC);
  f.pass(6000);
  f.take();
  f.pass(60000);
  assert.deepEqual(f.take(), []);
});

test("frame: ends when the iLO closes, or wants a cipher; no key goes out after that", () => {
  for (const [what, bytes, word] of [["exit", FW(1), "exit"], ["cipher", FW(1, 12), "cipher"], ["a second header", FW(0, 2, 7, 9, 13), "cipher"]]) {
    const f = opened();
    f.data(line(FW(0, 12)));
    assert.equal(f.closed, 0);
    f.key("keydown", "KeyA");
    assert.deepEqual(f.take(), [A]);
    f.data(line(bytes, FW(16)));
    assert.deepEqual([f.said.at(-1), f.closed], [word, 1], what);
    f.key("keyup", "KeyA");
    f.win.dispatchEvent(new Event("blur"));
    f.pointer("pointerdown", { buttons: 1 });
    f.does.cad();
    f.pass(20000);
    assert.deepEqual(f.take(), [], what);
  }
});

test("frame: no key and no mouse before the header", () => {
  const f = viewer();
  assert.equal(f.key("keydown", "KeyA"), true);
  f.pointer("pointerdown", { buttons: 1 });
  f.does.cad();
  f.win.dispatchEvent(new Event("blur"));
  f.pass(1000);
  assert.deepEqual(f.take(), []);
});

test("frame: view only sends the requests and the answers, nothing else, and leaves the page its keys", () => {
  const f = opened({ view: true });
  assert.equal(f.key("keydown", "KeyA"), false);
  f.key("keyup", "KeyA");
  f.pointer("pointerdown", { buttons: 1 });
  f.pointer("pointermove", { clientX: 50 });
  assert.equal(f.pointer("wheel", { deltaY: 100 }), false);
  f.does.cad();
  f.win.dispatchEvent(new Event("blur"));
  f.data(line(FW(16)), LATCH, SYNC);
  f.pass(6000);
  assert.deepEqual(f.take(), [[4], [3]]);
});

test("frame: keys, no repeats, all up when the focus is lost", () => {
  const f = opened();
  assert.equal(f.key("keydown", "KeyA"), true);
  f.key("keydown", "KeyA", { repeat: true });
  assert.deepEqual(f.take(), [A]);
  f.win.dispatchEvent(new Event("blur"));
  assert.deepEqual(f.take(), [NONE]);
  f.key("keyup", "KeyA");
  assert.deepEqual(f.take(), []);
  f.pointer("pointerdown", { buttons: 1 });
  f.take();
  f.doc.hidden = true;
  f.doc.dispatchEvent(new Event("visibilitychange"));
  const [k, m] = f.take();
  assert.deepEqual([k, m[0], m[7]], [NONE, 2, 0]);
});

test("frame: Ctrl+Alt+Del, and the keys meanwhile come after it", () => {
  const f = opened(), CAD = [[1, 5, 0x4c, 0, 0, 0, 0, 0], [1, 5, 0, 0, 0, 0, 0, 0], NONE];
  f.does.cad();
  f.pass(0);
  f.does.cad(); // again: not before it is through
  f.key("keydown", "KeyA");
  f.key("keyup", "KeyA");
  f.key("keydown", "KeyA");
  assert.deepEqual(f.take(), [CAD[0]]);
  f.pass(249);
  assert.deepEqual(f.take(), []);
  f.pass(1);
  assert.deepEqual(f.take(), [CAD[1], CAD[2], A, NONE, A]);
  f.does.cad();
  f.key("keydown", "KeyB");
  f.win.dispatchEvent(new Event("blur"));
  f.pass(300);
  assert.deepEqual(f.take(), CAD);
});

test("frame: what Windows and macOS do with some keys", () => {
  let f = opened({}, "Win32");
  f.key("keyup", "PrintScreen");
  assert.deepEqual(f.take(), [[1, 0, 0x46, 0, 0, 0, 0, 0], NONE]);
  f.key("keydown", "ControlLeft", { key: "Control" });
  f.key("keydown", "AltRight", { key: "AltGraph" });
  assert.deepEqual(f.take().map((m) => m[1]), [0x01, 0, 0x40]);
  f.key("keyup", "ControlLeft", { key: "Control" });
  f.key("keyup", "AltRight", { key: "AltGraph" });
  assert.deepEqual(f.take(), [NONE]);
  f = opened({}, "MacIntel");
  f.key("keydown", "CapsLock");
  f.key("keyup", "CapsLock");
  assert.deepEqual(f.take().map((m) => m[2]), [0x39, 0, 0x39, 0]);
});

test("frame: the mouse in the iLO's measure, 30 a second, buttons at once", () => {
  const f = opened(), of = (m) => { const v = new DataView(Uint8Array.from(m).buffer); return [v.getUint16(1, true), v.getUint16(3, true), v.getInt8(5), v.getInt8(6), m[7], v.getInt8(8)]; };
  f.pointer("pointermove", { clientX: 50, clientY: 40 }); // the middle of 80 x 40 at 10, 20
  f.pass(0);
  assert.deepEqual(f.take().map(of), [[1500, 1500, 127, -128, 0, 0]]);
  for (let k = 0; k < 33; k++) { f.pointer("pointermove", { clientX: 50 + k / 10, clientY: 39 }); f.pass(1); }
  assert.deepEqual(f.take().map(of), [[1620, 1425, 32, 10, 0, 0]]); // to the right and up: both positive
  f.pointer("pointerdown", { clientX: 50, clientY: 40, buttons: 1 });
  f.pointer("pointermove", { clientX: 50, clientY: 40, buttons: 3 });
  f.pointer("pointerup", { clientX: 50, clientY: 40, buttons: 2 });
  f.pointer("pointercancel", { clientX: 50, clientY: 40, buttons: 2 });
  assert.deepEqual(f.take().map((m) => m[7]), [1, 3, 2, 0]);
  f.pointer("pointermove", { clientX: -500, clientY: 5000 });
  f.pass(40);
  assert.deepEqual(of(f.take()[0]).slice(0, 2), [0, 2992]);
  assert.equal(f.stage.focused, 1);
});

test("frame: the wheel: up is positive at the iLO, a notch is 120, five at once at most", () => {
  const f = opened(), wheel = (v) => { f.pointer("wheel", v); return f.take().map((m) => m[8] << 24 >> 24); };
  assert.deepEqual(wheel({ deltaY: -100 }), [120]);
  assert.deepEqual(wheel({ deltaY: 100 }), [-120]);
  assert.deepEqual(wheel({ deltaY: 3, deltaMode: 1 }), [-120]);
  assert.deepEqual(wheel({ deltaY: 40 }), []);
  assert.deepEqual(wheel({ deltaY: 40 }), []);
  assert.deepEqual(wheel({ deltaY: 40 }), [-120]);
  assert.deepEqual(wheel({ deltaY: 1e9 }), Array(5).fill(-120));
  assert.deepEqual(wheel({ deltaY: -30 }).length, 0);
});

test("frame: a stream that costs much is read in turns of 8 ms", () => {
  const f = opened(), flood = P((CLEAR + "10100").repeat(3000));
  f.slow = 2; // each look at the clock: 2 ms
  let turns = 0;
  f.data(flood);
  while (f.timers.some((t) => !t.every && t.at <= f.time)) { const t = f.time; f.timers.filter((q) => !q.every && q.at <= f.time).forEach((q) => { f.timers = f.timers.filter((r) => r !== q); q.fn(); }); assert.ok(f.time - t <= 12, `${f.time - t} ms`); turns++; }
  assert.ok(turns > 50, turns + " turns");
  assert.equal(f.said.includes("failed"), false);
  f.slow = 0;
  // hidden, a timer would come once a second only
  f.doc.hidden = true;
  f.slow = 9;
  f.data(P(CLEAR.repeat(100)));
  assert.equal(f.posted, 1);
});

test("frame: what waits is bounded, in bytes and in number", () => {
  for (const [size, most] of [[65536, 65], [1, 8200]]) {
    const f = opened();
    f.slow = 100;
    f.data(new Uint8Array(100)); // its rest waits
    let n = 0;
    while (!f.said.includes("failed") && n < 1e5) { f.data(new Uint8Array(size)); n++; }
    assert.ok(n <= most && n > most / 2, `${n} messages of ${size}`);
    assert.equal(f.closed, 1);
  }
});
