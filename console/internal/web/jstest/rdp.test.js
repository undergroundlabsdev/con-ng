// SPDX-License-Identifier: GPL-2.0-only
// The frame's side of the RDP viewer and its Worker (internal/webterm/screen/src).
const test = require("node:test"), assert = require("node:assert");
const R = require("../../webterm/screen/src/rdp.js"), W = require("../../webterm/screen/src/rdp-worker.js");

const key = (code, more) => Object.assign({ code, repeat: false, ctrlKey: false }, more);

test("keys: scan codes by place, extended ones, and the odd ones", () => {
  const k = R.keys();
  for (const [code, c] of [["KeyA", 0x1e], ["KeyP", 0x19], ["KeyM", 0x32], ["Digit1", 2], ["Digit0", 11], ["F1", 0x3b], ["F10", 0x44], ["F12", 0x58], ["F13", 0x64], ["F23", 0x6e],
    ["IntlBackslash", 0x56], ["AltRight", 0xe038], ["Delete", 0xe053], ["NumpadEnter", 0xe01c], ["Slash", 0x35]]) {
    assert.deepEqual(k.on(key(code), true), [[c, true]], code);
    assert.deepEqual(k.on(key(code), false), [[c, false]], code);
  }
  assert.equal(new Set(Object.values(R.KEYS)).size, Object.keys(R.KEYS).length - 2, "no code twice but Meta and OS");
  assert.deepEqual(k.on(key("Pause"), true), [[0x1d, true], [0x45, true], [0x45, false], [0x1d, false]]);
  assert.deepEqual(k.on(key("Pause", { ctrlKey: true }), true), [[0xe046, true], [0xe046, false]]);
  assert.deepEqual(k.on(key("Pause"), false), []);
  assert.deepEqual(k.on(key("PrintScreen"), false), [[0xe037, true], [0xe037, false]], "only its end is told");
  k.on(key("PrintScreen"), true);
  assert.deepEqual(k.on(key("PrintScreen"), false), [[0xe037, false]]);
  assert.deepEqual(k.on(key("KeyA", { repeat: true }), true), [[0x1e, true]], "a held key repeats");
  for (const c of ["ShiftLeft", "CapsLock"]) assert.deepEqual(k.on(key(c, { repeat: true }), true), [], c);
  assert.equal(k.on(key("MetaLeft"), false), null, "all go up");
  for (const c of ["toString", "", "Unidentified", "__proto__"]) assert.deepEqual(k.on(key(c), true), []);
});

test("the wheel: notches out of lines, pages and points", () => {
  const w = R.wheel();
  assert.equal(w("y", 100, 0), 1);
  assert.equal(w("y", 3, 1), 1);
  assert.equal(w("y", 1, 2), 3);
  let n = 0;
  for (let i = 0; i < 100; i++) n += w("y", 4, 0);
  assert.equal(n, 4, "a touchpad's small steps add up");
  w("y", 90, 0);
  assert.equal(w("y", -90, 0), 0, "the other way starts anew");
  assert.equal(w("x", 1e9, 0), 10);
});

test("patience: one call, the start, what waits, and a computer that slept", () => {
  const p = R.patience(), at = (from, to) => { for (let t = from; t <= to; t += 500) if (p.late(t)) return t; return 0; };
  p.sent(0, 0);
  assert.equal(at(0, 29500), 0, "the start may take 30 s");
  p.done(29600, 0);
  assert.equal(at(30000, 60000), 0, "nothing is asked");
  p.sent(60000, 100);
  p.sent(64000, 100);
  assert.equal(at(60500, 64500), 0);
  p.done(64600, 100);
  assert.equal(at(65000, 69500), 0, "the second call's time starts when the first is done");
  assert.equal(at(69700, 80000) > 0, true, "more than 5 s");
  const q = R.patience();
  q.sent(0, 0); q.done(1, 0); q.late(1000); q.sent(1000, 5);
  assert.equal(q.late(4000000), false, "slept");
  assert.equal(q.late(4002000), false);
  q.sent(4002000, 17 << 20);
  assert.equal(q.late(4002100), true, "too much waits");
});

test("patience: a call without an end is ended in a hidden tab too, whose timers run once a minute", () => {
  const p = R.patience();
  p.late(0);
  p.sent(100, 0); p.done(200, 0); // the start
  p.sent(300, 50);
  let looks = 0;
  for (let t = 60000; looks < 60; t += 60000) { looks++; if (p.late(t)) break; }
  assert.ok(looks >= 5 && looks <= 6, looks + " looks");
  // calls that do end, each looked at once: nothing adds up
  const q = R.patience();
  q.sent(0, 0); q.done(1, 0);
  for (let t = 60000; t < 60000 * 60; t += 60000) { q.sent(t - 10, 1); assert.equal(q.late(t), false); q.done(t + 10, 1); }
});

test("place and desktop", () => {
  assert.deepEqual(R.place(150, 60, { left: 100, top: 50, width: 400, height: 300 }, 800, 600), [100, 20]);
  assert.deepEqual(R.place(-5, 9999, { left: 0, top: 0, width: 400, height: 300 }, 800, 600), [0, 599]);
  assert.deepEqual(R.desktop(1283, 767), { w: 1280, h: 766 });
  assert.deepEqual(R.desktop(100, 9000), { w: 640, h: 4096 });
});

// worker is the Worker's work with a viewer of the test's own.
function worker(calls, grown) {
  const out = [], logs = console.error;
  let page;
  const memory = { buffer: { byteLength: grown || 1 << 20 } };
  function Rdp(p, w, h) { page = p; this.size = [w, h]; }
  for (const f in calls) Rdp.prototype[f] = function (...a) { return calls[f](page, ...a); };
  const run = W.make(async () => ({ memory, Rdp }), (m) => out.push(m));
  return { out, run: async (m) => { console.error = () => {}; try { await run(m); } finally { console.error = logs; } return out[out.length - 1]; } };
}
const start = { t: "start", width: 800, height: 600 };

test("the Worker: one answer for each call, its parts together", async () => {
  const w = worker({ feed(p, b) { p.send(b); p.send(b); p.size(4, 2); p.draw(new Uint8Array(16).fill(7), 1, 0, 2, 2); p.pointerPlain(true); p.pointerPlain(false); } });
  assert.deepEqual(await w.run(start), { t: "done", out: [] });
  const m = await w.run({ t: "call", f: "feed", a: [new Uint8Array([1, 2])] });
  assert.deepEqual([...new Uint8Array(m.out[0])], [1, 2, 1, 2]);
  assert.equal(m.out.length, 1);
  assert.deepEqual(m.size, { w: 4, h: 2 });
  assert.equal(m.pointer, false);
  assert.deepEqual([m.part.x, m.part.y, m.part.w, m.part.h, m.part.d.byteLength], [1, 0, 2, 2, 16]);
  const next = await w.run({ t: "call", f: "feed", a: [new Uint8Array(1)] });
  assert.equal(next.part, undefined, "the last part is not drawn yet");
  assert.equal((await w.run({ t: "drawn" })).t, "more");
  assert.equal(w.out.length, 4);
});

test("the Worker: a trap, too much memory, too many answers and an end are the last thing", async () => {
  for (const [f, grown, why] of [[() => { throw new Error("unreachable"); }, 0, "broken"], [() => { throw new Error("unreachable"); }, 255 << 20, "heavy"],
    [(p) => { for (;;) p.send(new Uint8Array(60000)); }, 0, "heavy"], [(p) => p.ended("over", 5, ""), 0, "over"], [(p) => p.ended("broken", 0, "x"), 0, "broken"]]) {
    const w = worker({ feed: f }, grown);
    await w.run(start);
    const m = await w.run({ t: "call", f: "feed", a: [] });
    assert.deepEqual(m.over, { why, reason: why === "over" ? 5 : 0 });
    await w.run({ t: "call", f: "feed", a: [] });
    assert.equal(w.out.length, 2, "nothing comes after it");
  }
});

test("the Worker: a server that takes no text as keys is said, one that does is not", async () => {
  const got = [], w = worker({ text(p, s) { got.push(s); return s !== "x"; }, key() { return false; } });
  await w.run(start);
  assert.equal((await w.run({ t: "call", f: "text", a: ["\u20ac"] })).notext, undefined);
  assert.equal((await w.run({ t: "call", f: "key", a: [1, true] })).notext, undefined);
  assert.equal((await w.run({ t: "call", f: "text", a: ["x"] })).notext, true);
  assert.deepEqual(got, ["\u20ac", "x"]);
});
