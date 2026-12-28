// SPDX-License-Identifier: GPL-2.0-only
// con-ng's own tests of the iLO 4's picture (webterm/screen/src/ilo4/dvc.js): streams worked out
// bit by bit from the protocol description's tables, a second decoder (reference.js) beside it,
// and hostile streams. DVC_STREAMS=N makes N of them in place of the usual number.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const DVC = require("../../../webterm/screen/src/ilo4/dvc.js");
const { ref, Bytes, Walk, random } = require("./reference.js");
const E = require("./dvc_encode.js");
const STREAMS = Number(process.env.DVC_STREAMS || 0);

// --- bits in the order in which they are read ---
const P = (s) => {
  s = s.replace(/[^01]/g, "");
  const a = new Uint8Array(Math.ceil(s.length / 8));
  for (let i = 0; i < s.length; i++) if (s[i] === "1") a[i >> 3] |= 1 << (i & 7);
  return a;
};
const B = (v, n) => v.toString(2).padStart(n, "0");
const MODE = (w, h, e = 0) => "101100" + B(w, 7) + B(h, 7) + B(e, 4);
const FW = (...b) => "10111" + b.map((v, i) => B(v, 8) + (i < b.length - 1 ? "1" : "0")).join("");
const TIMEOUT = "101101", END = FW(128);
const grey = (v, b = 5) => "000" + B(v, b), rgb = (r, g, b, k = 5) => "001" + B(r, k) + B(g, k) + B(b, k);
const more = (n) => n === 0 ? "0" : n === 1 ? "10" : n < 8 ? "11" + B(n - 2, 3) : n < 16 ? "11110" + B(n - 8, 3) : "11111" + B(n, 8);
const cat = (...a) => Uint8Array.from(a.flatMap((x) => Array.from(x)));
const SYNC = [0, 0, 0, 0, 0, 128];

const word = (n, v) => n === "header" ? "header " + [v.bpc, v.enc, v.license, v.flags] : n === "message" ? "message " + v.kind + " " + v.text : v === null ? n : n + " " + v;
function run(bytes, opt = {}) {
  const ev = [], frames = [];
  const d = new DVC({ onMode: (w, h) => ev.push("mode " + w + "x" + h), onFrame: (r) => { ev.push("frame"); frames.push(r.map((q) => [q.x, q.y, q.w, q.h])); }, onEvent: (n, v) => ev.push(word(n, v)), ageAfterCopy: opt.ageAfterCopy });
  if (!opt.cut) d.push(bytes);
  else for (let i = 0; i < bytes.length;) { const n = opt.cut(); d.push(bytes.subarray(i, i + n)); i += n; }
  return { d, ev, frames };
}
const at = (d, x, y) => { const o = (y * d.width + x) * 4; return d.pixels[o] << 16 | d.pixels[o + 1] << 8 | d.pixels[o + 2]; };
const row = (d, n) => Array.from({ length: n }, (_, x) => at(d, x, 0));
const G = (v) => Math.floor(v * 255 / 31) * 0x10101, W = 0xffffff;
const LATCHED = 38;

test("own: firmware 2.82's header, its zero bytes, the resync", () => {
  const r = run(cat([0x1d, 0x20, 0x60, 0xf0, 0x90, 0x61, 0xb5], SYNC, P(MODE(1, 1))));
  // the zero bytes are read as grey 0 twice, which latches for a moment, as the description says
  assert.deepEqual(r.ev, ["header 5,1,7,9", "refresh", "mode 16x16"]);
});

test("own: each length of a repeat", () => {
  const runs = [[1, 0], [2, 1], [3, 2], [4, 7], [5, 8], [6, 15], [7, 16], [8, 199]];
  const r = run(P(MODE(1, 1) + "0" + runs.map(([v, n]) => grey(v) + more(n)).join("")));
  const want = runs.flatMap(([v, n]) => Array(n + 1).fill(G(v)));
  assert.equal(want.length, 256);
  assert.deepEqual(Array.from({ length: 256 }, (_, i) => at(r.d, i % 16, i >> 4)), want);
});

test("own: colours by their rank, with 2, 3, 4 and 17 in the cache", () => {
  // 1 2 3 4, so 4 is the newest. Code 1 is rank 2: 2. PIXLRU1 is rank 1: 4. Code 2, rank 3: 1. Code 0: 1.
  let r = run(P(MODE(1, 1) + "0" + [1, 2, 3, 4].map((v) => grey(v) + "0").join("") + "01" + "01" + "0" + "1" + "0" + "01" + "10" + "0" + "01" + "00" + "0" + "1" + more(247)));
  assert.deepEqual(row(r.d, 9), [1, 2, 3, 4, 2, 4, 1, 1, 4].map(G));
  r = run(P(MODE(1, 1) + "0" + grey(0) + "0" + grey(31) + "0" + "01" + "0" + "1" + "0" + "01" + more(251)));
  assert.deepEqual(row(r.d, 6), [0, W, W, 0, 0, 0]);
  r = run(P(MODE(1, 1) + "0" + grey(0) + "0" + grey(31) + "0" + rgb(31, 0, 0) + "0" + "01" + "1" + "0" + "01" + "0" + more(251)));
  assert.deepEqual(row(r.d, 6), [0, W, 0xff0000, 0, 0, 0]);
  // 18 colours: the first is out. Code 15 is rank 16: 1. Then 0 may come as new, and 2 goes; rank 16 is 3.
  let s = MODE(1, 1) + "0";
  for (let i = 0; i < 18; i++) s += grey(i) + "0";
  r = run(P(s + "01" + "1111" + "0" + grey(0) + "0" + "01" + "1111" + more(235)));
  assert.deepEqual([2, 3, 4].map((x) => at(r.d, x, 1)), [G(1), 0, G(3)]);
});

test("own: 5 to 2 bits for a colour", () => {
  for (const [v, b] of [[0, 5], [1, 4], [2, 3], [3, 2]]) {
    const m = (1 << b) - 1;
    const r = run(P(FW(v, 0, 1, 0, 13) + MODE(1, 1) + "0" + rgb(m, 0, 0, b) + "0" + rgb(0, m, 0, b) + "0" + rgb(0, 0, m, b) + "0" + grey(m, b) + more(252)));
    assert.deepEqual(row(r.d, 5), [0xff0000, 0xff00, 0xff, W, W], b + " bits");
  }
});

test("own: moves, copies, no wrap, the last rows, half height", () => {
  const map = (d, w, h, H = 16) => Array.from({ length: h }, (_, y) => Array.from({ length: w }, (_, x) => at(d, x * 16, y * H) ? 1 : 0).join(""));
  let r = run(P(MODE(8, 2) + "1001" + B(5, 7) + "0" + rgb(31, 0, 0) + more(255) + "1000" + "000" + "10100" + "11" + B(2, 7) + B(1, 7) + "101010" + "000" + END));
  assert.deepEqual(map(r.d, 8, 2), ["00000101", "00110000"]);
  assert.deepEqual(r.frames, [[[0, 0, 128, 32], [80, 0, 16, 16], [112, 0, 16, 16], [32, 16, 32, 16]]]);
  r = run(P(MODE(3, 2) + "0" + grey(31) + more(255) + "101011" + B(127, 7)));
  assert.deepEqual(map(r.d, 3, 2), ["111", "000"]);
  r = run(P(MODE(1, 1, 4) + "11" + B(0, 7) + B(1, 7) + "0" + grey(31) + more(255)));
  assert.deepEqual([r.d.height, at(r.d, 0, 15), at(r.d, 0, 16), at(r.d, 15, 19)], [20, 0, W, W]);
  r = run(P(FW(0, 0, 1, 8, 13) + MODE(102, 1) + "11" + B(3, 8) + B(1, 8) + "0" + grey(31) + more(127) + "1001" + B(101, 8) + "101011" + B(255, 8)));
  assert.deepEqual([[48, 7], [48, 8], [63, 15], [64, 8], [1631, 15], [1615, 15]].map(([x, y]) => at(r.d, x, y)), [0, W, W, 0, W, 0]);
});

test("own: a colour not used in a whole block is forgotten", () => {
  const r = run(P(MODE(3, 1) + "0" + grey(0) + "0" + grey(31) + more(254) + "0" + "01" + more(255) + "0" + "1" + more(255)));
  assert.deepEqual([0, 1, 16, 32].map((x) => at(r.d, x, 0)), [0, W, W, W]);
});

test("own: copies of a block leave the colour cache as it is", () => {
  // A block of two colours, copies of it, then a block that names both by their rank.
  const two = "0" + grey(0) + "0" + grey(31) + more(254), again = "0" + "1" + "0" + "01" + more(254);
  for (const [what, copy] of [["one", "10100"], ["three", "101010" + "001"], ["five", "101011" + B(5, 7)]]) {
    const bytes = P(MODE(9, 1) + two + copy + again + FW(4)), r = run(bytes);
    assert.deepEqual(r.ev, ["mode 144x16", "power true"], what);
    // The description can be read the other way too, less likely. A saved stream of a real iLO
    // settles it: both ways can be asked for.
    assert.equal(run(bytes, { ageAfterCopy: true }).d.state, LATCHED, what + ", the other reading");
  }
});

test("own: end of frame and timeout in turn, command 9, no picture", () => {
  assert.deepEqual(run(P((END + TIMEOUT).padEnd(24, "0").repeat(5) + MODE(1, 1))).ev, ["frame", "frame", "frame", "frame", "frame", "mode 16x16"]);
  assert.deepEqual(run(P(FW(9).padEnd(16, "1") + MODE(1, 1))).ev, ["mode 16x16"]);
  const r = run(P(MODE(2, 2) + MODE(0, 0) + FW(4)));
  assert.deepEqual([r.ev, r.d.pixels.length], [["mode 32x32", "mode 0x0", "power true"], 0]);
});

test("own: a mode is told only if the size is another one", () => {
  assert.deepEqual(run(P((MODE(2, 2) + MODE(2, 2) + MODE(2, 3)).repeat(2))).ev, ["mode 32x32", "mode 32x48", "mode 32x32", "mode 32x48"]);
});

test("own: a firmware command that is not known is passed over", () => {
  assert.deepEqual(run(P(FW(14) + FW(1, 2, 3, 99) + FW(4))).ev, ["power true"]);
});

test("own: a long text is cut at 200, and what follows is read", () => {
  const r = run(P(FW(2) + B(4, 8) + (B(65, 8) + B(7, 8)).repeat(3000) + B(0, 8) + FW(4)));
  assert.deepEqual(r.ev, ["message 4 " + "A".repeat(200), "power true"]);
});

test("own: 30 zero bits are data, 31 a resync", () => {
  assert.deepEqual(run(cat([2, 3, 0, 0, 0, 1], P(MODE(1, 1)))).ev, []);
  assert.deepEqual(run(cat([2, 3, 0, 0, 0, 2], P(MODE(1, 1)))).ev, ["refresh", "mode 16x16"]);
});

test("own: power off shows the blank picture by itself; what is left over can be asked for", () => {
  let r = run(P(MODE(1, 1) + "0" + grey(31) + more(255) + END + FW(5)));
  assert.deepEqual(r.ev, ["mode 16x16", "frame", "frame", "power false"]);
  assert.deepEqual([r.frames[1], at(r.d, 0, 0)], [[[0, 0, 16, 16]], 0]);
  r = run(P(MODE(1, 1) + END + "0" + grey(31) + more(255)));
  r.d.flush();
  r.d.flush();
  assert.deepEqual(r.frames, [[[0, 0, 16, 16]], [[0, 0, 16, 16]]]);
});

test("own: a refresh is asked for when LATCHED is left, as blocks were missed", () => {
  const r = run(cat(P(MODE(1, 1) + "0" + "1"), [255, 255], SYNC, P(MODE(2, 1))));
  assert.deepEqual(r.ev, ["mode 16x16", "refresh", "mode 32x16"]);
});

test("own: a callback's exception comes out of push, and the stream goes on", () => {
  const seen = [];
  const d = new DVC({ onEvent() { throw new Error("mine"); }, onMode: (w) => seen.push(w) });
  assert.throws(() => d.push(P(FW(4) + MODE(1, 1) + TIMEOUT)), /mine/);
  d.push(P(MODE(2, 1)));
  assert.deepEqual(seen.at(-1), 32);
  assert.notEqual(d.state, LATCHED);
});

test("own: no memory for a picture: LATCHED, and size and picture still fit", () => {
  const d = new DVC({}), real = globalThis.ArrayBuffer;
  d.push(P(MODE(1, 1)));
  globalThis.ArrayBuffer = function () { throw new RangeError("none left"); };
  try { d.push(cat([0], P(MODE(100, 100)))); d.push(P(MODE(100, 100))); } finally { globalThis.ArrayBuffer = real; }
  assert.equal(d.pixels.length, d.width * d.height * 4);
});

// --- the second decoder ---
function compare(seed, count, ageAfterCopy) {
  const R = random(seed), seen = new Float64Array(48);
  let latched = 0;
  for (let i = 0; i < count; i++) {
    const w = new Walk(R, 200 + R(3000));
    ref(w, { ageAfterCopy });
    let b = w.bytes();
    if (R(3) === 0) { // damaged
      const x = Array.from(b);
      for (let k = 1 + R(3); k--;) {
        const p = R(x.length);
        if (R(2)) x[p] ^= 1 << R(8);
        else x.splice(p, R(3), ...[SYNC, [0, 0, 0, 0, 0, 0, 1], [R(256)], [0, 0, 0], [4, 0, 0, 0, 8]][R(5)]);
      }
      b = Uint8Array.from(x);
    }
    const what = `stream ${i} of seed ${seed}`, want = ref(new Bytes(b), { ageAfterCopy });
    for (const cut of [null, () => 1 + R(9)]) {
      const { d, ev } = run(b, { cut, ageAfterCopy });
      assert.deepEqual(ev, want.ev, what);
      assert.deepEqual([d.width, d.height], [want.w, want.h], what);
      const got = new Uint32Array(d.pixels.buffer, d.pixels.byteOffset, d.width * d.height);
      for (let k = 0; k < got.length; k++) {
        const v = got[k], p = want.pix[k];
        if (v !== (0xff000000 | (p & 255) << 16 | p & 0xff00 | p >> 16) >>> 0) assert.fail(`${what}: pixel ${k} is ${v.toString(16)}, not ${p.toString(16)}`);
      }
      if (!cut) d.seen.forEach((n, k) => { seen[k] += n; });
    }
    latched += want.latches;
  }
  assert.ok(latched > count / 20, "some of the streams latch");
  assert.deepEqual(Array.from(seen, (n, k) => n ? -1 : k).filter((k) => k >= 0), [35, 43], "states never entered");
}
test("own: as the second decoder, whole and cut, also where the stream is damaged", () => compare(7, STREAMS || 3000, false));
test("own: and in the other reading of the cache", () => compare(8, STREAMS || 1000, true));

// --- hostile ---
test("hostile: each frame's rectangles are inside the picture and have all that changed", () => {
  const R = random(9);
  let frames = 0;
  for (let i = 0; i < 1500; i++) {
    const w = new Walk(R, 6000, 1000), sum = { shadow: null };
    ref(w, {});
    const d = new DVC({
      onMode(a, b) { sum.shadow = new Uint32Array(a * b).fill(0xff000000); },
      onFrame(rects) {
        if (!sum.shadow) return;
        frames++;
        const pix = new Uint32Array(d.pixels.buffer, d.pixels.byteOffset, d.width * d.height);
        for (const q of rects) {
          assert.ok(q.x >= 0 && q.y >= 0 && q.w > 0 && q.h > 0 && q.x + q.w <= d.width && q.y + q.h <= d.height);
          for (let y = q.y; y < q.y + q.h; y++) sum.shadow.set(pix.subarray(y * d.width + q.x, y * d.width + q.x + q.w), y * d.width + q.x);
        }
        if (Buffer.compare(Buffer.from(sum.shadow.buffer), Buffer.from(pix.buffer, pix.byteOffset, pix.byteLength))) assert.fail("a change without a rectangle, stream " + i);
      },
    });
    d.push(w.bytes());
    d.flush();
  }
  assert.ok(frames > 1500, frames + " frames");
});

test("hostile: noise with a picture open: no exception, small buffer, and a resync always helps", () => {
  const R = random(123);
  for (let i = 0; i < (STREAMS || 60000); i++) {
    const { d } = run(cat(P(MODE(1 + R(6), R(4), R(16)) + (R(2) ? FW(R(4), 0, 0, 8, 13) : "") + FW(4)), Array.from({ length: 1 + R(200) }, () => R(4) ? R(256) : R(2) ? 0 : R(8))));
    if (d.exited) continue;
    d.push(Uint8Array.from([255, ...SYNC]));
    if (d.exited) continue;
    assert.notEqual(d.state, LATCHED, "stream " + i);
    d.push(P(MODE(2, 1, 3)));
    assert.deepEqual([d.width, d.height, d.pixels.length], [32, 19, 32 * 19 * 4], "stream " + i);
    assert.ok(d.buf.length <= 1024);
  }
});

// cost is the time for 1 KB of one thing over and over, the best of three, at the largest picture.
function cost(unit) {
  const a = P(unit.repeat(Math.ceil(8192 / unit.length)).slice(0, 8192));
  let best = Infinity;
  for (let k = 0; k < 3 && best > 5; k++) {
    const d = new DVC({});
    d.push(P(MODE(127, 100) + "0" + grey(9) + more(255) + TIMEOUT));
    d.push(new Uint8Array([]));
    const t = performance.now();
    d.push(a);
    best = Math.min(best, performance.now() - t);
  }
  return best;
}
const copy = "10100", MANY = "101011" + B(127, 7) + "11" + B(0, 7) + B(1, 7);
for (const [what, unit, most] of [["clear", FW(6), 100], ["power off", FW(5), 100], ["clear and a copy in turn", FW(6) + "11" + B(5, 7) + B(5, 7) + copy, 600], ["another mode each time", MODE(127, 100) + MODE(126, 100), 100],
  ["another mode and a copy", MODE(127, 100) + copy + MODE(126, 100) + copy, 600], ["127 copies", MANY, 600], ["end of frame", END, 50], ["ack", FW(16), 50], ["the same mode", MODE(127, 100), 50]]) {
  test("hostile: 1 KB of nothing but: " + what, (t) => {
    const ms = cost(unit);
    t.diagnostic(ms.toFixed(1) + " ms");
    assert.ok(ms < most, `${ms.toFixed(0)} ms, at most ${most} are allowed`);
  });
}

test("speed: an ordinary screen of text, a very full one, and noise", (t) => {
  const R = random(5);
  const letters = Array.from({ length: 64 }, () => {
    const a = Array(16).fill(0);
    for (let k = 0; k < 3; k++) if (R(2)) a[3 + R(10)] |= 0x7e; else { const x = 1 << 1 + R(6); for (let y = 3; y < 13; y++) a[y] |= x; }
    return a;
  });
  const encode = (f) => {
    const packed = new Uint32Array(1600 * 900);
    for (let y = 0; y < 900; y++) for (let x = 0; x < 1600; x++) packed[y * 1600 + x] = f(x, y);
    return E.encodePacked({ width: 1600, height: 900, packed, bpcValue: 0, flags: 0, license: 1, enc: 0 });
  };
  const text = (longest) => {
    const lines = Array.from({ length: 57 }, () => { const n = R(longest + 1); return Array.from({ length: 200 }, (_, x) => x < n ? R(64) : -1); });
    return encode((x, y) => { const c = lines[y >> 4][x >> 3]; return c >= 0 && letters[c][y & 15] >> (x & 7) & 1 ? 0x5294 : 0; });
  };
  for (const [what, bytes, most] of [["ordinary", text(40), 50], ["very full", text(400), 200], ["noise", encode(() => R(32768)), 5000]]) {
    const times = Array.from({ length: 5 }, () => { const d = new DVC({}), a = performance.now(); d.push(bytes); assert.notEqual(d.state, LATCHED); return performance.now() - a; });
    t.diagnostic(`${what}: ${bytes.length} bytes, first ${times[0].toFixed(1)} ms, best ${Math.min(...times).toFixed(1)} ms`);
    assert.ok(Math.min(...times) < most, what);
  }
});
