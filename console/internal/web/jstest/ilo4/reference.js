// SPDX-License-Identifier: GPL-2.0-only
// A second decoder of the iLO 4's picture, for the tests only: written by another hand than
// dvc.js, from the protocol description's tables alone (section 5), slow and plain. The colour
// cache is a list in the order of use; a block is a loop, not a table of states.
//
//   ref(source, {ageAfterCopy})  -> {ev, w, h, pix, latched, latches}
//   Bytes(bytes)                 a source: a stream as it comes from the iLO
//   Walk(R, bits, bigger)        a source that makes a stream: it answers each question at random, so that
//                                the stream makes sense; .bytes() is what was made
"use strict";
class End extends Error {}
class Resync extends Error {}
class Latch extends Error {}

class Bytes {
  constructor(b) { this.b = b; this.p = 0; this.cur = []; this.zeros = 0; }
  load() {
    if (this.p >= this.b.length) throw new End();
    let v = this.b[this.p++];
    const bits = Array.from({ length: 8 }, (_, i) => v >> i & 1), lead = v ? bits.indexOf(1) : 8;
    if (this.zeros + lead > 30) {
      while (v === 0) {
        if (this.p >= this.b.length) throw new End();
        v = this.b[this.p++];
      }
      this.zeros = 0;
      this.cur = [];
      throw new Resync();
    }
    this.zeros = v ? 7 - bits.lastIndexOf(1) : this.zeros + 8;
    this.cur = bits;
  }
  get(n) {
    let c = 0;
    while (n--) {
      if (!this.cur.length) this.load();
      c = c * 2 + this.cur.shift();
    }
    return c;
  }
  align() { this.cur = []; }
}

function ref(src, opt = {}) {
  const o = { ev: [], w: 0, h: 0, pix: null, latched: false, latches: 0 };
  let bpc = 5, flags = 0, half = false, rows = 16, cache = [], x = 0, y = 0, n = 0, last = 0, timeout = false;
  const block = new Array(256).fill(0);
  const get = (k, what) => src.get(k, what, { cache, left: 16 * rows - n, bpc, w: o.w, h: o.h });
  const latch = () => { throw new Latch(); };
  const age = () => { cache = cache.filter((c) => c.k > 0); cache.forEach((c) => c.k--); };
  const setHalf = () => { half = o.w > 1616 && !!(flags & 8); rows = half ? 8 : 16; };
  const put = () => {
    for (let r = 0; r < rows; r++) for (let c = 0; c < 16; c++) {
      const X = x * 16 + c, Y = y * rows + r;
      if (X < o.w && Y < o.h) o.pix[Y * o.w + X] = block[r * 16 + c];
    }
    x++;
  };
  const copies = (k) => { while (k--) { put(); if (opt.ageAfterCopy) age(); } };
  const emit = (k = 1) => { while (k--) { if (n >= 16 * rows) latch(); block[n++] = last; } };
  const add = (r, g, b) => {
    const id = r << 2 * bpc | g << bpc | b, full = (v) => Math.floor(v * 255 / ((1 << bpc) - 1));
    if (cache.some((c) => c.id === id)) latch();
    if (cache.length === 17) cache.pop();
    last = full(r) << 16 | full(g) << 8 | full(b);
    cache.unshift({ id, k: 1, rgb: last });
    emit();
  };
  const use = (rank) => {
    if (cache.length === 1) rank = 0;
    if (rank >= cache.length) latch();
    const [c] = cache.splice(rank, 1);
    cache.unshift(c);
    c.k = 1;
    last = c.rgb;
    emit();
  };
  const repeat = () => {
    if (!get(1, "RPT1")) return emit();
    const a = get(3, "STD1");
    emit(a < 6 ? a + 2 : a === 6 ? get(3, "STD2") + 8 : get(8, "NSTD"));
  };
  const blank = () => { if (o.pix) o.pix.fill(0); };

  function picture() {
    for (n = 0; ;) {
      if (n === 16 * rows) { put(); age(); return; }
      if (get(1, "PIXELS")) {
        const more = get(1, "LRU"); // read before the pixel is drawn
        use(1);
        if (more) repeat();
      } else if (!get(1, "FAN")) {
        if (get(1, "SPEC")) {
          const r = get(bpc, "R"), g = get(bpc, "G");
          add(r, g, get(bpc, "B:" + r + ":" + g));
        } else { const v = get(bpc, "GREY"); add(v, v, v); }
        if (get(1, "RPT")) repeat();
      } else if (cache.length <= 1) latch();
      else if (cache.length === 2) {
        const more = get(1, "LRU");
        use(0);
        if (more) repeat();
      } else {
        const c = cache.length, v = get(c === 3 ? 1 : c <= 5 ? 2 : c <= 9 ? 3 : 4, "CODE");
        use(v ? v + 1 : 0);
        if (get(1, "RPT")) repeat();
      }
    }
  }
  function command() {
    const place = half ? 8 : 7;
    if (get(1, "CMD")) { x = get(place, "MX"); y = get(place, "MY"); timeout = false; return; }
    if (!get(1, "CMD0")) { x = get(1, "CMDX") ? get(place, "LX") : x + get(3, "SX") + 1 & 127; timeout = false; return; }
    if (!get(1, "EXT")) {
      copies(!get(1, "BR") ? 1 : !get(1, "BR1") ? get(3, "BSTD") + 2 : get(place, "BN"));
      timeout = false;
      return;
    }
    if (!get(1, "EXT1")) {
      if (get(1, "EXT2")) { src.align(); if (timeout) latch(); timeout = true; return; }
      timeout = false;
      const w = get(7, "MW") * 16, h = get(7, "MH") * 16 + get(4, "ME");
      if (w > 2560 || h > 1600) latch();
      if (w !== o.w || h !== o.h) { o.w = w; o.h = h; o.pix = new Int32Array(w * h); o.ev.push("mode " + w + "x" + h); }
      setHalf();
      x = y = 0;
      cache = [];
      return;
    }
    timeout = false;
    const p = [];
    do { p.push(get(8, "FW")); if (p.length > 16) latch(); } while (get(1, "CORP"));
    const op = p.pop();
    if (op === 1) { o.ev.push("exit"); throw new End(); }
    if (op === 2) {
      const kind = get(8, "PK");
      let t = "", c;
      while ((c = get(8, "PC"))) if (c >= 32 && c < 127 && t.length < 200) t += String.fromCharCode(c);
      o.ev.push("message " + kind + " " + t);
    }
    if (op === 4) o.ev.push("power true");
    if (op === 5) { blank(); o.ev.push("frame", "power false"); }
    if (op === 6) blank();
    if (op === 9) src.align();
    if (op === 11) bpc = 5 - ((p[0] || 0) & 3);
    if (op === 12) o.ev.push("cipher " + (p[0] || 0));
    if (op === 13) { bpc = 5 - ((p[0] || 0) & 3); flags = p[3] || 0; setHalf(); o.ev.push("header " + [bpc, p[1] || 0, p[2] || 0, flags]); }
    if (op === 16) o.ev.push("ack");
    if (op === 128) o.ev.push("frame");
  }

  try {
    for (;;) {
      try {
        for (;;) {
          if (src.full && src.full()) return o;
          if (get(1, "START")) command();
          else { timeout = false; picture(); }
        }
      } catch (e) {
        if (e instanceof Latch) {
          o.latched = true;
          o.latches++;
          if (src.full) return o;
          try {
            for (let k = 1; ; k++) { get(1, "L"); if (k === 32768) o.ev.push("refresh"); }
          } catch (f) { if (!(f instanceof Resync)) throw f; }
          o.ev.push("refresh"); // what was missed meanwhile
          o.latched = false;
        } else if (!(e instanceof Resync)) throw e;
        cache = [];
        x = y = n = 0;
        timeout = false;
      }
    }
  } catch (e) {
    if (!(e instanceof End)) throw e;
  }
  return o;
}

// random makes R(n), a number below n, always the same ones from one seed.
function random(seed) {
  let s = seed | 0;
  return (n) => { s ^= s << 13; s ^= s >>> 17; s ^= s << 5; return (s >>> 0) % n; };
}

class Walk {
  constructor(R, bits, wide = 5) { this.R = R; this.o = []; this.bits = bits; this.wide = wide; this.modes = 0; this.q = []; this.letters = 0; this.zeros = 0; }
  full() { return this.o.length > this.bits; }
  push(b) { this.o.push(b); this.zeros = b ? 0 : this.zeros + 1; }
  align() { while (this.o.length % 8) this.push(1); }
  bytes() {
    this.align();
    const a = new Uint8Array(this.o.length / 8);
    this.o.forEach((b, j) => { a[j >> 3] |= b << (j & 7); });
    return a;
  }
  get(n, what, c) {
    let v = this.pick(1 << n, what, c);
    if (this.zeros > 14 && v === 0 && ["MX", "MY", "LX", "BN"].includes(what)) v = 1; // no 31 zeros by chance
    for (let i = n - 1; i >= 0; i--) this.push(v >> i & 1);
    return v;
  }
  fresh(m, c, id) { // a colour that is not in the cache, if there is one
    for (let i = 0; i < 40; i++) { const v = this.R(m); if (!c.cache.some((q) => q.id === id(v))) return v; }
    return 0;
  }
  pick(m, what, c) {
    const R = this.R, k = c.cache.length, yes = (p) => R(p) === 0 ? 1 : 0, on = this.modes > 0;
    if (what.startsWith("B:")) { const [, r, g] = what.split(":"); return this.fresh(m, c, (v) => r << 2 * c.bpc | g << c.bpc | v); }
    switch (what) {
      case "START": return on ? +(R(5) > 2) : 1;
      case "PIXELS": return k ? yes(2) : 0;
      case "FAN": return k > 1 ? +(R(3) > 0) : 0;
      case "GREY": return this.fresh(m, c, (v) => v << 2 * c.bpc | v << c.bpc | v);
      case "CODE": return R(Math.min(m, k - 1));
      case "RPT": return c.left ? yes(2) : 0;
      case "LRU": return c.left > 1 ? yes(2) : 0;
      case "RPT1": return c.left > 3 ? +(R(3) > 0) : 0;
      case "STD1": return c.left > 18 && yes(3) ? 7 : c.left > 16 && yes(3) ? 6 : R(Math.min(6, c.left - 3));
      case "NSTD": return 1 + R(Math.min(255, c.left - 1));
      case "CMD": return on ? yes(3) : 0;
      case "CMD0": return on ? +(R(3) > 0) : 1;
      case "EXT": return on ? yes(2) : 1;
      case "EXT1": return on ? yes(2) : 0;
      case "EXT2": return on ? +(R(5) > 0) : 0;
      case "MW": this.modes++; return yes(this.wide) ? 100 + R(28) : 1 + R(9);
      case "MH": return yes(20) ? R(m) : R(5);
      case "MX": case "LX": return R(4) ? R(Math.min(m, (c.w >> 4) + 1)) : R(m);
      case "MY": return R(4) ? R(Math.min(m, (c.h >> 3) + 1)) : R(m);
      case "BN": return R(3) ? R(8) : R(m);
      case "FW":
        if (!this.q.length) {
          const op = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 13, 16, 14, 200, 128, 128, 128][R(19)];
          this.q = op === 13 ? [R(4), R(4), R(16), R(16)] : op === 3 || op === 11 || op === 12 ? [R(4)] : [];
          this.q.push(R(100) ? op : R(3) ? R(256) : 1);
        }
        return this.q.shift();
      case "CORP": return this.q.length ? 1 : 0;
      case "PK": this.letters = R(30) ? R(12) : R(260); return R(m);
      case "PC": return this.letters-- > 0 ? 1 + R(255) : 0;
    }
    return R(m);
  }
}

module.exports = { ref, Bytes, Walk, random };
