// SPDX-License-Identifier: GPL-2.0-only
// Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
//
// Test encoder for appendix section 5. It is a second reading of the same tables
// as dvc.js; the hand-worked vectors in dvc.test.js do not use it.

(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.dvcEncode = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  function Enc() {
    this.bytes = [];
    this.acc = 0;
    this.n = 0;
    this.bpc = 5;
    this.half = false;
    this.blockH = 16;
    this.blockSize = 256;
    this.cc = [];
    this.crank = [];
    this.cct = [];
    this.phase = 'start';
    this.pix = 0;
  }

  Enc.prototype.bit = function (b) {
    this.acc |= (b & 1) << this.n;
    if (++this.n === 8) {
      this.bytes.push(this.acc);
      this.acc = 0;
      this.n = 0;
    }
  };

  Enc.prototype.bits = function (value, n) {
    for (let i = n - 1; i >= 0; i--) this.bit((value >> i) & 1);
  };

  Enc.prototype.finish = function () {
    if (this.n) {
      this.bytes.push(this.acc);
      this.acc = 0;
      this.n = 0;
    }
    return Uint8Array.from(this.bytes);
  };

  Enc.prototype.raw = function (bytes) {
    const head = this.finish();
    const out = new Uint8Array(head.length + bytes.length);
    out.set(head, 0);
    out.set(bytes, head.length);
    return out;
  };

  // --- commands, all entered from START. Appendix section 5. ---

  Enc.prototype._toFirmware = function () {
    this.bits(0b10111, 5);
  };

  Enc.prototype.firmware = function (params, opcode) {
    this._toFirmware();
    for (let i = 0; i < params.length; i++) {
      this.bits(params[i] & 255, 8);
      this.bit(1);
    }
    this.bits(opcode & 255, 8);
    this.bit(0);
    this.phase = 'start';
  };

  Enc.prototype.mode = function (blocksX, rows, extra) {
    this.bit(1);
    this.bit(0);
    this.bit(1);
    this.bit(1);
    this.bit(0);
    this.bit(0);
    this.bits(blocksX, 7);
    this.bits(rows, 7);
    this.bits(extra & 15, 4);
    const width = blocksX * 16;
    const height = rows * 16 + (extra & 15);
    this.half = width > 1616 && (this.flags & 8) !== 0;
    this.blockH = this.half ? 8 : 16;
    this.blockSize = 16 * this.blockH;
    this.cc = [];
    this.crank = [];
    this.cct = [];
    this.phase = 'start';
    this.pix = 0;
    this.width = width;
    this.height = height;
  };

  Enc.prototype.header = function (bpcValue, enc, license, flags) {
    this.flags = flags;
    this.bpc = 5 - (bpcValue & 3);
    this.firmware([bpcValue & 3, enc & 255, license & 255, flags & 255], 13);
    this.half = (this.width || 0) > 1616 && (flags & 8) !== 0;
    this.blockH = this.half ? 8 : 16;
    this.blockSize = 16 * this.blockH;
  };

  // Appendix section 5, state 27: the decoder throws away every bit after the
// command up to the next byte boundary. Pad this byte so later bits line up.
Enc.prototype.timeout = function () {
    this.bit(1); this.bit(0); this.bit(1); this.bit(1); this.bit(0); this.bit(1);
    if (this.n) {
      this.bytes.push(this.acc);
      this.acc = 0;
      this.n = 0;
    }
    this.phase = 'start';
  };

  Enc.prototype.endFrame = function () {
    this.firmware([], 128);
    this.timeout();
  };

  Enc.prototype.moveShort = function (code) {
    this.bit(1); this.bit(0); this.bit(0); this.bit(0);
    this.bits(code & 7, 3);
  };

  Enc.prototype.moveLong = function (x) {
    this.bit(1); this.bit(0); this.bit(0); this.bit(1);
    this.bits(x, this.half ? 8 : 7);
  };

  Enc.prototype.moveXY = function (x, y) {
    this.bit(1); this.bit(1);
    const n = this.half ? 8 : 7;
    this.bits(x, n);
    this.bits(this.half ? y : (y & 0x7f), n);
  };

  // START, CMD, CMD0, EXTCMD=0 → BLKRPT. Appendix section 5.
  // BLKRPT 0 is one copy. BLKRPT 1 then BLKRPT1 0 is code+2 copies (2..9).
  // BLKRPT 1 then BLKRPT1 1 is `code` copies. Unlike pixel repeats, code 6
  // and 7 do not leave the 3-bit form.
  Enc.prototype.blockDup = function () {
    this.bit(1); this.bit(0); this.bit(1); this.bit(0); this.bit(0);
  };

  Enc.prototype.blockRepeat = function (n) {
    while (n > 0) {
      const width = this.half ? 8 : 7;
      const max = (1 << width) - 1;
      if (n === 1) {
        this.blockDup();
        n -= 1;
      } else if (n <= 9) {
        this.bit(1); this.bit(0); this.bit(1); this.bit(0); this.bit(1); this.bit(0);
        this.bits(n - 2, 3);
        n = 0;
      } else {
        const c = Math.min(n, max);
        this.bit(1); this.bit(0); this.bit(1); this.bit(0); this.bit(1); this.bit(1);
        this.bits(c, width);
        n -= c;
      }
    }
  };

  Enc.prototype.print = function (kind, text) {
    this.firmware([], 2);
    this.bits(kind & 255, 8);
    for (let i = 0; i < text.length; i++) this.bits(text.charCodeAt(i) & 255, 8);
    this.bits(0, 8);
    this.phase = 'start';
  };

  // --- cache mirror. Same rules as section 5 "Colour cache". ---

  Enc.prototype._rankOf = function (packed) {
    for (let i = 0; i < this.cc.length; i++) {
      if (this.cc[i] === packed) return this.crank[i];
    }
    return -1;
  };

  Enc.prototype._add = function (packed) {
    for (let i = 0; i < this.crank.length; i++) this.crank[i]++;
    if (this.cc.length < 17) {
      this.cc.push(packed);
      this.crank.push(0);
      this.cct.push(1);
    } else {
      let old = 0;
      for (let i = 1; i < 17; i++) if (this.crank[i] === 17) old = i;
      this.cc[old] = packed;
      this.crank[old] = 0;
      this.cct[old] = 1;
    }
  };

  Enc.prototype._find = function (rank) {
    if (this.cc.length === 1) {
      this.cct[0] = 1;
      return;
    }
    let idx = -1;
    for (let i = 0; i < this.cc.length; i++) if (this.crank[i] === rank) idx = i;
    for (let i = 0; i < this.cc.length; i++) if (this.crank[i] < rank) this.crank[i]++;
    this.crank[idx] = 0;
    this.cct[idx] = 1;
  };

  Enc.prototype._prune = function () {
    const cc = [];
    const crank = [];
    const cct = [];
    for (let i = 0; i < this.cc.length; i++) {
      if (this.cct[i] === 0) continue;
      cc.push(this.cc[i]);
      crank.push(this.crank[i]);
      cct.push(this.cct[i] - 1);
    }
    const order = crank.map((r, i) => i).sort((a, b) => crank[a] - crank[b]);
    const nr = new Array(cc.length);
    for (let r = 0; r < order.length; r++) nr[order[r]] = r;
    this.cc = cc;
    this.crank = nr;
    this.cct = cct;
  };

  Enc.prototype._channels = function (packed) {
    const b = this.bpc;
    const max = (1 << b) - 1;
    return [
      (packed >> (2 * b)) & max,
      (packed >> b) & max,
      packed & max,
    ];
  };

  // Writes an explicit colour even when it is already cached. The decoder then
// goes to LATCHED (appendix section 5, "already in the cache"). Test only.
Enc.prototype.forceExplicit = function (packed) {
    if (this.phase === 'start') this.bit(0);
    this.bit(0);
    this.bit(0);
    const ch = this._channels(packed);
    if (ch[0] === ch[1] && ch[1] === ch[2]) {
      this.bit(0);
      this.bits(ch[0], this.bpc);
    } else {
      this.bit(1);
      this.bits(ch[0], this.bpc);
      this.bits(ch[1], this.bpc);
      this.bits(ch[2], this.bpc);
    }
    this.phase = 'latched';
  };

  Enc.prototype._emitColour = function (packed) {
    if (this.phase === 'start') this.bit(0);
    const rank = this._rankOf(packed);
    const cn = this.cc.length;
    if (rank < 0) {
      this.bit(0);
      this.bit(0);
      const ch = this._channels(packed);
      if (ch[0] === ch[1] && ch[1] === ch[2]) {
        this.bit(0);
        this.bits(ch[0], this.bpc);
      } else {
        this.bit(1);
        this.bits(ch[0], this.bpc);
        this.bits(ch[1], this.bpc);
        this.bits(ch[2], this.bpc);
      }
      this._add(packed);
      this.phase = 'rpt';
    } else if (cn === 1 || rank === 1) {
      this.bit(1);
      this._find(cn === 1 ? 1 : rank);
      this.phase = 'lru';
    } else if (cn === 2) {
      this.bit(0);
      this.bit(1);
      this._find(0);
      this.phase = 'lru';
    } else {
      this.bit(0);
      this.bit(1);
      let width = 4;
      if (cn === 3) width = 1;
      else if (cn <= 5) width = 2;
      else if (cn <= 9) width = 3;
      const code = rank === 0 ? 0 : rank - 1;
      this.bits(code, width);
      this._find(rank);
      this.phase = 'rpt';
    }
  };

  Enc.prototype._repeats = function (R) {
    if (R === 0) {
      this.bit(0);
    } else if (R === 1) {
      this.bit(1);
      this.bit(0);
    } else if (R <= 7) {
      this.bit(1);
      this.bit(1);
      this.bits(R - 2, 3);
    } else if (R <= 15) {
      this.bit(1);
      this.bit(1);
      this.bits(6, 3);
      this.bits(R - 8, 3);
    } else {
      this.bit(1);
      this.bit(1);
      this.bits(7, 3);
      this.bits(R, 8);
    }
    this.pix += 1 + R;
    this.phase = this.pix >= this.blockSize ? 'start' : 'pixels';
    if (this.pix >= this.blockSize) {
      this._prune();
      this.pix = 0;
    }
  };

  Enc.prototype.encodeBlock = function (samples) {
    let i = 0;
    const n = samples.length;
    while (i < n) {
      const c = samples[i];
      let run = 1;
      while (i + run < n && samples[i + run] === c) run++;
      this._emitColour(c);
      this._repeats(run - 1);
      i += run;
    }
  };

  function blockSamples(packed, width, height, bx, by, blockH) {
    const out = [];
    const x0 = bx * 16;
    const y0 = by * blockH;
    for (let row = 0; row < blockH; row++) {
      for (let col = 0; col < 16; col++) {
        const x = x0 + col;
        const y = y0 + row;
        if (x < width && y < height) out.push(packed[y * width + x]);
        else out.push(0);
      }
    }
    return out;
  }

  function same(a, b) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  function encodePacked(opts) {
    const width = opts.width;
    const height = opts.height;
    const blocksX = width >> 4;
    const rows16 = height >> 4;
    const extra = height & 15;
    const e = new Enc();
    e.flags = opts.flags || 0;
    if (opts.header !== false) {
      e.header(opts.bpcValue == null ? 0 : opts.bpcValue, opts.enc || 0, opts.license == null ? 1 : opts.license, e.flags);
    } else {
      e.bpc = opts.bpc || 5;
    }
    e.mode(blocksX, rows16, extra);
    const blockH = e.blockH;
    const blockRows = Math.ceil(height / blockH) || 0;
    let prev = null;
    for (let by = 0; by < blockRows; by++) {
      for (let bx = 0; bx < blocksX; bx++) {
        const samples = blockSamples(opts.packed, width, height, bx, by, blockH);
        if (prev && same(prev, samples)) {
          if (e.phase !== 'start') throw new Error('block repeat not at START');
          if (bx === 0) e.moveXY(0, by);
          let run = 1;
          while (bx + run < blocksX) {
            const n = blockSamples(opts.packed, width, height, bx + run, by, blockH);
            if (!same(n, samples)) break;
            run++;
          }
          if (bx === 0) {
            e.blockRepeat(run);
          } else {
            e.blockRepeat(run);
          }
          bx += run - 1;
        } else {
          if (bx !== 0 || by !== 0) {
            if (e.phase !== 'start') throw new Error('move not at START');
            e.moveXY(bx, by);
          }
          e.encodeBlock(samples);
          prev = samples;
        }
      }
    }
    if (opts.end !== false) e.endFrame();
    return e.finish();
  }

  // A stream that enters every state the table can reach, except HUNT (43)
  // and PIXCODE (35), which section 5 marks unused and gives no inbound edge.
  function encodeStateTour() {
    const e = new Enc();
    e.flags = 0;
    e.bpc = 5;
    e.header(0, 0, 1, 0);
    e.mode(2, 1, 0);
    e.moveShort(0);
    e.moveLong(1);
    e.moveXY(0, 0);
    e.blockDup();
    e.blockRepeat(2);
    e.blockRepeat(10);
    e.timeout();
    e.print(1, 'Hi');
    e.firmware([], 16);
    e.firmware([1], 12);
    e.firmware([], 4);
    e.moveXY(0, 0);

    function grey(v) {
      return (v << 10) | (v << 5) | v;
    }
    function one(packed) {
      e._emitColour(packed);
      e._repeats(0);
    }

    one(grey(0));
    one(grey(0));
    one(grey(1));
    one(grey(1));
    one(grey(2));
    one(grey(2));
    one(grey(3));
    one(grey(3));
    one(grey(4));
    one(grey(5));
    one(grey(5));
    one(grey(6));
    one(grey(7));
    one(grey(8));
    one(grey(9));
    one(grey(9));
    one((1 << 10) | (2 << 5) | 3);

    e._emitColour(grey(10));
    e._repeats(1);
    e._emitColour(grey(11));
    e._repeats(2);
    e._emitColour(grey(12));
    e._repeats(8);
    e._emitColour(grey(13));
    e._repeats(16);

    // grey 0 is still cached (no block has filled, so prune has not run).
    // An explicit insert of a cached colour is the LATCHED transition.
    e.forceExplicit(grey(0));
    e.bit(0);

    return e.finish();
  }

  function expandPacked(packed, bpc, swap) {
    const max = (1 << bpc) - 1;
    let r = (packed >> (2 * bpc)) & max;
    let g = (packed >> bpc) & max;
    let b = packed & max;
    r = (r * 255 / max) | 0;
    g = (g * 255 / max) | 0;
    b = (b * 255 / max) | 0;
    if (swap) {
      const t = r;
      r = b;
      b = t;
    }
    return [r, g, b, 255];
  }

  return {
    Enc: Enc,
    encodePacked: encodePacked,
    encodeStateTour: encodeStateTour,
    expandPacked: expandPacked,
  };
});
