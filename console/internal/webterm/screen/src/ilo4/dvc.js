// SPDX-License-Identifier: GPL-2.0-only
// Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
//
// DVC video decoder. Appendix section 5 (bit reader, state machine, firmware commands).

(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.DVC = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  // Channel order is not proven (appendix, "Verified against a live iLO 4").
  // SWAP_RB false stores the low channel as blue, which is what section 5 describes.
  // Set it true to exchange red and blue; that is the only change required.
  const SWAP_RB = false;

  // Section 5 says scale with "<< (8 - bpc)", which maps 31 to 248.
  // The task requires the brightest code to become 255, so the default is full scale.
  // Set SCALE_FULL false to use the shift from the appendix instead.
  const SCALE_FULL = true;

  // bits, next if code==0, next if code!=0. Appendix section 5 table.
  // States 17, 21, 30 and 39 read 8 bits instead of 7 when half-height is on.
  const ST = [
    /* 0 RESET      */ [0, 1, 1],
    /* 1 START      */ [1, 2, 15],
    /* 2 PIXELS     */ [1, 31, 3],
    /* 3 PIXLRU1    */ [1, 2, 11],
    /* 4 PIXLRU0    */ [1, 2, 11],
    /* 5 PIXCODE1   */ [1, 10, 10],
    /* 6 PIXCODE2   */ [2, 10, 10],
    /* 7 PIXCODE3   */ [3, 10, 10],
    /* 8 PIXGREY    */ [0, 10, 10], // bit count replaced by bpc
    /* 9 PIXRGBR    */ [0, 41, 41],
    /*10 PIXRPT     */ [1, 2, 11],
    /*11 PIXRPT1    */ [1, 33, 12],
    /*12 PIXRPTSTD1 */ [3, 2, 2],
    /*13 PIXRPTSTD2 */ [3, 2, 2],
    /*14 PIXRPTNSTD */ [8, 2, 2],
    /*15 CMD        */ [1, 16, 17],
    /*16 CMD0       */ [1, 19, 18],
    /*17 MOVEXY0    */ [7, 39, 39],
    /*18 EXTCMD     */ [1, 22, 23],
    /*19 CMDX       */ [1, 20, 21],
    /*20 MOVESHORTX */ [3, 1, 1],
    /*21 MOVELONGX  */ [7, 1, 1],
    /*22 BLKRPT     */ [1, 34, 28],
    /*23 EXTCMD1    */ [1, 25, 24],
    /*24 FIRMWARE   */ [8, 46, 46],
    /*25 EXTCMD2    */ [1, 26, 27],
    /*26 MODE0      */ [7, 40, 40],
    /*27 TIMEOUT    */ [0, 1, 1],
    /*28 BLKRPT1    */ [1, 29, 30],
    /*29 BLKRPTSTD  */ [3, 1, 1],
    /*30 BLKRPTNSTD */ [7, 1, 1],
    /*31 PIXFAN     */ [1, 36, 35],
    /*32 PIXCODE4   */ [4, 10, 10],
    /*33 PIXDUP     */ [0, 2, 2],
    /*34 BLKDUP     */ [0, 1, 1],
    /*35 PIXCODE    */ [0, 35, 35],
    /*36 PIXSPEC    */ [1, 8, 9],
    /*37 EXIT       */ [0, 37, 37],
    /*38 LATCHED    */ [1, 38, 38],
    /*39 MOVEXY1    */ [7, 1, 1],
    /*40 MODE1      */ [7, 47, 47],
    /*41 PIXRGBG    */ [0, 42, 42],
    /*42 PIXRGBB    */ [0, 10, 10],
    /*43 HUNT       */ [1, 43, 0],
    /*44 PRINT0     */ [8, 45, 45],
    /*45 PRINT1     */ [8, 45, 45],
    /*46 CORP       */ [1, 1, 24],
    /*47 MODE2      */ [4, 1, 1],
  ];

  // The colour cache is aged after each decoded block. Section 5 names no ageing where a block is
  // copied (BLKDUP, BLKRPT*), but its sentence "at each block boundary" can be read so too. Only
  // a real stream settles it: true ages after each copy as well.
  const AGE_AFTER_COPY = false;

  const BLACK = new Uint32Array(Uint8Array.of(0, 0, 0, 255).buffer)[0]; // in this machine's byte order

  const STEP = 1 << 20; // the picture's memory grows by so many pixels, so that it does so four times at most

  const NEED = -1;
  const RESYNC = -2;
  const MAX_W = 2560;
  const MAX_H = 1600;
  const CMD_MAX = 16;

  function DVC(opts) {
    opts = opts || {};
    this.onMode = opts.onMode || null;
    this.onFrame = opts.onFrame || null;
    this.onEvent = opts.onEvent || null;
    this.ageAfterCopy = opts.ageAfterCopy === undefined ? AGE_AFTER_COPY : !!opts.ageAfterCopy;
    this.buf = new Uint8Array(256);
    this.len = 0;
    this.pos = 0;
    this.acc = 0;
    this.accBits = 0;
    this.zeroRun = 0;
    this.discarding = false;
    this.state = 0;
    this.seen = new Uint32Array(48);
    this.bpc = 5;
    this.flags = 0;
    this.half = false;
    this.blockH = 16;
    this.blockSize = 256;
    this.width = 0;
    this.height = 0;
    this.blocksX = 0;
    this.memory = new Uint32Array(0); // for the largest mode so far; pixels is its first part
    this.blank = true; // all of it is black
    this.pixels = new Uint8ClampedArray(0);
    this.block = new Uint32Array(256);
    this.bx = 0;
    this.by = 0;
    this.pixCount = 0;
    this.newx = 0;
    this.modeRows = 0;
    this.cc = new Uint32Array(17);
    this.cexp = new Uint32Array(17);
    this.crank = new Uint8Array(17);
    this.cct = new Uint8Array(17);
    this.rankTmp = new Uint8Array(17);
    this.cn = 0;
    this.lastExp = 0;
    this.lastValid = false;
    this.cmdb = new Uint8Array(CMD_MAX);
    this.cmdLen = 0;
    this.msg = '';
    this.msgKind = 0;
    this.msgLen = 0;
    this.prevTimeout = false;
    this.latchedBits = 0;
    this.refreshSent = false;
    this.bad = false;
    this.rects = [];
    this.nrect = 0;
    this.exited = false;
    this.thrown = null;
    this._runReset();
  }

  DVC.SWAP_RB = SWAP_RB;
  DVC.SCALE_FULL = SCALE_FULL;
  DVC.AGE_AFTER_COPY = AGE_AFTER_COPY;
  DVC.ST = ST;

  DVC.prototype.push = function (bytes) {
    if (this.exited || !bytes || bytes.length === 0) return;
    this._append(bytes);
    try {
      while (!this.exited && this._step() === 1);
    } catch (e) {
      this._latch();
    }
    this._compact();
    this._rethrow();
  };

  // A callback's exception waits until push has read its bytes, so that the stream's state stays
  // right. A callback must not call push itself.
  DVC.prototype._user = function (fn, a, b) {
    if (!fn) return;
    try {
      fn(a, b);
    } catch (e) {
      if (!this.thrown) this.thrown = { e: e };
    }
  };

  DVC.prototype._rethrow = function () {
    const t = this.thrown;
    this.thrown = null;
    if (t) throw t.e;
  };

  DVC.prototype._append = function (bytes) {
    const need = this.len + bytes.length;
    if (need > this.buf.length) {
      let cap = this.buf.length;
      while (cap < need) cap *= 2;
      const n = new Uint8Array(cap);
      if (this.len) n.set(this.buf.subarray(0, this.len), 0);
      this.buf = n;
    }
    this.buf.set(bytes, this.len);
    this.len += bytes.length;
  };

  DVC.prototype._compact = function () {
    if (this.pos > 8192 && this.pos === this.len) {
      this.pos = 0;
      this.len = 0;
    } else if (this.pos > 8192) {
      this.buf.copyWithin(0, this.pos, this.len);
      this.len -= this.pos;
      this.pos = 0;
    }
  };

  DVC.prototype._step = function () {
    if (this.state === 37) {
      this.seen[37]++;
      this.exited = true;
      return 0;
    }
    if (this.discarding) {
      if (this.pos >= this.len) return 0;
      const b = this.buf[this.pos++];
      if (b !== 0) this._finishResync();
      return 1;
    }
    if (this.state === 2 && this.pixCount >= this.blockSize) {
      this.seen[2]++;
      this._flushBlock();
      this._prune();
      this.state = 1;
      return 1;
    }
    const st = ST[this.state];
    const bits = this._bitCount(this.state);
    let code = 0;
    if (bits > 0) {
      code = this._getBits(bits);
      if (code === NEED) return 0;
      if (code === RESYNC || code === -4) return 1;
    }
    this.seen[this.state]++;
    let next = code === 0 ? st[1] : st[2];
    this.bad = false;
    next = this._act(this.state, code, next);
    if (this.bad) next = 38;
    this.state = next;
    return 1;
  };

  DVC.prototype._bitCount = function (state) {
    if (state === 8 || state === 9 || state === 41 || state === 42) return this.bpc;
    if (this.half && (state === 17 || state === 21 || state === 30 || state === 39)) return 8;
    return ST[state][0];
  };

  // Returns the code, NEED, or RESYNC. Restores the reader on NEED.
  // Appendix section 5: LSB of each byte first; the first bit is the MSB of the field.
  DVC.prototype._getBits = function (n) {
    const pos = this.pos;
    const acc = this.acc;
    const accBits = this.accBits;
    const zeroRun = this.zeroRun;
    const discarding = this.discarding;
    let code = 0;
    for (let i = 0; i < n; i++) {
      while (this.accBits === 0) {
        const r = this._pullByte();
        if (r === NEED) {
          if (this.discarding) return NEED;
          this.pos = pos;
          this.acc = acc;
          this.accBits = accBits;
          this.zeroRun = zeroRun;
          this.discarding = discarding;
          return NEED;
        }
        if (r < 0) {
          if (r === -3) continue;
          return r;
        }
        this.acc = r;
        this.accBits = 8;
      }
      code = (code << 1) | (this.acc & 1);
      this.acc >>>= 1;
      this.accBits--;
    }
    return code;
  };

  // Returns a byte 0..255, NEED, RESYNC, or -3 to try another byte.
  DVC.prototype._pullByte = function () {
    if (this.pos >= this.len) return NEED;
    const b = this.buf[this.pos++];
    if (this.discarding) {
      if (b === 0) return -3;
      this._finishResync();
      return RESYNC;
    }
    if (b === 0) {
      this.zeroRun += 8;
      if (this.zeroRun > 30) {
        this.discarding = true;
        this.zeroRun = 0;
        this.acc = 0;
        this.accBits = 0;
        return -4;
      }
      return b;
    }
    let tz = 0;
    let x = b;
    while ((x & 1) === 0) {
      x >>>= 1;
      tz++;
    }
    if (this.zeroRun + tz > 30) {
      this._finishResync();
      return RESYNC;
    }
    let lz = 0;
    for (let m = 0x80; (b & m) === 0; m >>>= 1) lz++;
    this.zeroRun = lz;
    return b;
  };

  DVC.prototype._finishResync = function () {
    const missed = this.state === 38;
    this.acc = 0;
    this.accBits = 0;
    this.zeroRun = 0;
    this.discarding = false;
    this.latchedBits = 0;
    this.refreshSent = false;
    this.state = 0;
    this.bad = false;
    if (missed) this._event('refresh', null); // the blocks that came meanwhile
  };

  DVC.prototype._runReset = function () {
    this.cn = 0;
    this.bx = 0;
    this.by = 0;
    this.pixCount = 0;
    this.lastValid = false;
    this.prevTimeout = false;
    this.cmdLen = 0;
  };

  DVC.prototype._latch = function () {
    this.state = 38;
    this.bad = true;
    this.latchedBits = 0;
    this.refreshSent = false;
  };

  DVC.prototype._act = function (state, code, next) {
    // TIMEOUT → LATCHED only when a second TIMEOUT is reached with no other
    // command in between. The bits that select TIMEOUT (START/CMD/EXTCMD/…)
    // are the path to it, not a different command. Appendix section 5, state 27.
    if (state !== 1 && state !== 15 && state !== 16 && state !== 18 &&
        state !== 23 && state !== 25 && state !== 27) {
      this.prevTimeout = false;
    }
    switch (state) {
      case 0:
        this._runReset();
        return 1;
      case 1:
      case 2:
      case 10:
      case 11:
      case 15:
      case 16:
      case 18:
      case 19:
      case 22:
      case 23:
      case 25:
      case 28:
      case 31:
        if (state === 31 && code !== 0) return this._fanState();
        return next;
      case 3:
        if (!this._cacheFind(1)) return 38;
        this._emitPixel();
        return next;
      case 4:
        if (!this._cacheFind(0)) return 38;
        this._emitPixel();
        return next;
      case 5:
      case 6:
      case 7:
      case 32: {
        const rank = code === 0 ? 0 : code + 1;
        if (!this._cacheFind(rank)) return 38;
        this._emitPixel();
        return 10;
      }
      case 35:
        return this._fanState();
      case 36:
        return next;
      case 8: {
        const packed = this._greyPacked(code);
        if (!this._cacheAdd(packed)) return 38;
        this._emitPixel();
        return 10;
      }
      case 9:
        this._pr = code;
        return 41;
      case 41:
        this._pg = code;
        return 42;
      case 42: {
        const bpc = this.bpc;
        const packed = (this._pr << (2 * bpc)) | (this._pg << bpc) | code;
        if (!this._cacheAdd(packed)) return 38;
        this._emitPixel();
        return 10;
      }
      case 33:
        this._emitPixel();
        return 2;
      case 12:
        if (code < 6) {
          this._emitN(code + 2);
          return 2;
        }
        return code === 6 ? 13 : 14;
      case 13:
        this._emitN(code + 8);
        return 2;
      case 14:
        this._emitN(code);
        return 2;
      case 17:
        this.newx = code;
        return 39;
      case 39:
        this.bx = this.newx;
        this.by = this.half ? code : (code & 0x7f);
        return 1;
      case 20:
        this.bx = (this.bx + code + 1) & 0x7f;
        return 1;
      case 21:
        this.bx = code;
        return 1;
      case 34:
        this._writePrev();
        return 1;
      case 29:
        this._repeatPrev(code + 2);
        return 1;
      case 30:
        this._repeatPrev(code);
        return 1;
      case 26:
        this.newx = code;
        return 40;
      case 40:
        this.modeRows = code;
        return 47;
      case 47:
        this._applyMode(code);
        return 1;
      case 27:
        this.acc = 0;
        this.accBits = 0;
        if (this.prevTimeout) return 38;
        this.prevTimeout = true;
        return 1;
      case 24:
        if (this.cmdLen >= CMD_MAX) return 38;
        this.cmdb[this.cmdLen++] = code;
        return 46;
      case 46:
        if (code === 1) return 24;
        return this._runCmd();
      case 44:
        this.msgKind = code;
        this.msg = '';
        this.msgLen = 0;
        return 45;
      case 45:
        if (code === 0) {
          this._event('message', { kind: this.msgKind, text: this.msg });
          return 1;
        }
        if (code >= 0x20 && code <= 0x7e) {
          if (this.msgLen < 200) { // the rest is read and dropped
            this.msg += String.fromCharCode(code);
            this.msgLen++;
          }
        }
        return 45;
      case 37:
        this.exited = true;
        return 37;
      case 38:
        this.latchedBits++;
        if (!this.refreshSent && this.latchedBits >= 32768) {
          this.refreshSent = true;
          this._event('refresh', null);
        }
        return 38;
      case 43:
        return next;
      default:
        return 38;
    }
  };

  DVC.prototype._fanState = function () {
    const n = this.cn;
    if (n <= 1) return 38;
    if (n === 2) return 4;
    if (n === 3) return 5;
    if (n <= 5) return 6;
    if (n <= 9) return 7;
    return 32;
  };

  DVC.prototype._greyPacked = function (code) {
    const b = this.bpc;
    return (code << (2 * b)) | (code << b) | code;
  };

  DVC.prototype._expand = function (packed) {
    const bpc = this.bpc;
    const max = (1 << bpc) - 1;
    let r = (packed >>> (2 * bpc)) & max;
    let g = (packed >>> bpc) & max;
    let b = packed & max;
    if (SCALE_FULL) {
      r = (r * 255 / max) | 0;
      g = (g * 255 / max) | 0;
      b = (b * 255 / max) | 0;
    } else {
      const sh = 8 - bpc;
      r <<= sh;
      g <<= sh;
      b <<= sh;
    }
    if (SWAP_RB) {
      const t = r;
      r = b;
      b = t;
    }
    return (r << 16) | (g << 8) | b;
  };

  DVC.prototype._cacheAdd = function (packed) {
    for (let i = 0; i < this.cn; i++) {
      if (this.cc[i] === packed) return false;
    }
    const exp = this._expand(packed);
    for (let i = 0; i < this.cn; i++) this.crank[i]++;
    if (this.cn < 17) {
      const i = this.cn++;
      this.cc[i] = packed;
      this.cexp[i] = exp;
      this.crank[i] = 0;
      this.cct[i] = 1;
    } else {
      let old = 0;
      for (let i = 1; i < 17; i++) if (this.crank[i] === 17) old = i;
      this.cc[old] = packed;
      this.cexp[old] = exp;
      this.crank[old] = 0;
      this.cct[old] = 1;
    }
    this.lastExp = exp;
    this.lastValid = true;
    return true;
  };

  DVC.prototype._cacheFind = function (rank) {
    if (this.cn === 0) return false;
    if (this.cn === 1) {
      this.cct[0] = 1;
      this.lastExp = this.cexp[0];
      this.lastValid = true;
      return true;
    }
    let idx = -1;
    for (let i = 0; i < this.cn; i++) if (this.crank[i] === rank) idx = i;
    if (idx < 0) return false;
    for (let i = 0; i < this.cn; i++) if (this.crank[i] < rank) this.crank[i]++;
    this.crank[idx] = 0;
    this.cct[idx] = 1;
    this.lastExp = this.cexp[idx];
    this.lastValid = true;
    return true;
  };

  DVC.prototype._prune = function () {
    let w = 0;
    for (let i = 0; i < this.cn; i++) {
      if (this.cct[i] === 0) continue;
      this.cc[w] = this.cc[i];
      this.cexp[w] = this.cexp[i];
      this.crank[w] = this.crank[i];
      this.cct[w] = this.cct[i] - 1;
      w++;
    }
    this.cn = w;
    const tmp = this.rankTmp;
    for (let i = 0; i < w; i++) tmp[i] = this.crank[i];
    for (let r = 0; r < w; r++) {
      let best = 0;
      let br = 255;
      for (let i = 0; i < w; i++) if (tmp[i] < br) {
        br = tmp[i];
        best = i;
      }
      this.crank[best] = r;
      tmp[best] = 255;
    }
  };

  DVC.prototype._emitPixel = function () {
    if (!this.lastValid || this.pixCount >= this.blockSize) {
      this.bad = true;
      return;
    }
    this.block[this.pixCount++] = this.lastExp;
  };

  DVC.prototype._emitN = function (n) {
    for (let i = 0; i < n; i++) {
      this._emitPixel();
      if (this.bad) return;
    }
  };

  DVC.prototype._flushBlock = function () {
    const y0 = this.by * this.blockH;
    const x0 = this.bx << 4;
    if (this.bx < this.blocksX && y0 < this.height && this.width > 0) {
      const bw = 16;
      const rows = Math.min(this.blockH, this.height - y0);
      const cols = Math.min(bw, this.width - x0);
      this.blank = false;
      const pix = this.pixels;
      const block = this.block;
      const w = this.width;
      for (let row = 0; row < rows; row++) {
        let di = ((y0 + row) * w + x0) << 2;
        let si = row << 4;
        for (let col = 0; col < cols; col++) {
          const c = block[si++];
          pix[di] = (c >>> 16) & 255;
          pix[di + 1] = (c >>> 8) & 255;
          pix[di + 2] = c & 255;
          pix[di + 3] = 255;
          di += 4;
        }
      }
      this._addRect(x0, y0, cols, rows);
    }
    this.bx++;
    this.pixCount = 0;
  };

  DVC.prototype._writePrev = function () {
    this._flushBlock();
    if (this.ageAfterCopy) this._prune();
  };

  DVC.prototype._repeatPrev = function (n) {
    for (let i = 0; i < n; i++) this._writePrev();
  };

  DVC.prototype._addRect = function (x, y, w, h) {
    if (w <= 0 || h <= 0) return;
    if (this.nrect > 0) {
      const p = this.rects[this.nrect - 1];
      if (p.y === y && p.h === h && p.x + p.w === x) {
        p.w += w;
        return;
      }
    }
    if (this.nrect >= 8192) {
      this.rects[0] = { x: 0, y: 0, w: this.width, h: this.height };
      this.nrect = 1;
      return;
    }
    this.rects[this.nrect++] = { x: x, y: y, w: w, h: h };
  };

  DVC.prototype._applyMode = function (extra) {
    const nw = this.newx * 16;
    const nh = this.modeRows * 16 + extra;
    if (nw > MAX_W || nh > MAX_H || this.newx > 255 || this.modeRows > 127) {
      this.bad = true;
      return;
    }
    const changed = nw !== this.width || nh !== this.height;
    if (changed) { // no memory: an exception here, and nothing is changed yet
      this._clear();
      if (nw * nh > this.memory.length) this.memory = new Uint32Array(new ArrayBuffer(Math.ceil(nw * nh / STEP) * STEP * 4)).fill(BLACK);
      this.pixels = new Uint8ClampedArray(this.memory.buffer, 0, nw * nh * 4);
    }
    this.blocksX = this.newx;
    this.width = nw;
    this.height = nh;
    if (changed) {
      this.nrect = 0;
      if (nw && nh) this._addRect(0, 0, nw, nh);
    }
    this.half = nw > 1616 && (this.flags & 8) !== 0;
    this.blockH = this.half ? 8 : 16;
    this.blockSize = 16 * this.blockH;
    this.bx = 0;
    this.by = 0;
    this.pixCount = 0;
    this.cn = 0;
    this.lastValid = false;
    if (changed) this._user(this.onMode, nw, nh);
  };

  DVC.prototype._runCmd = function () {
    const n = this.cmdLen;
    this.cmdLen = 0;
    if (n <= 0) return 38;
    const op = this.cmdb[n - 1];
    const np = n - 1;
    const p = (i) => (i < np ? this.cmdb[i] : 0);
    switch (op) {
      case 1:
        this._event('exit', null);
        return 37;
      case 2:
        return 44;
      case 3:
      case 7:
      case 8:
      case 10:
        return 1;
      case 4:
        this._event('power', true);
        return 1;
      case 5:
        this._blank();
        this._endFrame(); // perhaps no other frame comes
        this._event('power', false);
        return 1;
      case 6:
        this._blank();
        return 1;
      case 9:
        this.acc = 0;
        this.accBits = 0;
        return 1;
      case 11:
        this.bpc = 5 - (p(0) & 3);
        return 1;
      case 12:
        this._event('cipher', p(0));
        return 1;
      case 13: {
        const bpcv = p(0) & 3;
        const enc = p(1);
        const license = p(2);
        const flags = p(3);
        this.bpc = 5 - bpcv;
        this.flags = flags;
        this.half = this.width > 1616 && (flags & 8) !== 0;
        this.blockH = this.half ? 8 : 16;
        this.blockSize = 16 * this.blockH;
        this._event('header', {
          bpc: this.bpc,
          bpcValue: bpcv,
          enc: enc,
          license: license,
          flags: flags,
        });
        return 1;
      }
      case 16:
        this._event('ack', null);
        return 1;
      case 128:
        this._endFrame();
        return 1;
      default: // not in the description's table; its end is known, so it is passed over
        return 1;
    }
  };

  // A command of 14 bits can ask for this again and again: only what was drawn on is cleared.
  DVC.prototype._clear = function () {
    if (this.blank) return;
    this.memory.fill(BLACK, 0, this.width * this.height);
    this.blank = true;
  };

  DVC.prototype._blank = function () {
    if (this.blank) return;
    this._clear();
    this.nrect = 0;
    if (this.width && this.height) this._addRect(0, 0, this.width, this.height);
  };

  // Presents what has changed since the last end of a frame, for when the iLO sends nothing more.
  DVC.prototype.flush = function () {
    if (this.nrect === 0) return;
    this._endFrame();
    this._rethrow();
  };

  DVC.prototype._endFrame = function () {
    const out = this.rects.slice(0, this.nrect);
    this.nrect = 0;
    this.rects.length = 0;
    this._user(this.onFrame, out);
  };

  DVC.prototype._event = function (name, value) {
    this._user(this.onEvent, name, value);
  };

  return DVC;
});
