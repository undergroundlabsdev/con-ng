// SPDX-License-Identifier: GPL-2.0-only
// Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
//
// The byte strings in "hand vectors" were grouped by hand from the appendix
// section 5 tables. dvc_encode.js is not used to build them.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const DVC = require('../../../webterm/screen/src/ilo4/dvc.js');
const enc = require('./dvc_encode.js');

function hex(s) {
  const parts = s.trim().split(/\s+/);
  const a = new Uint8Array(parts.length);
  for (let i = 0; i < parts.length; i++) a[i] = parseInt(parts[i], 16);
  return a;
}

function run(bytes, extra) {
  const events = [];
  const frames = [];
  const modes = [];
  const d = new DVC({
    onMode(w, h) { modes.push([w, h]); },
    onFrame(rects) { frames.push(rects.map((r) => ({ x: r.x, y: r.y, w: r.w, h: r.h }))); },
    onEvent(name, value) { events.push([name, value]); },
  });
  if (extra && extra.before) extra.before(d);
  d.push(bytes);
  return { d, events, frames, modes };
}

const NAMES = [
  'RESET', 'START', 'PIXELS', 'PIXLRU1', 'PIXLRU0', 'PIXCODE1', 'PIXCODE2', 'PIXCODE3',
  'PIXGREY', 'PIXRGBR', 'PIXRPT', 'PIXRPT1', 'PIXRPTSTD1', 'PIXRPTSTD2', 'PIXRPTNSTD',
  'CMD', 'CMD0', 'MOVEXY0', 'EXTCMD', 'CMDX', 'MOVESHORTX', 'MOVELONGX', 'BLKRPT',
  'EXTCMD1', 'FIRMWARE', 'EXTCMD2', 'MODE0', 'TIMEOUT', 'BLKRPT1', 'BLKRPTSTD',
  'BLKRPTNSTD', 'PIXFAN', 'PIXCODE4', 'PIXDUP', 'BLKDUP', 'PIXCODE', 'PIXSPEC',
  'EXIT', 'LATCHED', 'MOVEXY1', 'MODE1', 'PIXRGBG', 'PIXRGBB', 'HUNT', 'PRINT0',
  'PRINT1', 'CORP', 'MODE2',
];

test('hand: mode 16x16', () => {
  // Appendix section 5. From START, mode is the bits 1,0,1,1,0,0 then
  // newx, rows, extra. newx=1 and rows=1 are 0000001, extra=0000.
  // LSB of each byte is the first bit:
  //   1 0 1 1 0 0 0 0 | 0 0 0 1 0 0 0 0 | 0 0 1 0 0 0 0 0
  //   = 0x0D, 0x10, 0x08.
  const r = run(hex('0d 10 08'));
  assert.deepEqual(r.modes, [[16, 16]]);
  assert.equal(r.d.width, 16);
  assert.equal(r.d.height, 16);
  assert.equal(r.d.pixels.length, 16 * 16 * 4);
  assert.equal(r.d.half, false);
  assert.equal(r.d.blockH, 16);
  assert.ok(r.d.seen[26] > 0 && r.d.seen[40] > 0 && r.d.seen[47] > 0);
});

test('hand: session header bytes from firmware 2.82', () => {
  // Appendix section 3, observed header, and section 5 firmware command 13.
  // Prefix to FIRMWARE is 1,0,1,1,1. Each param is 8 bits, MSB first, then a
  // CORP 1. The opcode is the same with CORP 0.
  // Params [0, 1, 7, 9], opcode 13:
  //   10111 00000000 1 00000001 1 00000111 1 00001001 1 00001101 0
  // Grouped LSB-first this is 1d 20 60 f0 90 61, plus two data bits 1,0 in
  // the last byte. The live byte is b5 (10110101): those two bits, then the
  // six padding bits 1,0,1,1,0,1. From START that padding is one TIMEOUT
  // (appendix state 27), which also consumes the byte. It is not two timeouts,
  // so the machine is not latched.
  const r = run(hex('1d 20 60 f0 90 61 b5'));
  assert.equal(r.events.length, 1);
  assert.equal(r.events[0][0], 'header');
  assert.deepEqual(r.events[0][1], {
    bpc: 5, bpcValue: 0, enc: 1, license: 7, flags: 9,
  });
  assert.equal(r.d.bpc, 5);
  assert.equal(r.d.flags, 9);
  assert.equal(r.d.state, 1);
  assert.equal(r.d.seen[27], 1);
  assert.equal(r.d.seen[38], 0);
  assert.equal(r.d.exited, false);
});

test('hand: power on, and the two padding bits', () => {
  // Opcode 4, no params. Bits 1,0,1,1,1 then 00000100 and CORP 0.
  //   1 0 1 1 1 0 0 0 | 0 0 1 0 0 0 0 0 = 1d 04.
  // The last two zeros are padding. After the command they are read:
  // START 0 → PIXELS, PIXELS 0 → PIXFAN. PIXFAN has not read its bit yet.
  const r = run(hex('1d 04'));
  assert.deepEqual(r.events, [['power', true]]);
  assert.equal(r.d.state, 31);
  assert.equal(r.d.exited, false);
});

test('hand: one timeout does not latch, two do', () => {
  // TIMEOUT from START is 1,0,1,1,0,1. At a byte boundary the last two bits
  // of the byte are discarded by state 27, so the byte is 00101101 = 0x2D.
  // A second TIMEOUT reached with only the path states in between latches.
  const one = run(hex('2d 0d 10 08'));
  assert.deepEqual(one.modes, [[16, 16]]);
  assert.equal(one.d.seen[38], 0);
  const two = run(hex('2d 2d'));
  assert.equal(two.d.state, 38);
  assert.equal(two.modes.length, 0);
});

test('hand: latch, then a resync above 30 zero bits', () => {
  // 0x02 = 00000010. From RESET→START: bit0=0 → PIXELS, bit1=1 → PIXLRU1,
  // bit2=0 asks for rank 1 of an empty cache → LATCHED. Leading zeros of
  // 0x02 are 6, so zeroRun becomes 6.
  // Each following 0x00 adds 8. After three zero bytes the run is 30, which
  // does not resync (the rule is above 30). The fourth zero byte pushes it
  // to 38, starts the discard, and is itself consumed. 0x80 is the non-zero
  // byte that is discarded with it. RESET then runs, and the mode bytes
  // (see the 16x16 vector) open a picture.
  const r = run(hex('02 00 00 00 00 80 0d 10 08'));
  assert.deepEqual(r.modes, [[16, 16]]);
  assert.equal(r.d.state, 1);
  assert.ok(r.d.seen[38] > 0);
  assert.ok(r.d.seen[0] >= 2);
});

test('hand: exactly 30 zero bits does not resync', () => {
  // Same 0x02 (zeroRun 6) plus three 0x00 bytes reaches 30, not 31.
  // 0x01 has no trailing zero, so it does not push the run over 30.
  // The machine stays latched. Four 0x00 bytes and then 0x01 does resync;
  // the following mode is the proof.
  const stay = run(hex('02 00 00 00 01'));
  assert.equal(stay.d.state, 38);
  assert.equal(stay.modes.length, 0);
  const go = run(hex('02 00 00 00 00 01 0d 10 08'));
  assert.deepEqual(go.modes, [[16, 16]]);
});

test('hand: brightest grey is 255, not 248', () => {
  // After the 16x16 mode, one grey-31 pixel and 255 repeats fill the block.
  // From START: 0,0,0,0 (PIXELS, PIXFAN, PIXSPEC, grey), then 11111,
  // then repeat 255: PIXRPT 1, PIXRPT1 1, STD code 7 (111), NSTD 11111111.
  //   0000 11111 1 1 111 11111111 = f0 ff 3f.
  // 31 * 255 / 31 = 255. The appendix shift would have produced 248.
  const r = run(hex('0d 10 08 f0 ff 3f'));
  assert.equal(r.d.pixels[0], 255);
  assert.equal(r.d.pixels[1], 255);
  assert.equal(r.d.pixels[2], 255);
  assert.equal(r.d.pixels[3], 255);
  const last = (16 * 16 - 1) * 4;
  assert.equal(r.d.pixels[last], 255);
  assert.equal(r.d.pixels[last + 1], 255);
  assert.equal(DVC.SCALE_FULL, true);
  assert.equal(DVC.SWAP_RB, false);
});

test('hand: red is the high channel when SWAP_RB is false', () => {
  // Same fill, but PIXSPEC takes the RGB branch (bit 1). r=31, g=0, b=0.
  //   0001 11111 00000 00000 1 1 111 11111111 = f8 01 f8 ff.
  // 32 bits, so the block flush happens on a byte boundary.
  const r = run(hex('0d 10 08 f8 01 f8 ff'));
  assert.equal(r.d.pixels[0], 255);
  assert.equal(r.d.pixels[1], 0);
  assert.equal(r.d.pixels[2], 0);
  assert.equal(r.d.pixels[3], 255);
  assert.equal(r.d.pixels[4], 255);
});

test('hand: a second explicit copy of a cached colour latches', () => {
  // Grey 31 once, with PIXRPT bit 0 (no repeat): 0000 11111 0.
  // The machine is then in PIXELS. The same explicit grey again is
  // 000 11111, and the cache rejects it. One further 0 bit is read by
  // LATCHED so that state runs.
  //   0000 11111 0 000 11111 0 = f0 e1 03.
  const r = run(hex('0d 10 08 f0 e1 03'));
  assert.equal(r.d.state, 38);
  assert.ok(r.d.seen[38] > 0);
  assert.equal(r.d.exited, false);
});

test('hand: ack, cipher, and a short message', () => {
  // Ack, opcode 16: 10111 00010000 0 = 1d 01. Two pad zeros leave the
  // machine in PIXFAN; the event has already been delivered.
  const ack = run(hex('1d 01'));
  assert.deepEqual(ack.events, [['ack', null]]);
  // Cipher, param 1, opcode 12:
  //   10111 00000001 1 00001100 0 = 1d 30 0c.
  const cipher = run(hex('1d 30 0c'));
  assert.deepEqual(cipher.events, [['cipher', 1]]);
  // Print kind 4, "Hi":
  //   opcode 2: 10111 00000010 0
  //   kind 4: 00000100, 'H' 01001000, 'i' 01101001, NUL.
  //   = 1d 08 88 84 25 00.
  const msg = run(hex('1d 08 88 84 25 00'));
  assert.equal(msg.events.length, 1);
  assert.equal(msg.events[0][0], 'message');
  assert.deepEqual(msg.events[0][1], { kind: 4, text: 'Hi' });
});

test('hand: text rules, and a block drawn past the right edge', () => {
  // Kind 1, then 0x01 (skipped, not printable), 'A', NUL.
  //   10111 000000100 00000001 00000001 01000001 00000000.
  function pack(bitstr) {
    const a = [];
    let acc = 0;
    let n = 0;
    for (const c of bitstr) {
      if (c === ' ') continue;
      acc |= (c === '1' ? 1 : 0) << n;
      if (++n === 8) {
        a.push(acc);
        acc = 0;
        n = 0;
      }
    }
    if (n) a.push(acc);
    return Uint8Array.from(a);
  }
  const skip = pack('10111 000000100 00000001 00000001 01000001 00000000');
  const skipped = run(skip);
  assert.deepEqual(skipped.events[0][1], { kind: 1, text: 'A' });

  // 200 printable bytes are kept. The 201st is dropped, and the text goes on to its NUL.
  // This uses the same MSB-first packing as the literal above, not the encoder.
  let bits = '10111 000000100 00000001';
  for (let i = 0; i < 201; i++) bits += '01000001';
  const over = run(pack(bits + '00000000'));
  assert.notEqual(over.d.state, 38);
  assert.equal(over.events[0][1].text.length, 200);

  let okBits = '10111 000000100 00000001';
  for (let i = 0; i < 200; i++) okBits += '01000001';
  okBits += '00000000';
  const ok = run(pack(okBits));
  assert.equal(ok.events[0][1].text.length, 200);
  assert.equal(ok.d.state !== 38, true);

  // Mode 16x16, then MOVELONGX to block x=5 (past the one block column),
  // then the grey-31 fill from the earlier vector.
  // MOVELONGX: 1,0,0,1 then x=5 as 0000101.
  //   1001 0000101 + 0000 11111 1 1 111 11111111 = 09 85 ff ff 01.
  const out = run(hex('0d 10 08 09 85 ff ff 01'));
  assert.equal(out.d.width, 16);
  for (let i = 0; i < out.d.pixels.length; i += 4) {
    assert.equal(out.d.pixels[i], 0);
    assert.equal(out.d.pixels[i + 1], 0);
    assert.equal(out.d.pixels[i + 2], 0);
    assert.equal(out.d.pixels[i + 3], 255);
  }
});

test('hand: half-height flag, the 1616 boundary, and the size cap', () => {
  // Header params [0, 0, 1, 8], opcode 13. Same shape as the live header.
  // Data bits end with 1,0. Padding 1,0,1,1,0,1 makes the last byte b5,
  // which is one TIMEOUT and leaves the machine at START on a byte boundary.
  //   1d 20 40 c0 10 61, last byte b5.
  // Mode 102 by 0 rows plus 8 extra: width 1632, height 8.
  //   101100 1100110 0000000 1000 = cd 0c 10.
  // 1632 > 1616 and flag bit 3 is set, so blocks are 16x8.
  const half = run(hex('1d 20 40 c0 10 61 b5 cd 0c 10'));
  assert.deepEqual(half.modes, [[1632, 8]]);
  assert.equal(half.d.half, true);
  assert.equal(half.d.blockH, 8);
  assert.equal(half.d.flags, 8);

  // newx=101 is width 1616, which is not greater than 1616.
  //   101100 1100101 0000001 0000 = cd 14 08. Height 16, full blocks.
  const edge = run(hex('1d 20 40 c0 10 61 b5 cd 14 08'));
  assert.deepEqual(edge.modes, [[1616, 16]]);
  assert.equal(edge.d.half, false);
  assert.equal(edge.d.blockH, 16);

  // newx=127, rows=101, extra=0 → 2032 x 1616, taller than 1600.
  //   101100 1111111 1100101 0000 = cd 7f 0a.
  // The mode is refused. No picture is allocated.
  const big = run(hex('cd 7f 0a'));
  assert.equal(big.modes.length, 0);
  assert.equal(big.d.width, 0);
  assert.equal(big.d.state, 38);
  assert.equal(big.d.pixels.length, 0);
});

test('hand: power off blanks, exit, end of frame', () => {
  // The red fill is 32 bits, so it ends on START with nothing left in the
  // accumulator. Commands appended after it are not mixed into its last byte.
  const pic = hex('0d 10 08 f8 01 f8 ff');
  function pack(bitstr) {
    const a = [];
    let acc = 0;
    let n = 0;
    for (const c of bitstr) {
      if (c === ' ') continue;
      acc |= (c === '1' ? 1 : 0) << n;
      if (++n === 8) { a.push(acc); acc = 0; n = 0; }
    }
    if (n) a.push(acc);
    return Uint8Array.from(a);
  }
  function cat(a, b) {
    const o = new Uint8Array(a.length + b.length);
    o.set(a, 0);
    o.set(b, a.length);
    return o;
  }
  // Opcode 5: 10111 00000101 0. The blank runs before the two pad bits.
  const r = run(cat(pic, pack('10111 000001010')));
  assert.deepEqual(r.events, [['power', false]]);
  assert.equal(r.d.pixels[0], 0);
  assert.equal(r.d.pixels[1], 0);
  assert.equal(r.d.pixels[2], 0);

  // Opcode 128: 10111 10000000 0. End of frame presents the rectangles.
  const fr = run(cat(pic, pack('10111 100000000')));
  assert.equal(fr.frames.length, 1);
  assert.ok(fr.frames[0].length >= 1);
  assert.equal(fr.d.pixels[0], 255);

  // Opcode 1: 10111 00000001 0.
  const ex = run(pack('10111 000000010'));
  assert.deepEqual(ex.events, [['exit', null]]);
  assert.equal(ex.d.exited, true);
  assert.ok(ex.d.seen[37] > 0);
  ex.d.push(hex('0d 10 08'));
  assert.equal(ex.modes.length, 0);
});

function picture(width, height, paint, bpcValue, flags) {
  const max = (1 << (5 - (bpcValue & 3))) - 1;
  const packed = new Uint32Array(width * height);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) packed[y * width + x] = paint(x, y, max) & ((max << (2 * (5 - (bpcValue & 3)))) | (max << (5 - (bpcValue & 3))) | max);
  }
  return { width, height, packed, bpcValue, flags: flags || 0, license: 1, enc: 0 };
}

function checkPicture(t, opts) {
  const bytes = enc.encodePacked(opts);
  const whole = run(bytes);
  const bpc = 5 - (opts.bpcValue & 3);
  const n = opts.width * opts.height;
  for (let i = 0; i < n; i++) {
    const e = enc.expandPacked(opts.packed[i], bpc, false);
    const o = i * 4;
    if (whole.d.pixels[o] !== e[0] || whole.d.pixels[o + 1] !== e[1] ||
        whole.d.pixels[o + 2] !== e[2] || whole.d.pixels[o + 3] !== 255) {
      assert.fail(`${t} pixel ${i} got ${whole.d.pixels[o]},${whole.d.pixels[o + 1]},${whole.d.pixels[o + 2]} want ${e.join(',')}`);
    }
  }
  if (whole.d.state === 38) assert.fail(`${t} latched`);
  return { bytes, whole };
}

test('round trip: flat, text, noise, gradient, every depth, half-height', () => {
  const depths = [0, 1, 2, 3];
  for (const bpcValue of depths) {
    const max = (1 << (5 - bpcValue)) - 1;
    const grey = (v) => (v << (2 * (5 - bpcValue))) | (v << (5 - bpcValue)) | v;
    checkPicture('flat ' + bpcValue, picture(32, 16, () => grey(max), bpcValue, 0));
    checkPicture('flat0 ' + bpcValue, picture(32, 16, () => 0, bpcValue, 0));
    checkPicture('text ' + bpcValue, picture(64, 32, (x, y) => {
      const col = (x >> 3) & 1;
      const row = (y >> 3) & 1;
      const ink = ((x & 7) === 1 || (y & 7) === 2) ? max : 0;
      const v = (col ^ row) ? ink : (max - ink);
      return grey(v);
    }, bpcValue, 0));
    let seed = 3 + bpcValue * 17;
    checkPicture('noise ' + bpcValue, picture(32, 16, () => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      const r = seed % (max + 1);
      const g = (seed >>> 8) % (max + 1);
      const b = (seed >>> 16) % (max + 1);
      const bits = 5 - bpcValue;
      return (r << (2 * bits)) | (g << bits) | b;
    }, bpcValue, 0));
    checkPicture('grad ' + bpcValue, picture(48, 16, (x, y) => {
      const bits = 5 - bpcValue;
      const r = Math.round(x * max / 47);
      const g = Math.round(y * max / 15);
      const b = Math.round(((x + y) & 7) * max / 7);
      return (r << (2 * bits)) | (g << bits) | b;
    }, bpcValue, 0));
  }

  const halfW = 1632;
  const halfH = 16;
  for (const bpcValue of depths) {
    const max = (1 << (5 - bpcValue)) - 1;
    const bits = 5 - bpcValue;
    const grey = (v) => (v << (2 * bits)) | (v << bits) | v;
    const samples = [
      ['half flat', () => grey(max)],
      ['half text', (x, y) => grey(((x & 7) === 0 || (y & 7) === 0) ? max : 0)],
      ['half grad', (x, y) => {
        const r = Math.round((x % 64) * max / 63);
        const g = Math.round((y & 7) * max / 7);
        const b = max - r;
        return (r << (2 * bits)) | (g << bits) | b;
      }],
    ];
    let seed = 99 + bpcValue;
    samples.push(['half noise', () => {
      seed = (seed * 1103515245 + 12345) >>> 0;
      const r = seed % (max + 1);
      const g = (seed >>> 5) % (max + 1);
      const b = (seed >>> 11) % (max + 1);
      return (r << (2 * bits)) | (g << bits) | b;
    }]);
    for (const [name, paint] of samples) {
      const opts = picture(halfW, halfH, paint, bpcValue, 0x08);
      const got = checkPicture(name + ' ' + bpcValue, opts);
      assert.equal(got.whole.d.half, true);
      assert.equal(got.whole.d.blockH, 8);
    }
  }

  const notHalf = picture(1632, 16, (x, y) => {
    const v = (y < 8) ? 31 : 0;
    return (v << 10) | (v << 5) | v;
  }, 0, 0);
  const wide = checkPicture('wide but flag off', notHalf);
  assert.equal(wide.whole.d.half, false);
  assert.equal(wide.whole.d.blockH, 16);
});

test('every state except HUNT and the unused PIXCODE jump', () => {
  const seen = new Uint32Array(48);
  function add(bytes) {
    const r = run(bytes);
    for (let i = 0; i < 48; i++) seen[i] += r.d.seen[i];
    return r;
  }
  const tour = add(enc.encodeStateTour());
  assert.equal(tour.d.seen[38] > 0, true, 'tour should latch on the explicit duplicate');
  const e = new enc.Enc();
  e.firmware([], 1);
  const ex = add(e.finish());
  assert.equal(ex.d.exited, true);
  add(enc.encodePacked(picture(32, 16, () => 0x7fff, 0, 0)));

  const missing = [];
  for (let i = 0; i < 48; i++) {
    if (i === 35 || i === 43) continue;
    if (seen[i] === 0) missing.push(i + ' ' + NAMES[i]);
  }
  assert.deepEqual(missing, []);
  assert.equal(seen[35], 0);
  assert.equal(seen[43], 0);
});

test('cut anywhere: whole, byte by byte, random slices', () => {
  const opts = picture(64, 32, (x, y) => {
    const r = (x * 3) & 31;
    const g = (y * 5) & 31;
    const b = (x + y) & 31;
    return (r << 10) | (g << 5) | b;
  }, 0, 0);
  const bytes = enc.encodePacked(opts);
  function decode(push) {
    const events = [];
    const d = new DVC({
      onMode(w, h) { events.push('m' + w + 'x' + h); },
      onFrame(rects) { events.push('f' + rects.length); },
      onEvent(name, value) {
        events.push(name + ':' + (value && value.text ? value.text : JSON.stringify(value)));
      },
    });
    push(d);
    return { pix: Buffer.from(d.pixels).toString('hex'), events, state: d.state };
  }
  const whole = decode((d) => d.push(bytes));
  const byByte = decode((d) => {
    for (let i = 0; i < bytes.length; i++) d.push(bytes.subarray(i, i + 1));
  });
  let seed = 0x12345678;
  const rnd = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  };
  const sliced = decode((d) => {
    let i = 0;
    while (i < bytes.length) {
      const n = (rnd() % 7) + 1;
      d.push(bytes.subarray(i, Math.min(bytes.length, i + n)));
      i += n;
    }
  });
  assert.equal(byByte.pix, whole.pix);
  assert.equal(sliced.pix, whole.pix);
  assert.deepEqual(byByte.events, whole.events);
  assert.deepEqual(sliced.events, whole.events);
  assert.equal(byByte.state, whole.state);
  assert.equal(sliced.state, whole.state);
});

test('hostile input does not throw or grow past the cap', () => {
  let seed = 1;
  const rnd = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  };
  const buf = new Uint8Array(64);
  for (let i = 0; i < (Number(process.env.DVC_STREAMS) || 50000); i++) { // a million in the delivery's own run
    const n = (rnd() % buf.length) + 1;
    for (let j = 0; j < n; j++) buf[j] = rnd() & 255;
    const d = new DVC();
    d.push(buf.subarray(0, n));
    if ((i & 15) === 0) d.push(buf.subarray(0, n));
    if (d.width > 2560 || d.height > 1600) assert.fail('size cap');
    if (d.pixels.length !== d.width * d.height * 4) assert.fail('buffer size');
  }
  const d = new DVC();
  const chunk = new Uint8Array(4096);
  for (let i = 0; i < chunk.length; i++) chunk[i] = rnd() & 255;
  for (let i = 0; i < 40; i++) d.push(chunk);
  assert.ok(d.buf.length < 1024 * 1024);
  assert.ok(d.width <= 2560 && d.height <= 1600);

  const latched = new DVC({
    onEvent(name) { if (name === 'refresh') latched._got = true; },
  });
  latched.push(hex('02'));
  const ff = new Uint8Array(4096);
  ff.fill(0xff);
  latched.push(ff);
  assert.equal(latched._got, true);
  assert.equal(latched.state, 38);
});

test('a 1600x900 text screen decodes in under 50 ms', () => {
  const w = 1600;
  const h = 900;
  const packed = new Uint32Array(w * h);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const ink = ((x & 7) === 1 || (x & 7) === 2) && (y & 15) > 2 && (y & 15) < 14;
      const v = ink ? 31 : 0;
      packed[y * w + x] = (v << 10) | (v << 5) | v;
    }
  }
  const bytes = enc.encodePacked({
    width: w, height: h, packed, bpcValue: 0, flags: 0, license: 1, enc: 0,
  });
  const d = new DVC();
  d.push(bytes);
  for (let i = 0; i < w * h; i += 64) {
    const e = enc.expandPacked(packed[i], 5, false);
    const o = i * 4;
    if (d.pixels[o] !== e[0] || d.pixels[o + 1] !== e[1] || d.pixels[o + 2] !== e[2]) {
      assert.fail('warmup pixel ' + i);
    }
  }
  const ink = (8 * w + 1) * 4;
  assert.equal(d.pixels[ink], 255, 'text ink pixel');
  const t0 = process.hrtime.bigint();
  const d2 = new DVC();
  d2.push(bytes);
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  console.log('SPEED_MS ' + ms.toFixed(2) + ' bytes ' + bytes.length);
  assert.equal(d2.pixels[ink], 255);
  assert.equal(d2.pixels[0], 0);
  assert.ok(ms < 50, 'decode took ' + ms + ' ms');
});
