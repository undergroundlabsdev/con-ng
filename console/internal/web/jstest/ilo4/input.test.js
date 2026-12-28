// SPDX-License-Identifier: GPL-2.0-only
// Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const Input = require('../../../webterm/screen/src/ilo4/input.js');

test('letter, shift, auto-repeat, unknown', () => {
  const k = new Input();
  const a = k.keyDown('KeyA');
  assert.deepEqual([...a], [1, 0, 0x04, 0, 0, 0, 0, 0]);
  assert.equal(k.keyDown('KeyA'), null);
  assert.equal(k.keyDown('NotAKey'), null);
  const sh = k.keyDown('ShiftLeft');
  assert.equal(sh[1], 0x02);
  assert.equal(sh[2], 0x04);
  assert.equal(k.keyDown('ShiftLeft'), null);
  const up = k.keyUp('KeyA');
  assert.equal(up[2], 0);
  assert.equal(up[1], 0x02);
  assert.equal(k.keyUp('KeyA'), null);
});

test('seven keys keep the six pressed first', () => {
  const k = new Input();
  const names = ['KeyA', 'KeyB', 'KeyC', 'KeyD', 'KeyE', 'KeyF', 'KeyG'];
  let last;
  for (const n of names) last = k.keyDown(n);
  assert.deepEqual([...last].slice(2), [0x04, 0x05, 0x06, 0x07, 0x08, 0x09]);
  const rel = k.keyUp('KeyA');
  assert.deepEqual([...rel].slice(2), [0x05, 0x06, 0x07, 0x08, 0x09, 0x0a]);
});

test('allUp is the zero report and later keys start clean', () => {
  const k = new Input();
  k.keyDown('ControlLeft');
  k.keyDown('KeyZ');
  const z = k.allUp();
  assert.deepEqual([...z], [1, 0, 0, 0, 0, 0, 0, 0]);
  const again = k.allUp();
  assert.deepEqual([...again], [1, 0, 0, 0, 0, 0, 0, 0]);
  assert.equal(k.keyDown('KeyA')[2], 0x04);
});

test('ctrl+alt+del timing guess and a following key', () => {
  const k = new Input();
  k.keyDown('KeyA');
  const seq = k.ctrlAltDel();
  assert.equal(seq.length, 3);
  assert.equal(seq[0].after_ms, 0);
  assert.deepEqual([...seq[0].bytes], [1, 0x05, 0x4c, 0, 0, 0, 0, 0]);
  assert.equal(seq[1].after_ms, 250);
  assert.deepEqual([...seq[1].bytes], [1, 0x05, 0, 0, 0, 0, 0, 0]);
  assert.equal(seq[2].after_ms, 250);
  assert.deepEqual([...seq[2].bytes], [1, 0, 0, 0, 0, 0, 0, 0]);
  assert.equal(k.keyDown('KeyB')[2], 0x05);
});

test('105-key and Japanese usages', () => {
  const k = new Input();
  assert.equal(k.keyDown('IntlBackslash')[2], 0x64);
  k.allUp();
  assert.equal(k.keyDown('IntlHash')[2], 0x32);
  k.allUp();
  assert.equal(k.keyDown('IntlRo')[2], 0x87);
  k.allUp();
  assert.equal(k.keyDown('KanaMode')[2], 0x88);
  k.allUp();
  assert.equal(k.keyDown('IntlYen')[2], 0x89);
  k.allUp();
  assert.equal(k.keyDown('Convert')[2], 0x8a);
  k.allUp();
  assert.equal(k.keyDown('NonConvert')[2], 0x8b);
  k.allUp();
  assert.equal(k.keyDown('Lang1')[2], 0x90);
  k.allUp();
  assert.equal(k.keyDown('Lang2')[2], 0x91);
  k.allUp();
  assert.equal(k.keyDown('NumpadEnter')[2], 0x58);
  k.allUp();
  assert.equal(k.keyDown('ContextMenu')[2], 0x65);
  const both = new Input();
  both.keyDown('ControlRight');
  both.keyDown('AltRight');
  both.keyDown('MetaRight');
  const r = both.keyDown('MetaLeft');
  assert.equal(r[1], 0x10 | 0x40 | 0x80 | 0x08);
});

test('mouse scale, signs, refresh', () => {
  const k = new Input();
  const m = k.mouse(0, 0, 0, 0, 0, 0, 1600, 900);
  assert.deepEqual([...m], [2, 0, 0, 0, 0, 0, 0, 0, 0]);
  const mid = k.mouse(800, 450, -3, 4, 0x01, 120, 1600, 900);
  assert.equal(mid[0], 2);
  assert.equal(mid[1] | (mid[2] << 8), 1500);
  assert.equal(mid[3] | (mid[4] << 8), 1500);
  assert.equal(mid[5], 256 - 3);
  assert.equal(mid[6], 4);
  assert.equal(mid[7], 1);
  assert.equal(mid[8], 120);
  const neg = k.mouse(1599, 899, 200, -200, 0, -120, 1600, 900);
  assert.equal(neg[1] | (neg[2] << 8), Math.floor(3000 * 1599 / 1600));
  assert.equal(neg[5], 127);
  assert.equal(neg[6], 256 - 128);
  assert.equal(neg[8], 256 - 120);
  const edge = k.mouse(-5, 5, 0, 0, 0, 0, 0, 0);
  assert.equal(edge[1] | (edge[2] << 8), 0);
  assert.equal(edge[3] | (edge[4] << 8), 0);
  const far = k.mouse(9999, 9999, 0, 0, 0, 0, 100, 100);
  assert.equal(far[1] | (far[2] << 8), 3000);
  assert.equal(far[3] | (far[4] << 8), 3000);
  assert.deepEqual([...k.refresh()], [3]);
});

// --- con-ng's own ---
const bytes = (a) => a && [...a];

test('each of the 105 keys has its number of the HID table', () => {
  const want = {};
  const from = (n, names) => names.forEach((c, i) => { want[c] = n + i; });
  from(0x04, [...'ABCDEFGHIJKLMNOPQRSTUVWXYZ'].map((c) => 'Key' + c));
  from(0x1e, [...'1234567890'].map((c) => 'Digit' + c));
  from(0x28, ['Enter', 'Escape', 'Backspace', 'Tab', 'Space', 'Minus', 'Equal', 'BracketLeft', 'BracketRight', 'Backslash']);
  from(0x33, ['Semicolon', 'Quote', 'Backquote', 'Comma', 'Period', 'Slash', 'CapsLock']);
  from(0x3a, Array.from({ length: 12 }, (_, i) => 'F' + (i + 1)));
  from(0x46, ['PrintScreen', 'ScrollLock', 'Pause', 'Insert', 'Home', 'PageUp', 'Delete', 'End', 'PageDown', 'ArrowRight', 'ArrowLeft', 'ArrowDown', 'ArrowUp',
    'NumLock', 'NumpadDivide', 'NumpadMultiply', 'NumpadSubtract', 'NumpadAdd', 'NumpadEnter']);
  from(0x59, [...'1234567890'].map((c) => 'Numpad' + c));
  from(0x63, ['NumpadDecimal', 'IntlBackslash', 'ContextMenu']);
  assert.equal(Object.keys(want).length, 97);
  for (const [c, n] of Object.entries(want)) {
    const k = new Input();
    assert.deepEqual(bytes(k.keyDown(c)), [1, 0, n, 0, 0, 0, 0, 0], c);
    assert.deepEqual(bytes(k.keyUp(c)), [1, 0, 0, 0, 0, 0, 0, 0], c);
  }
  ['ControlLeft', 'ShiftLeft', 'AltLeft', 'MetaLeft', 'ControlRight', 'ShiftRight', 'AltRight', 'MetaRight'].forEach((c, i) => {
    const k = new Input();
    assert.deepEqual(bytes(k.keyDown(c)), [1, 1 << i, 0, 0, 0, 0, 0, 0], c);
  });
});

test('names that are not keys, and the old names of the Windows keys', () => {
  const k = new Input();
  for (const c of ['constructor', 'toString', '__proto__', 'valueOf', '', 'Unidentified', undefined, 5]) {
    assert.equal(k.keyDown(c), null);
    assert.equal(k.keyUp(c), null);
  }
  assert.equal(k.order.length, 0);
  assert.equal(k.keyDown('OSLeft')[1], 0x08);
  assert.equal(k.keyDown('OSRight')[1], 0x88);
});

test('macOS tells no key up while Cmd is held: they are up when Cmd is', () => {
  const k = new Input();
  k.keyDown('MetaLeft');
  k.keyDown('ShiftLeft');
  k.keyDown('KeyC');
  assert.deepEqual(bytes(k.keyUp('MetaLeft')), [1, 0x02, 0, 0, 0, 0, 0, 0]);
  assert.equal(k.keyUp('KeyC'), null);
});

test('a tap of a key that the browser tells only once', () => {
  const k = new Input();
  k.keyDown('ShiftLeft');
  assert.deepEqual(k.tap('PrintScreen').map(bytes), [[1, 2, 0x46, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0, 0, 0]]);
  assert.deepEqual(k.tap('Nothing'), []);
});

test('mouse: whatever comes in, the message is within its limits', () => {
  const k = new Input(), odd = [NaN, Infinity, -Infinity, undefined, null, 1e10, -1e10, -0.5, 3000.7];
  for (const a of odd) for (const b of odd) {
    const m = k.mouse(a, b, b, a, a, b, 1600, 900), v = new DataView(m.buffer);
    assert.equal(m.length, 9);
    assert.ok(v.getUint16(1, true) <= 3000 && v.getUint16(3, true) <= 3000);
  }
  assert.deepEqual([...k.mouse(0, 0, 2 ** 31, -(2 ** 31) - 1, 0, 0, 10, 10)].slice(5, 7), [127, 128]);
});
