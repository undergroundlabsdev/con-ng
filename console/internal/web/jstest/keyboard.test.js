// SPDX-License-Identifier: GPL-2.0-only
// Tests of the virtual keyboard of the screens (static/keyboard.js) and of what the viewers make
// of its keys, run with: node --test
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const K = require("../static/keyboard.js");
const V = require("../../webterm/screen/src/vnc.js");
const R = require("../../webterm/screen/src/rdp.js");

function board() {
  const sent = [], b = K.board((code, down, mods) => sent.push((down ? "+" : "-") + code + (mods.length ? " " + mods.join(",") : "")));
  return { b, take: () => sent.splice(0) };
}

test("a key goes down and up, and repeats while it is held", () => {
  const { b, take } = board();
  b.down("F2"); b.again(); b.again(); b.up();
  assert.deepEqual(take(), ["+F2", "+F2", "+F2", "-F2"]);
  b.up(); b.again();
  assert.deepEqual(take(), [], "nothing is held any more");
});

test("a modifier pressed once counts for the next key only", () => {
  const { b, take } = board();
  b.mod("AltLeft");
  assert.equal(b.state("AltLeft"), "once");
  assert.deepEqual(take(), []);
  b.down("F4"); b.up();
  assert.deepEqual(take(), ["+AltLeft AltLeft", "+F4 AltLeft", "-F4 AltLeft", "-AltLeft"]);
  assert.equal(b.state("AltLeft"), "");
  b.down("F4"); b.up();
  assert.deepEqual(take(), ["+F4", "-F4"]);
});

test("several modifiers: down in their order, up the other way round", () => {
  const { b, take } = board();
  b.mod("ControlLeft"); b.mod("AltLeft"); b.down("F2"); b.up();
  assert.deepEqual(take().map((s) => s.split(" ")[0]), ["+ControlLeft", "+AltLeft", "+F2", "-F2", "-AltLeft", "-ControlLeft"]);
});

test("pressed twice it stays down until it is pressed again", () => {
  const { b, take } = board();
  b.mod("AltLeft"); b.mod("AltLeft");
  assert.equal(b.state("AltLeft"), "held");
  assert.deepEqual(take(), ["+AltLeft AltLeft"]);
  b.down("Tab"); b.up(); b.down("Tab"); b.up();
  // said again before each key: the device forgets it when the browser's window was away
  assert.deepEqual(take().map((s) => s.split(" ")[0]), ["+AltLeft", "+Tab", "-Tab", "+AltLeft", "+Tab", "-Tab"]);
  b.mod("AltLeft");
  assert.deepEqual(take(), ["-AltLeft"]);
  assert.equal(b.state("AltLeft"), "");
});

test("letting go of all: what is down goes up, once", () => {
  const { b, take } = board();
  b.mod("ControlLeft"); b.mod("ControlLeft"); b.mod("ShiftLeft"); b.down("KeyA"); take();
  b.release();
  assert.deepEqual(take().map((s) => s.split(" ")[0]), ["-KeyA", "-ShiftLeft", "-ControlLeft"]);
  b.release();
  assert.deepEqual(take(), []);
  b.mod("ShiftLeft"); b.release();
  assert.deepEqual(take(), [], "only marked, never sent");
  b.mod("MetaLeft"); b.mod("MetaLeft"); b.forget();
  assert.deepEqual(take().length, 1, "the connection is gone: nothing more is sent");
  assert.equal(b.state("MetaLeft"), "");
});

test("a second finger: the first key goes up before the next goes down", () => {
  const { b, take } = board();
  b.down("KeyA"); b.down("KeyB"); b.up();
  assert.deepEqual(take(), ["+KeyA", "-KeyA", "+KeyB", "-KeyB"]);
});

test("the rows: every key is known to both viewers, each row is as wide as the others", () => {
  const seen = new Set();
  for (const part of ["main", "side"]) {
    for (const row of K.ROWS[part]) {
      assert.equal(row.reduce((n, k) => n + k.w, 0), part === "main" ? 15 : 3, JSON.stringify(row.map((k) => k.code)));
      for (const k of row) {
        if (!k.code) continue;
        seen.add(k.code);
        assert.ok(k.text, k.code);
        assert.ok(k.code === "Pause" || R.KEYS[k.code], "RDP: " + k.code);
        assert.ok(V.keysym(k.code, false) > 0, "VNC: " + k.code);
      }
    }
  }
  for (const c of ["Escape", "F1", "F12", "Tab", "Enter", "Backspace", "Space", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Insert", "Delete", "Home", "End",
    "PageUp", "PageDown", "PrintScreen", "ScrollLock", "Pause", "MetaLeft", "ContextMenu", "AltLeft", "AltRight", "ControlLeft", "ShiftLeft", "CapsLock"]) assert.ok(seen.has(c), c);
  assert.equal([...seen].filter((c) => /^(Key|Digit)/.test(c)).length, 36);
});

test("VNC: the key's sign, with Shift and without", () => {
  const s = (c, shift) => String.fromCharCode(V.keysym(c, shift));
  assert.equal(s("KeyA", false) + s("KeyA", true) + s("Digit2", false) + s("Digit2", true) + s("Slash", true) + s("Backquote", true) + s("Space", true), "aA2@?~ ");
  assert.equal(V.keysym("F1"), 0xffbe);
  assert.equal(V.keysym("F12"), 0xffc9);
  assert.equal(V.keysym("Delete"), 0xffff);
  assert.equal(V.keysym("MetaLeft"), 0xffeb);
  assert.equal(V.keysym("constructor"), 0);
  assert.equal(V.keysym(undefined), 0);
});

test("RDP: the scan codes of the board's keys", () => {
  assert.deepEqual(R.boardKey({ code: "KeyA", down: true }), [[0x1e, true]]);
  assert.deepEqual(R.boardKey({ code: "MetaLeft", down: false }), [[0xe05b, false]]);
  assert.deepEqual(R.boardKey({ code: "Pause", down: true, mods: [] }), [[0x1d, true], [0x45, true], [0x45, false], [0x1d, false]]);
  assert.deepEqual(R.boardKey({ code: "Pause", down: true, mods: ["ControlLeft"] }), [[0xe046, true], [0xe046, false]]);
  assert.deepEqual(R.boardKey({ code: "Pause", down: false, mods: [] }), []);
  for (const bad of [null, {}, { code: "constructor", down: true }, "KeyA"]) assert.deepEqual(R.boardKey(bad), []);
});
