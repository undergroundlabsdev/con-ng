// SPDX-License-Identifier: GPL-2.0-only
// Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
//
// Browser keys and mouse. Appendix section 4, and the message table in the task.
// KeyboardEvent.code is a key position. Usages are the USB HID keyboard page.
// The six report slots keep the keys that went down first. A seventh is held
// back until one of those six is released.

(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.Input = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  // Bit 0 is Left Control. Appendix section 4, "Keyboard".
  const MOD = {
    ControlLeft: 0x01,
    ShiftLeft: 0x02,
    AltLeft: 0x04,
    MetaLeft: 0x08,
    ControlRight: 0x10,
    ShiftRight: 0x20,
    AltRight: 0x40,
    MetaRight: 0x80,
    OSLeft: 0x08, // older Firefox
    OSRight: 0x80,
  };

  // USB HID Usage Tables, Keyboard/Keypad page (0x07). UI Events code names.
  const KEY = {
    KeyA: 0x04, KeyB: 0x05, KeyC: 0x06, KeyD: 0x07, KeyE: 0x08, KeyF: 0x09,
    KeyG: 0x0a, KeyH: 0x0b, KeyI: 0x0c, KeyJ: 0x0d, KeyK: 0x0e, KeyL: 0x0f,
    KeyM: 0x10, KeyN: 0x11, KeyO: 0x12, KeyP: 0x13, KeyQ: 0x14, KeyR: 0x15,
    KeyS: 0x16, KeyT: 0x17, KeyU: 0x18, KeyV: 0x19, KeyW: 0x1a, KeyX: 0x1b,
    KeyY: 0x1c, KeyZ: 0x1d,
    Digit1: 0x1e, Digit2: 0x1f, Digit3: 0x20, Digit4: 0x21, Digit5: 0x22,
    Digit6: 0x23, Digit7: 0x24, Digit8: 0x25, Digit9: 0x26, Digit0: 0x27,
    Enter: 0x28, Escape: 0x29, Backspace: 0x2a, Tab: 0x2b, Space: 0x2c,
    Minus: 0x2d, Equal: 0x2e, BracketLeft: 0x2f, BracketRight: 0x30,
    Backslash: 0x31, IntlHash: 0x32, Semicolon: 0x33, Quote: 0x34,
    Backquote: 0x35, Comma: 0x36, Period: 0x37, Slash: 0x38, CapsLock: 0x39,
    F1: 0x3a, F2: 0x3b, F3: 0x3c, F4: 0x3d, F5: 0x3e, F6: 0x3f,
    F7: 0x40, F8: 0x41, F9: 0x42, F10: 0x43, F11: 0x44, F12: 0x45,
    PrintScreen: 0x46, ScrollLock: 0x47, Pause: 0x48, Insert: 0x49,
    Home: 0x4a, PageUp: 0x4b, Delete: 0x4c, End: 0x4d, PageDown: 0x4e,
    ArrowRight: 0x4f, ArrowLeft: 0x50, ArrowDown: 0x51, ArrowUp: 0x52,
    NumLock: 0x53, NumpadDivide: 0x54, NumpadMultiply: 0x55,
    NumpadSubtract: 0x56, NumpadAdd: 0x57, NumpadEnter: 0x58,
    Numpad1: 0x59, Numpad2: 0x5a, Numpad3: 0x5b, Numpad4: 0x5c, Numpad5: 0x5d,
    Numpad6: 0x5e, Numpad7: 0x5f, Numpad8: 0x60, Numpad9: 0x61, Numpad0: 0x62,
    NumpadDecimal: 0x63,
    IntlBackslash: 0x64, ContextMenu: 0x65, NumpadEqual: 0x67,
    NumpadComma: 0x85,
    IntlRo: 0x87, KanaMode: 0x88, IntlYen: 0x89, Convert: 0x8a, NonConvert: 0x8b,
    Lang1: 0x90, Lang2: 0x91, Lang3: 0x92, Lang4: 0x93, Lang5: 0x94,
  };

  function Input() {
    this.mods = 0;
    this.order = [];
  }

  function usage(code) {
    return Object.prototype.hasOwnProperty.call(KEY, code) ? KEY[code] : 0;
  }

  function report(self) {
    const b = new Uint8Array(8);
    b[0] = 1;
    b[1] = self.mods & 255;
    const n = self.order.length < 6 ? self.order.length : 6;
    for (let i = 0; i < n; i++) b[2 + i] = self.order[i];
    return b;
  }

  Input.prototype.keyDown = function (code) {
    if (typeof code !== 'string') return null;
    if (Object.prototype.hasOwnProperty.call(MOD, code)) {
      const bit = MOD[code];
      if (this.mods & bit) return null;
      this.mods |= bit;
      return report(this);
    }
    const hid = usage(code);
    if (hid === 0) return null;
    if (this.order.indexOf(hid) >= 0) return null;
    this.order.push(hid);
    return report(this);
  };

  Input.prototype.keyUp = function (code) {
    if (typeof code !== 'string') return null;
    if (Object.prototype.hasOwnProperty.call(MOD, code)) {
      const bit = MOD[code];
      if ((this.mods & bit) === 0) return null;
      this.mods &= ~bit;
      // macOS tells no key up while Cmd is held.
      if (bit === MOD.MetaLeft || bit === MOD.MetaRight) this.order.length = 0;
      return report(this);
    }
    const hid = usage(code);
    if (hid === 0) return null;
    const i = this.order.indexOf(hid);
    if (i < 0) return null;
    this.order.splice(i, 1);
    return report(this);
  };

  // Down and up at once, for a key that the browser tells only once: a list of reports.
  Input.prototype.tap = function (code) {
    return [this.keyDown(code), this.keyUp(code)].filter(Boolean);
  };

  Input.prototype.allUp = function () {
    this.mods = 0;
    this.order.length = 0;
    const b = new Uint8Array(8);
    b[0] = 1;
    return b;
  };

  // Appendix section 4: mods 0x05 and Delete (0x4C), then after 250 ms the
  // modifiers with no keys, then the all-up report. The description does not
  // say how long after the second report the third one waits. Both are at
  // 250 ms, in that order. Change the two numbers here if a capture disagrees.
  Input.prototype.ctrlAltDel = function () {
    this.mods = 0;
    this.order.length = 0;
    const down = new Uint8Array(8);
    down[0] = 1;
    down[1] = 0x05;
    down[2] = 0x4c;
    const mid = new Uint8Array(8);
    mid[0] = 1;
    mid[1] = 0x05;
    const up = new Uint8Array(8);
    up[0] = 1;
    return [
      { after_ms: 0, bytes: down },
      { after_ms: 250, bytes: mid },
      { after_ms: 250, bytes: up },
    ];
  };

  // Please send the full picture again.
  Input.prototype.refresh = function () {
    return Uint8Array.of(3);
  };

  // The answer to the iLO's request for one (firmware command 16).
  Input.prototype.ack = function () {
    return Uint8Array.of(4);
  };

  function clamp8(n) {
    return Math.max(-128, Math.min(127, n)) & 255;
  }

  // dx and dy are already "dy positive up". They are not negated here.
  // x and y are pixels. Scale is floor(3000 * px / span), clamped to 0..3000.
  // A span of 0 or less yields 0. Wheel is the signed byte the iLO expects
  // (±120), not a notch count.
  Input.prototype.mouse = function (x, y, dx, dy, buttons, wheel, w, h) {
    function scale(px, span) {
      if (!(span > 0)) return 0;
      let v = Math.floor((3000 * px) / span);
      if (v < 0) v = 0;
      if (v > 3000) v = 3000;
      return v;
    }
    const sx = scale(x, w);
    const sy = scale(y, h);
    const b = new Uint8Array(9);
    b[0] = 2;
    b[1] = sx & 255;
    b[2] = (sx >> 8) & 255;
    b[3] = sy & 255;
    b[4] = (sy >> 8) & 255;
    b[5] = clamp8(dx);
    b[6] = clamp8(dy);
    b[7] = (buttons | 0) & 255;
    b[8] = clamp8(wheel);
    return b;
  };

  Input.MOD = MOD;
  Input.KEY = KEY;
  return Input;
});
