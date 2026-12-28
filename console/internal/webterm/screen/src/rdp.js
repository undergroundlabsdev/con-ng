// SPDX-License-Identifier: GPL-2.0-only
// A Windows' screen: the frame's side of the RDP viewer. The viewer runs in a Worker
// (rdp-worker.js), which is ended here when one call takes too long. Here are the canvas, the
// keys and the mouse. con-ng has made the login already.
"use strict";
(function (root) {
  var START = 30000, CALL = 5000;     // ms that the viewer may take to start, and for one call
  var WAITING = 16 << 20;             // bytes that may wait for it

  // The keys' scan codes by their place on the keyboard (KeyboardEvent.code); from 0xe000 on the
  // extended ones. What they mean is the server's keyboard layout.
  var KEYS = { Escape: 1, Minus: 0x0c, Equal: 0x0d, Backspace: 0x0e, Tab: 0x0f, BracketLeft: 0x1a, BracketRight: 0x1b, Enter: 0x1c, ControlLeft: 0x1d,
    Semicolon: 0x27, Quote: 0x28, Backquote: 0x29, ShiftLeft: 0x2a, Backslash: 0x2b, Comma: 0x33, Period: 0x34, Slash: 0x35, ShiftRight: 0x36,
    NumpadMultiply: 0x37, AltLeft: 0x38, Space: 0x39, CapsLock: 0x3a, NumLock: 0x45, ScrollLock: 0x46, NumpadSubtract: 0x4a, NumpadAdd: 0x4e,
    Numpad7: 0x47, Numpad8: 0x48, Numpad9: 0x49, Numpad4: 0x4b, Numpad5: 0x4c, Numpad6: 0x4d, Numpad1: 0x4f, Numpad2: 0x50, Numpad3: 0x51, Numpad0: 0x52,
    NumpadDecimal: 0x53, IntlBackslash: 0x56, F11: 0x57, F12: 0x58, NumpadEqual: 0x59, F24: 0x76,
    KanaMode: 0x70, Lang2: 0x71, Lang1: 0x72, IntlRo: 0x73, Convert: 0x79, NonConvert: 0x7b, IntlYen: 0x7d, NumpadComma: 0x7e,
    NumpadEnter: 0xe01c, ControlRight: 0xe01d, NumpadDivide: 0xe035, PrintScreen: 0xe037, AltRight: 0xe038, Home: 0xe047, ArrowUp: 0xe048, PageUp: 0xe049,
    ArrowLeft: 0xe04b, ArrowRight: 0xe04d, End: 0xe04f, ArrowDown: 0xe050, PageDown: 0xe051, Insert: 0xe052, Delete: 0xe053,
    MetaLeft: 0xe05b, MetaRight: 0xe05c, OSLeft: 0xe05b, OSRight: 0xe05c, ContextMenu: 0xe05d };
  "1234567890".split("").forEach(function (c, i) { KEYS["Digit" + c] = 2 + i; });
  ["QWERTYUIOP", "ASDFGHJKL", "ZXCVBNM"].forEach(function (r, i) { r.split("").forEach(function (c, k) { KEYS["Key" + c] = [0x10, 0x1e, 0x2c][i] + k; }); });
  for (var i = 1; i <= 10; i++) KEYS["F" + i] = 0x3a + i;
  for (i = 13; i <= 23; i++) KEYS["F" + i] = 0x64 + i - 13;
  var MODIFIER = /^(Control|Shift|Alt|Meta|OS)/, LOCK = /^(CapsLock|NumLock|ScrollLock)$/;

  // keys turns the browser's key events into the server's: [[scan code, down], ...].
  function keys() {
    var down = {};
    function up() { down = {}; }
    function on(e, isDown) {
      var code = e.code;
      if (code === "Pause") { // on the wire it is Ctrl+Num Lock, and with Ctrl it is Break
        return !isDown || e.repeat ? [] : e.ctrlKey ? [[0xe046, true], [0xe046, false]] : [[0x1d, true], [0x45, true], [0x45, false], [0x1d, false]];
      }
      if (!Object.prototype.hasOwnProperty.call(KEYS, code)) return [];
      var c = KEYS[code];
      if (isDown) {
        if (e.repeat && (MODIFIER.test(code) || LOCK.test(code))) return [];
        down[code] = true;
        return [[c, true]];
      }
      var was = down[code];
      delete down[code];
      // Windows' browsers tell of this key only when it goes up
      if (code === "PrintScreen" && !was) return [[c, true], [c, false]];
      // A Mac tells of no other key's end while its command key is held: all go up with it.
      return /^(Meta|OS)/.test(code) ? null : [[c, false]];
    }
    return { on: on, up: up };
  }

  // boardKey is a key of the page's virtual keyboard: {code, down, mods}.
  function boardKey(v) {
    if (!v || !Object.prototype.hasOwnProperty.call(v, "code")) return [];
    if (v.code === "Pause") return keys().on({ code: "Pause", ctrlKey: v.mods.indexOf("ControlLeft") >= 0 }, v.down);
    return Object.prototype.hasOwnProperty.call(KEYS, v.code) ? [[KEYS[v.code], !!v.down]] : [];
  }

  // wheel turns a browser's wheel events into notches (1200 here).
  function wheel() {
    var left = { x: 0, y: 0 };
    return function (axis, delta, mode) {
      var units = Math.round(delta * (mode === 1 ? 400 : mode === 2 ? 3600 : 12)); // lines, pages, points
      if (left[axis] * units < 0) left[axis] = 0; // the other way
      left[axis] = Math.max(-12000, Math.min(12000, left[axis] + units));
      var n = Math.trunc(left[axis] / 1200);
      left[axis] -= n * 1200;
      return n;
    };
  }

  // patience says when the viewer has taken too long. The time between two looks counts for one
  // second at most: a computer may have slept. A hidden tab looks once a minute only, so there a
  // call without an end takes some minutes to be ended.
  function patience() {
    var calls = 0, bytes = 0, since = 0, spent = 0, limit = START;
    return {
      sent: function (now, n) { if (!calls++) { since = now; spent = 0; } bytes += n; },
      done: function (now, n) { calls--; bytes -= n; since = now; spent = 0; limit = CALL; },
      late: function (now) {
        spent += Math.min(now - since, 1000);
        since = now;
        return calls > 0 && spent > limit || bytes > WAITING;
      }
    };
  }

  // place is the point of the desktop (w x h) under a point of the page.
  function place(x, y, r, w, h) {
    var at = function (v, from, size, all) { return Math.max(0, Math.min(all - 1, Math.floor((v - from) * all / size))); };
    return [at(x, r.left, r.width, w), at(y, r.top, r.height, h)];
  }
  // desktop is the size to ask for: the tab's.
  function desktop(w, h) {
    var in_ = function (v, min) { return Math.max(min, Math.min(4096, v)); };
    return { w: in_(w, 640) & ~3, h: in_(h, 480) & ~1 };
  }

  if (typeof module !== "undefined" && module.exports) { module.exports = { KEYS: KEYS, keys: keys, boardKey: boardKey, wheel: wheel, patience: patience, place: place, desktop: desktop }; return; }

  (async function () {
    var c = await conngScreen.ready, box = document.getElementById("screen"), can = document.createElement("canvas");
    var socket, worker, watch = patience(), queue = [], size = null, over = false, fit = c.options.fit !== false, k = keys(), turn = wheel(), synced = false, timer, ctx = null;
    function end(word, value) {
      if (over) return;
      over = true;
      clearInterval(timer);
      if (worker) worker.terminate(); // and its memory is free
      c.say(word, value);
      if (socket) socket.close();
    }
    function tell(m, n, give) { queue.push(n); watch.sent(performance.now(), n); worker.postMessage(m, give || []); }
    function call(f) { if (!over) tell({ t: "call", f: f, a: Array.prototype.slice.call(arguments, 1) }, 0); }

    try {
      // The frame has no origin, so a Worker cannot be loaded from the unit: it is made here and
      // loads the unit's files itself. The policy lets it have those and no others.
      var files = document.getElementById("worker").dataset.files.split(" ").map(function (f) { return new URL(f, document.baseURI).href; });
      worker = new Worker(URL.createObjectURL(new Blob(["importScripts(" + files.map(JSON.stringify).join(", ") + ");"], { type: "text/javascript" })));
      box.appendChild(can);
      box.style.overflow = "auto";
      can.style.cssText = "display:block;touch-action:none";
      var want = desktop(box.clientWidth, box.clientHeight);
      ctx = can.getContext("2d", { alpha: false });
    } catch (e) {
      console.error("the viewer did not start:", e);
      end("failed");
      return;
    }
    worker.onerror = function (e) { console.error("the viewer's Worker:", e.message); end("failed"); };
    worker.onmessage = function (e) {
      var m = e.data;
      if (over) return;
      if (m.t === "done") watch.done(performance.now(), queue.shift());
      if (m.size) sized(m.size);
      if (m.out) m.out.forEach(function (b) { socket.send(b); });
      if (m.pointer !== undefined) pointer(m.pointer);
      if (m.notext) c.say("notext");
      if (m.part && size) {
        ctx.putImageData(new ImageData(new Uint8ClampedArray(m.part.d), m.part.w, m.part.h), m.part.x, m.part.y);
        worker.postMessage({ t: "drawn" });
      }
      if (m.over) {
        if (m.over.why === "over") end("over", m.over.reason);
        else end({ redirected: "redirected", heavy: "heavy" }[m.over.why] || "failed");
      } else if (!socket) begin();
    };
    tell({ t: "start", wasm: c.wasm, width: want.w, height: want.h, plain: !!c.options.plain }, 0, [c.wasm]);
    timer = setInterval(function () { if (watch.late(performance.now())) end("heavy"); }, 500);

    // The viewer has started: from now on the page connects.
    function begin() {
      socket = new c.Socket("");
      socket.binaryType = "arraybuffer";
      socket.onmessage = function (e) { var n = e.data.byteLength; if (!over) tell({ t: "call", f: "feed", a: [new Uint8Array(e.data)] }, n, [e.data]); };
      c.say("ready");
    }
    function sized(s) {
      size = s;
      synced = false;
      can.width = s.w;
      can.height = s.h;
      lay();
      c.say("size", s);
    }
    // lay fits the picture into the frame, or shows each point as it is.
    function lay() {
      if (!size) return;
      box.style.overflow = fit ? "hidden" : "auto";
      var by = fit ? Math.min(box.clientWidth / size.w, box.clientHeight / size.h) : 1, w = size.w * by, h = size.h * by;
      can.style.width = w + "px";
      can.style.height = h + "px";
      can.style.margin = Math.max(0, (box.clientHeight - h) / 2) + "px 0 0 " + Math.max(0, (box.clientWidth - w) / 2) + "px";
    }
    addEventListener("resize", lay);
    function pointer(p) {
      if (p === true || p === false) { can.style.cursor = p ? "default" : "none"; return; }
      var o = document.createElement("canvas");
      o.width = p.w;
      o.height = p.h;
      o.getContext("2d").putImageData(new ImageData(new Uint8ClampedArray(p.d), p.w, p.h), 0, 0);
      can.style.cursor = "url(" + o.toDataURL() + ") " + Math.min(p.x, p.w - 1) + " " + Math.min(p.y, p.h - 1) + ", default";
    }

    // --- Keys and mouse ---
    // sync says how the locks stand, at the first key or click after this window was away.
    function sync(e) {
      if (synced || !size || LOCK.test(e.code || "")) return;
      synced = true;
      call("locks", e.getModifierState("ScrollLock"), e.getModifierState("NumLock"), e.getModifierState("CapsLock"));
    }
    function release() { k.up(); synced = false; call("release"); }
    function key(e) {
      if (!size) return;
      e.preventDefault();
      sync(e);
      var out = k.on(e, e.type === "keydown");
      if (out) out.forEach(function (x) { call("key", x[0], x[1]); });
      else { k.up(); call("release"); }
    }
    addEventListener("keydown", key);
    addEventListener("keyup", key);
    addEventListener("blur", release);
    var move = null;
    function at(e) { return size && place(e.clientX, e.clientY, can.getBoundingClientRect(), size.w, size.h); }
    function moved() { if (move) call("mouseMove", move[0], move[1]); move = null; }
    can.addEventListener("pointermove", function (e) {
      if (!size) return;
      if (!move) setTimeout(moved, 20); // more often than that is only more bytes
      move = at(e);
    });
    can.addEventListener("pointerdown", function (e) { can.setPointerCapture(e.pointerId); });
    // Buttons by the mouse's events: a second button while one is held is no "pointerdown".
    function button(e) {
      if (!size) return;
      e.preventDefault();
      sync(e);
      move = at(e);
      moved();
      call("mouseButton", e.button, e.type === "mousedown");
    }
    can.addEventListener("mousedown", function (e) { window.focus(); box.focus({ preventScroll: true }); button(e); });
    can.addEventListener("mouseup", button);
    can.addEventListener("contextmenu", function (e) { e.preventDefault(); });
    can.addEventListener("wheel", function (e) {
      e.preventDefault();
      if (!size) return;
      var y = turn("y", -e.deltaY, e.deltaMode), x = turn("x", e.deltaX, e.deltaMode);
      if (y) call("wheel", true, y * 120);
      if (x) call("wheel", false, x * 120);
    }, { passive: false });
    c.does({
      cad: function () { release(); [0x1d, 0x38, 0xe053].forEach(function (x) { call("key", x, true); }); [0xe053, 0x38, 0x1d].forEach(function (x) { call("key", x, false); }); },
      focus: function () { window.focus(); box.focus({ preventScroll: true }); },
      fit: function () { fit = true; lay(); },
      real: function () { fit = false; lay(); },
      hold: release,
      key: function (v) { if (size) boardKey(v).forEach(function (x) { call("key", x[0], x[1]); }); },
      text: function (ch) { call("text", ch); }
    });
  })();
})(typeof self !== "undefined" ? self : this);
