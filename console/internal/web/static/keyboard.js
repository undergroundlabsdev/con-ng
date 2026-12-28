// SPDX-License-Identifier: GPL-2.0-only
// The virtual keyboard below a system's screen: an American one, for the keys that a phone has
// not, and those that the person's own computer keeps for itself (Alt+F4, Windows+R). A key is
// named by its place (KeyboardEvent.code); the viewer makes the device's own of it.
"use strict";
var SLCKeyboard = (function () {
  // board knows what is held. send(code, down, mods): mods are the modifiers that are down then.
  // A modifier pressed once is for the next key; twice, it stays down until it is pressed again.
  function board(send) {
    var mods = [], key = ""; // mods: {code, held}, in the order in which they were pressed
    function codes() { return mods.map(function (m) { return m.code; }); }
    function find(code) { return mods.filter(function (m) { return m.code === code; })[0]; }
    function drop(code) { mods = mods.filter(function (m) { return m.code !== code; }); send(code, false, sentMods()); }
    function sentMods() { return mods.filter(function (m) { return m.sent; }).map(function (m) { return m.code; }); }
    function press(m) { m.sent = true; send(m.code, true, sentMods()); }
    function up() {
      if (!key) return;
      send(key, false, codes());
      key = "";
      mods.slice().reverse().forEach(function (m) { if (!m.held) drop(m.code); });
    }
    return {
      mod: function (code) {
        var m = find(code);
        if (!m) mods.push({ code: code, held: false, sent: false });
        else if (!m.held) { m.held = true; press(m); }
        else drop(code);
      },
      down: function (code) {
        up();
        // those that stay down are said again: the device lets go of them when the window was away
        mods.forEach(press);
        key = code;
        send(code, true, codes());
      },
      again: function () { if (key) send(key, true, codes()); },
      up: up,
      state: function (code) { var m = find(code); return !m ? "" : m.held ? "held" : "once"; },
      release: function () {
        up();
        mods.slice().reverse().forEach(function (m) { if (m.sent) drop(m.code); });
        mods = [];
      },
      forget: function () { mods = []; key = ""; }
    };
  }

  // --- The keys: code, what stands on it, with Shift, and its width (15 for a row, 3 at the side). ---
  function k(code, text, shift, w) { return { code: code, text: text, shift: shift || "", w: w || 1 }; }
  function gap(w) { return { code: "", text: "", shift: "", w: w }; }
  function letters(s) { return s.split("").map(function (c) { return k("Key" + c, c.toLowerCase(), c); }); }
  function fkeys() { var r = []; for (var i = 1; i <= 12; i++) r.push(k("F" + i, "F" + i)); return r; }
  var ROWS = {
    main: [
      [k("Escape", "Esc", "", 1.5), gap(1.5)].concat(fkeys()),
      [k("Backquote", "`", "~")].concat("1234567890".split("").map(function (c, i) { return k("Digit" + c, c, "!@#$%^&*()"[i]); }),
        [k("Minus", "-", "_"), k("Equal", "=", "+"), k("Backspace", "⌫ Back", "", 2)]),
      [k("Tab", "Tab", "", 1.5)].concat(letters("QWERTYUIOP"), [k("BracketLeft", "[", "{"), k("BracketRight", "]", "}"), k("Backslash", "\\", "|", 1.5)]),
      [k("CapsLock", "Caps", "", 1.75)].concat(letters("ASDFGHJKL"), [k("Semicolon", ";", ":"), k("Quote", "'", "\""), k("Enter", "Enter", "", 2.25)]),
      [k("ShiftLeft", "Shift", "", 2.25)].concat(letters("ZXCVBNM"), [k("Comma", ",", "<"), k("Period", ".", ">"), k("Slash", "/", "?"), k("ShiftLeft", "Shift", "", 2.75)]),
      [k("ControlLeft", "Ctrl", "", 1.25), k("MetaLeft", "Win", "", 1.25), k("AltLeft", "Alt", "", 1.25), k("Space", "Space", "", 7.5),
        k("AltRight", "AltGr", "", 1.25), k("ContextMenu", "Menu", "", 1.25), k("ControlLeft", "Ctrl", "", 1.25)]
    ],
    side: [
      [k("PrintScreen", "PrtSc"), k("ScrollLock", "ScrLk"), k("Pause", "Pause")],
      [k("Insert", "Ins"), k("Home", "Home"), k("PageUp", "PgUp")],
      [k("Delete", "Del"), k("End", "End"), k("PageDown", "PgDn")],
      [gap(3)],
      [gap(1), k("ArrowUp", "↑"), gap(1)],
      [k("ArrowLeft", "←"), k("ArrowDown", "↓"), k("ArrowRight", "→")]
    ]
  };
  var MODS = /^(Shift|Control|Alt|Meta)/;
  var HOLD = 500, REPEAT = 80; // ms until a key that is held comes again, and then from one to the next

  // draw puts the keys into box. send as for board; may() says whether a key is taken now.
  function draw(box, send, may) {
    var b = board(send), all = [], timer = null;
    function show() {
      var shift = b.state("ShiftLeft") !== "";
      all.forEach(function (x) {
        if (x.k.shift) x.e.textContent = shift ? x.k.shift : x.k.text;
        if (!MODS.test(x.k.code)) return;
        var s = b.state(x.k.code);
        x.e.className = s;
        x.e.setAttribute("aria-pressed", s ? "true" : "false");
      });
    }
    function up() { clearTimeout(timer); b.up(); show(); }
    function again() { if (!may()) { up(); return; } b.again(); timer = setTimeout(again, REPEAT); }
    ["main", "side"].forEach(function (part) {
      var p = document.createElement("div");
      p.className = "keys-" + part;
      ROWS[part].forEach(function (row) {
        var r = document.createElement("div");
        row.forEach(function (key) {
          var e = document.createElement(key.code ? "button" : "span");
          e.style.flexGrow = key.w;
          r.appendChild(e);
          if (!key.code) return;
          e.type = "button";
          e.tabIndex = -1;
          e.textContent = key.text;
          all.push({ e: e, k: key });
          // The keys and the mouse stay with the screen: a press here does not take them away.
          e.addEventListener("mousedown", function (ev) { ev.preventDefault(); });
          e.addEventListener("contextmenu", function (ev) { ev.preventDefault(); }); // a long touch
          e.addEventListener("pointerdown", function (ev) {
            ev.preventDefault();
            if (ev.button || !may()) return;
            clearTimeout(timer);
            if (MODS.test(key.code)) { b.up(); b.mod(key.code); show(); return; }
            e.setPointerCapture(ev.pointerId);
            b.down(key.code);
            timer = setTimeout(again, HOLD);
          });
          if (!MODS.test(key.code)) ["pointerup", "pointercancel", "lostpointercapture"].forEach(function (t) { e.addEventListener(t, up); });
        });
        p.appendChild(r);
      });
      box.appendChild(p);
    });
    show();
    return {
      release: function () { clearTimeout(timer); b.release(); show(); },
      forget: function () { clearTimeout(timer); b.forget(); show(); }
    };
  }
  return { board: board, ROWS: ROWS, draw: draw };
})();
if (typeof module !== "undefined" && module.exports) module.exports = SLCKeyboard;
