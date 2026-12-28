// SPDX-License-Identifier: GPL-2.0-only
// A VNC server's screen: noVNC, on the page's message port. con-ng has made the login already,
// so to noVNC this is a server without one. The clipboard is off, both ways.
"use strict";
(function () {
  var KEYS = { "\n": [0xff0d, "Enter"], "\t": [0xff09, "Tab"], "\b": [0xff08, "Backspace"], "\x1b": [0xff1b, "Escape"] };
  var SHIFT = [0xffe1, "ShiftLeft"];

  // strokes is one letter as key presses, [[keysym, key's place or null, down], ...]; all are let go
  // at its end. Most servers find the keys for a letter themselves; some (QEMU's) want Shift
  // held too, as on an American keyboard.
  function strokes(ch) {
    var n = ch.codePointAt(0), k = KEYS[ch] || [n < 0x100 ? n : 0x01000000 + n, null], out = [k.concat(true), k.concat(false)];
    return /^[A-Z~!@#$%^&*()_+{}|:"<>?]$/.test(ch) ? [SHIFT.concat(true)].concat(out, [SHIFT.concat(false)]) : out;
  }
  // What the virtual keyboard's keys are to a VNC server (X11's keysyms), by their place.
  var SIGNS = { Escape: 0xff1b, Backspace: 0xff08, Tab: 0xff09, Enter: 0xff0d, CapsLock: 0xffe5, ShiftLeft: 0xffe1, ControlLeft: 0xffe3, AltLeft: 0xffe9, AltRight: 0xfe03,
    MetaLeft: 0xffeb, ContextMenu: 0xff67, PrintScreen: 0xff61, ScrollLock: 0xff14, Pause: 0xff13, Insert: 0xff63, Delete: 0xffff, Home: 0xff50, End: 0xff57, PageUp: 0xff55,
    PageDown: 0xff56, ArrowLeft: 0xff51, ArrowUp: 0xff52, ArrowRight: 0xff53, ArrowDown: 0xff54 };
  var PLACES = { Space: "  ", Backquote: "`~", Minus: "-_", Equal: "=+", BracketLeft: "[{", BracketRight: "]}", Backslash: "\\|", Semicolon: ";:", Quote: "'\"", Comma: ",<", Period: ".>", Slash: "/?" };
  "ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("").forEach(function (c) { PLACES["Key" + c] = c.toLowerCase() + c; });
  "1234567890".split("").forEach(function (c, i) { PLACES["Digit" + c] = c + "!@#$%^&*()"[i]; });
  for (var i = 1; i <= 12; i++) SIGNS["F" + i] = 0xffbd + i;
  function keysym(code, shift) {
    var has = function (o) { return Object.prototype.hasOwnProperty.call(o, code); };
    return has(SIGNS) ? SIGNS[code] : has(PLACES) ? PLACES[code].charCodeAt(shift ? 1 : 0) : 0;
  }
  if (typeof module !== "undefined" && module.exports) { module.exports = { strokes: strokes, keysym: keysym }; return; }

  (async function () {
    var c = await conngScreen.ready, rfb;
    try {
      await novncReady;
      rfb = new novncRFB(document.getElementById("screen"), new c.Socket(""), { shared: true });
    } catch (e) {
      console.error("the viewer did not start:", e);
      c.say("failed");
      return;
    }
    rfb.background = "#000";
    rfb.scaleViewport = c.options.fit !== false;
    rfb.viewOnly = !!c.options.view; // the unit drops keys and mouse anyway
    rfb.showDotCursor = true;
    rfb.addEventListener("connect", function () {
      var pic = document.querySelector("#screen canvas");
      var size = function () { c.say("size", { w: pic.width, h: pic.height }); };
      new MutationObserver(size).observe(pic, { attributes: true, attributeFilter: ["width", "height"] });
      size();
      rfb.focus();
      // noVNC hears keys on its canvas only. After a button of the page, Chrome now and then gives
      // this frame the keys, but takes the canvas' focus away: it goes back there.
      var back = function () { if (document.hasFocus()) rfb.focus(); };
      window.addEventListener("focus", back);
      pic.addEventListener("blur", function () { setTimeout(back, 0); });
    });
    rfb.addEventListener("capabilities", function (e) { if (e.detail.capabilities.power) c.say("power"); });
    rfb.addEventListener("disconnect", function (e) { if (!e.detail.clean) { console.error("the viewer stopped"); c.say("failed"); } });
    rfb.addEventListener("securityfailure", function () { c.say("failed"); });
    c.does({
      cad: function () { rfb.sendCtrlAltDel(); },
      key: function (v) { var s = keysym(v.code, v.mods.indexOf("ShiftLeft") >= 0); if (s) rfb.sendKey(s, v.code, v.down); }, // the virtual keyboard's
      focus: function () { window.focus(); rfb.focus(); },
      fit: function () { rfb.scaleViewport = true; },
      real: function () { rfb.scaleViewport = false; rfb.clipViewport = false; },
      shutdown: function () { rfb.machineShutdown(); },
      restart: function () { rfb.machineReboot(); },
      reset: function () { rfb.machineReset(); },
      hold: function () { window.dispatchEvent(new Event("blur")); }, // noVNC lets go of all keys then
      text: function (ch) { c.gather(function () { strokes(ch).forEach(function (k) { rfb.sendKey(k[0], k[1], k[2]); }); }); }
    });
    c.say("ready");
  })();
})();
