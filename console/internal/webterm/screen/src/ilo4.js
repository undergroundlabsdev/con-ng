// SPDX-License-Identifier: GPL-2.0-only
// An iLO 4's screen, on the page's message port. The unit has made the login; it sends the
// iLO's picture as it is ("DVC", ilo4/dvc.js) and takes con-ng's own small messages
// (ilo4/input.js): one in each message of the connection.
//
// The bytes come from a device that may be hostile, and the page around the frame may share its
// thread: so they are read in small slices with pauses, and everything that waits is bounded.
"use strict";
(function (root) {
  var SLICE = 32;             // bytes that are read at once: nothing can interrupt them
  var TURN = 8;               // ms of reading, then the page has its turn
  var WAITING = 4 << 20;      // bytes that may wait to be read, with 512 for each message
  var RECTS = 64;             // changed places that wait to be drawn; more become one
  var ASK = 5000;             // ms between two requests for the full picture, at least
  var LATCHED = 38;           // the decoder's state in which it waits for the stream's next start
  var MOVE = 33;              // ms between two messages of a mouse that only moves
  var HELD = 64;              // keys that wait for the end of Ctrl+Alt+Del

  // start shows the screen in win's document. c is the port's (port.js).
  function start(win, c, DVC, Input) {
    var doc = win.document, stage = doc.getElementById("screen"), canvas = doc.createElement("canvas"), note = doc.createElement("div");
    var ctx = canvas.getContext("2d", { alpha: false });
    var ws = new c.Socket(""), view = !!c.options.view, over = false, live = false; // live: the iLO's header was here
    var platform = String(win.navigator.platform), mac = /^Mac/.test(platform), windows = /^Win/.test(platform);
    function now() { return win.performance.now(); }
    function send(bytes) { if (bytes && !over) ws.send(bytes); }
    function end(word) {
      if (over) return;
      over = true;
      c.say(word);
      ws.close();
    }

    // --- The picture ---
    var d = new DVC({
      onMode: function () { image = null; dirty = []; text(); soon(); },
      onFrame: function (rects) {
        dirty = dirty.length + rects.length > RECTS ? [around(dirty.concat(rects))] : dirty.concat(rects);
        soon();
      },
      onEvent: function (name, v) {
        if (over) return;
        if (name === "ack") send(input.ack());
        else if (name === "refresh") ask();
        else if (name === "exit") end("exit");
        else if (name === "power") { off = !v; text(); }
        else if (name === "message") { said = v.text; saidAt = now(); text(); }
        else if (name === "header" || name === "cipher") {
          // The unit has no cipher for the picture's connection. Keys sent in clear to an iLO that
          // deciphers them would be noise there, and noise can read as its power button.
          if ((name === "cipher" ? v : v.enc) !== 0) end("cipher");
          else if (name === "header") { live = true; ask(); }
        }
      }
    });
    var image = null, dirty = [], drawing = false;
    function around(rects) {
      var x = Infinity, y = Infinity, r = 0, b = 0;
      rects.forEach(function (q) { x = Math.min(x, q.x); y = Math.min(y, q.y); r = Math.max(r, q.x + q.w); b = Math.max(b, q.y + q.h); });
      return { x: x, y: y, w: r - x, h: b - y };
    }
    function soon() {
      if (drawing) return;
      drawing = true;
      win.requestAnimationFrame(draw);
    }
    // draw runs once for each picture of the browser's, however much has changed.
    function draw() {
      drawing = false;
      note.textContent = line;
      note.hidden = !line;
      canvas.hidden = !d.width || !d.height;
      if (canvas.hidden) return;
      if (!image) {
        image = new win.ImageData(d.pixels, d.width, d.height);
        dirty = [{ x: 0, y: 0, w: d.width, h: d.height }];
        if (canvas.width !== d.width || canvas.height !== d.height) {
          canvas.width = d.width;
          canvas.height = d.height;
          c.say("size", { w: d.width, h: d.height });
        }
        layout();
      }
      dirty.forEach(function (q) { ctx.putImageData(image, 0, 0, q.x, q.y, q.w, q.h); });
      dirty = [];
    }
    var fit = c.options.fit !== false;
    function layout() {
      var k = fit && d.width && d.height ? Math.min(stage.clientWidth / d.width, stage.clientHeight / d.height) : 1;
      stage.style.overflow = fit ? "hidden" : "auto";
      canvas.style.width = Math.max(1, Math.floor(d.width * k)) + "px";
      canvas.style.height = Math.max(1, Math.floor(d.height * k)) + "px";
    }

    // One line over the picture: what the iLO says, else why there is no picture.
    var off = false, said = "", saidAt = 0, line = "", hush = 0;
    function text() {
      var left = said ? saidAt + 15000 - now() : 0;
      if (left <= 0) said = "";
      if (said && !hush) hush = win.setTimeout(function () { hush = 0; text(); }, left);
      line = said ? "The iLO says: " + said : off ? "The server is switched off." : live && !d.width ? "The iLO sends no picture." : "";
      soon();
    }

    // --- What comes ---
    var chunks = [], at = 0, waiting = 0, turn = false, rest = 0;
    var channel = new win.MessageChannel();
    channel.port1.onmessage = read;
    ws.binaryType = "arraybuffer";
    ws.addEventListener("message", function (e) {
      if (over) return;
      waiting += e.data.byteLength + 512;
      if (waiting > WAITING) { console.error("the iLO sends more than can be drawn"); end("failed"); return; }
      chunks.push(new Uint8Array(e.data));
      if (!turn) read();
    });
    function read() {
      turn = false;
      var until = now() + TURN;
      try {
        while (chunks.length && !over) {
          d.push(chunks[0].subarray(at, at + SLICE));
          at += SLICE;
          if (at >= chunks[0].length) { waiting -= chunks.shift().length + 512; at = 0; }
          if (now() >= until) break;
        }
      } catch (e) {
        console.error("the picture could not be drawn:", e);
        end("failed");
      }
      win.clearTimeout(rest);
      if (over) { chunks = []; return; }
      if (!chunks.length) { rest = win.setTimeout(function () { d.flush(); }, 200); return; } // no end of the frame came
      turn = true;
      // Browsers stretch a hidden page's timers to a second and more, but not a message.
      if (doc.hidden) channel.port2.postMessage(0);
      else win.setTimeout(read, 0);
    }
    var asked = -ASK, asking = 0;
    function ask() { // for the full picture
      if (asking) return;
      asking = win.setTimeout(function () { asking = 0; asked = now(); send(input.refresh()); }, Math.max(0, asked + ASK - now()));
    }
    var watch = win.setInterval(function () { if (d.state === LATCHED) ask(); }, ASK); // a request may be lost

    // --- Keys ---
    var input = new Input(), held = null; // held: Ctrl+Alt+Del is being sent, and these keys come after it
    function works() { return live && !view && !over; }
    function key(e, down) {
      if (view || over) return;
      e.preventDefault();
      if (!live || e.repeat) return;
      var k = { code: e.code, altgr: e.key === "AltGraph", down: down };
      if (!held) press(k);
      else if (held.length < HELD) held.push(k);
      else held = [];
    }
    function press(k) {
      if (mac && k.code === "CapsLock") { input.tap(k.code).forEach(send); return; } // one event for on, one for off
      if (windows && k.altgr && k.down) send(input.keyUp("ControlLeft")); // Windows makes one of its own for AltGr
      var m = k.down ? input.keyDown(k.code) : input.keyUp(k.code);
      if (m) send(m);
      else if (!k.down && k.code === "PrintScreen") input.tap(k.code).forEach(send); // Windows tells only its end
    }
    function ctrlAltDel() {
      if (!works() || held) return;
      held = [];
      var list = input.ctrlAltDel();
      list.forEach(function (m, i) {
        win.setTimeout(function () {
          send(m.bytes);
          if (i < list.length - 1) return;
          var after = held;
          held = null;
          if (works()) after.forEach(press);
        }, m.after_ms);
      });
    }
    // Whoever looks elsewhere holds nothing down here.
    function letGo() {
      if (!works()) return;
      if (held) held = []; // it ends with all keys up
      else send(input.allUp());
      if (buttons) { buttons = 0; mouse(0); }
    }
    win.addEventListener("keydown", function (e) { key(e, true); }, true);
    win.addEventListener("keyup", function (e) { key(e, false); }, true);
    win.addEventListener("blur", letGo);
    win.addEventListener("pagehide", letGo);
    doc.addEventListener("visibilitychange", function () { if (doc.hidden) letGo(); });

    // --- Mouse ---
    var x = 0, y = 0, sentX = 0, sentY = 0, buttons = 0, moved = 0, sentAt = -MOVE, notches = 0;
    function mouse(wheel) {
      win.clearTimeout(moved);
      moved = 0;
      if (!works() || !d.width || !d.height) return;
      send(input.mouse(x, y, Math.round(x - sentX), Math.round(sentY - y), buttons, wheel, d.width, d.height)); // up is positive
      sentX = x;
      sentY = y;
      sentAt = now();
    }
    function place(e) {
      var r = canvas.getBoundingClientRect();
      if (!r.width || !r.height) return;
      x = Math.min(d.width - 1, Math.max(0, (e.clientX - r.left) * d.width / r.width));
      y = Math.min(d.height - 1, Math.max(0, (e.clientY - r.top) * d.height / r.height));
    }
    function pointer(e) {
      if (view) return;
      place(e);
      var b = e.type === "pointercancel" ? 0 : e.buttons & 31, same = b === buttons; // the browser's order of the buttons is the iLO's
      buttons = b;
      if (!same) mouse(0);
      else if (!moved) moved = win.setTimeout(function () { mouse(0); }, Math.max(0, sentAt + MOVE - now()));
    }
    ["pointermove", "pointerup", "pointercancel"].forEach(function (t) { canvas.addEventListener(t, pointer); });
    canvas.addEventListener("pointerdown", function (e) {
      stage.focus();
      if (view) return;
      try { canvas.setPointerCapture(e.pointerId); } catch (_) { /* it is up already */ }
      pointer(e);
    });
    canvas.addEventListener("mousedown", function (e) { e.preventDefault(); }); // no selecting, no scrolling by the middle button
    canvas.addEventListener("contextmenu", function (e) { e.preventDefault(); });
    canvas.addEventListener("wheel", function (e) {
      if (view) return;
      e.preventDefault();
      place(e);
      notches += e.deltaY / (e.deltaMode === 1 ? 3 : e.deltaMode === 2 ? 1 : 100);
      for (var n = 0; Math.abs(notches) >= 1 && n < 5; n++) { // down is positive in the browser, negative at the iLO
        mouse(notches > 0 ? -120 : 120);
        notches -= Math.sign(notches);
      }
      notches %= 1;
    }, { passive: false });

    // --- The page ---
    canvas.hidden = note.hidden = true;
    canvas.style.cssText = "display:block;margin:auto;touch-action:none;cursor:" + (view ? "default" : "crosshair");
    note.style.cssText = "position:fixed;left:0;right:0;bottom:0;padding:6px 10px;background:#222;color:#eee;font:14px sans-serif;overflow-wrap:anywhere";
    var hiding = doc.createElement("style");
    hiding.textContent = "[hidden] { display: none !important }";
    doc.head.append(hiding);
    stage.append(canvas, note);
    win.addEventListener("resize", layout);
    ws.addEventListener("close", function () { over = true; chunks = []; win.clearInterval(watch); });
    c.does({
      cad: ctrlAltDel,
      focus: function () { win.focus(); stage.focus(); },
      fit: function () { fit = true; layout(); },
      real: function () { fit = false; layout(); }
    });
    c.say("ready");
  }

  if (typeof module !== "undefined" && module.exports) { module.exports = { start: start }; return; }
  root.conngScreen.ready.then(function (c) {
    try {
      start(root, c, root.DVC, root.Input);
    } catch (e) {
      console.error("the viewer did not start:", e);
      c.say("failed");
    }
  });
})(typeof self !== "undefined" ? self : this);
