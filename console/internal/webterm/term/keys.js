// SPDX-License-Identifier: GPL-2.0-only
// What the terminals (the main page's panes and the pop-out window) share beyond the
// terminal itself: the Keys menu (keys and sequences for a device that has gone sideways,
// from SLC.keyMenu in logic.js (webterm)), slow paste, and the popups they open in. The menu
// sends; it never changes what the keyboard sends.
"use strict";
var SLCKeys = (function () {
  var openMenu = null;
  function close() {
    if (!openMenu) return;
    openMenu.remove();
    openMenu = null;
    document.removeEventListener("mousedown", outside, true);
    document.removeEventListener("keydown", onKey, true);
  }
  function outside(ev) {
    // A click on the menu's own button is left to the button, which closes it.
    if (openMenu && !openMenu.contains(ev.target) && !(openMenu.anchor && openMenu.anchor.contains(ev.target))) close();
  }
  function onKey(ev) { if (ev.key === "Escape") close(); }
  function button(label, cls) {
    var b = document.createElement("button");
    b.type = "button";
    b.className = cls || "plain small";
    b.textContent = label;
    return b;
  }
  function head(m, text) {
    var h = document.createElement("div");
    h.className = "keyhead";
    h.textContent = text;
    m.appendChild(h);
    return h;
  }

  // popup opens a menu under (or above) anchor, filled by fill(menu); one at a time. It
  // closes on Escape, a click elsewhere, or close().
  function popup(anchor, fill) {
    if (openMenu) { var was = openMenu.anchor; close(); if (was === anchor) return; }
    var m = document.createElement("div");
    m.className = "keymenu";
    m.setAttribute("role", "menu");
    m.anchor = anchor;
    fill(m);
    document.body.appendChild(m);
    var r = anchor.getBoundingClientRect();
    m.style.top = Math.round(Math.min(r.bottom + 4, window.innerHeight - 40)) + "px";
    m.style.left = Math.round(Math.max(8, Math.min(r.right - m.offsetWidth, window.innerWidth - m.offsetWidth - 8))) + "px";
    if (r.bottom + m.offsetHeight > window.innerHeight) { // near the bottom (the pop-out's footer): above
      m.style.top = Math.max(8, Math.round(r.top - m.offsetHeight - 4)) + "px";
    }
    openMenu = m;
    document.addEventListener("mousedown", outside, true);
    document.addEventListener("keydown", onKey, true);
  }

  // slowSend sends lines (SLC.pasteLines) one at a time, delay ms apart, for a device that
  // drops what comes faster than it reads (no flow control). progress(i, n) after each;
  // the result's stop() ends it early.
  function slowSend(lines, delay, send, progress) {
    var i = 0, timer = null, stopped = false;
    var handle = { stop: function () {
      if (stopped) return;
      stopped = true;
      clearTimeout(timer);
      progress(lines.length, lines.length, true);
    } };
    function next() {
      if (stopped || i >= lines.length) return;
      send(lines[i]);
      i++;
      if (i >= lines.length) stopped = true;
      progress(i, lines.length, false);
      if (i < lines.length) timer = setTimeout(next, delay);
    }
    timer = setTimeout(next, 0); // after the caller has the handle
    return handle;
  }

  // Slow paste is off until the person switches it on in the Keys menu; this browser remembers it,
  // for all its terminals, with the pause between two lines.
  var slowKey = "slc.pasteSlow", pauseKey = "slc.pasteDelay";
  function slowOn() { return localStorage.getItem(slowKey) === "1"; }
  function pause() {
    var ms = Number(localStorage.getItem(pauseKey)) || 300;
    return Math.max(20, Math.min(10000, ms));
  }
  function pasteChoice(m) {
    var box = document.createElement("div"), l = document.createElement("label"), on = document.createElement("input");
    box.className = "pasteslow";
    on.type = "checkbox";
    on.checked = slowOn();
    on.addEventListener("change", function () { localStorage.setItem(slowKey, on.checked ? "1" : ""); });
    l.appendChild(on);
    l.appendChild(document.createTextNode(" Paste slowly, a line at a time"));
    l.title = "For a device that drops what comes faster than it reads (no flow control). Off: all at once.";
    box.appendChild(l);
    var p = document.createElement("label"), ms = document.createElement("input");
    ms.type = "number";
    ms.min = "20";
    ms.max = "10000";
    ms.step = "10";
    ms.value = String(pause());
    ms.addEventListener("input", function () { localStorage.setItem(pauseKey, ms.value); });
    p.appendChild(document.createTextNode("pause "));
    p.appendChild(ms);
    p.appendChild(document.createTextNode(" ms"));
    box.appendChild(p);
    m.appendChild(box);
  }

  // attach: the button opens the Keys menu. t.send(text) sends those bytes to the device;
  // t.brk() sends a break (none: the device has no break, the menu offers none);
  // t.dtr() drops the port's DTR for a second (none, or t.hasDTR() false: not offered);
  // t.done() runs after a key went (the terminal takes
  // the keyboard again).
  function attach(btn, t) {
    btn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      popup(btn, function (m) {
        head(m, "Paste");
        pasteChoice(m);
        SLC.keyMenu(!t.brk, !!t.dtr && (!t.hasDTR || t.hasDTR())).forEach(function (g) {
          head(m, g.title);
          var box = document.createElement("div");
          box.className = g.items[0].grid ? "keygrid" : "keylist";
          g.items.forEach(function (it) {
            var b = button(it.label);
            if (it.note) b.title = it.note;
            b.addEventListener("click", function () {
              if (it.confirm && !confirm(it.dtr ? "Drop DTR for a second? It ends the login on the device." : "Send " + it.label + " to the device?")) return;
              if (it.brk) {
                t.brk();
              } else if (it.dtr) {
                t.dtr();
              } else if (it.sysrq) {
                t.brk();
                setTimeout(function () { t.send(it.sysrq); }, 300); // within the 5 s Linux waits
              } else {
                t.send(it.seq);
              }
              close();
              t.done();
            });
            box.appendChild(b);
          });
          m.appendChild(box);
        });
        head(m, "Any sequence");
        var custom = button("Send… (\\e, \\xHH, ^C, \\r)");
        custom.addEventListener("click", function () {
          var text = prompt("The sequence to send (\\e Esc, \\xHH a byte, ^C a control key, \\r Return):", "");
          if (text === null) return;
          var r = SLC.parseSend(text);
          if (r.error) { alert(r.error); return; }
          t.send(r.bytes);
          close();
          t.done();
        });
        m.appendChild(custom);
      });
    });
  }

  // onPaste: what is pasted into a terminal (host holds it) is xterm.js's to send, all at once and
  // as copied. With slow paste switched on, two lines or more go to paste(lines, delay) instead.
  function onPaste(host, paste) {
    host.addEventListener("paste", function (ev) {
      if (!slowOn()) return;
      var lines = SLC.pasteLines(ev.clipboardData ? ev.clipboardData.getData("text/plain") : "");
      if (lines.length < 2) return;
      ev.preventDefault();
      ev.stopPropagation();
      paste(lines, pause());
    }, true);
  }

  return { attach: attach, close: close, popup: popup, button: button, head: head, slowSend: slowSend, onPaste: onPaste };
})();
