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

  // pasteDialog asks for text to paste slowly, and the pause between lines.
  function pasteDialog(text, go) {
    var d = document.createElement("div");
    d.className = "pastebox";
    d.innerHTML = '<form><h2>Paste slowly</h2><p class="dim">One line at a time, for a device that drops ' +
      'what comes faster than it reads (a switch\'s console with no flow control).</p>' +
      '<textarea rows="12" spellcheck="false"></textarea>' +
      '<label>Pause after each line <input type="number" min="20" max="10000" step="10" value="300"> ms</label>' +
      '<div class="actions"><button type="submit">Send</button> <button type="button" class="plain">Cancel</button></div></form>';
    var ta = d.querySelector("textarea"), ms = d.querySelector("input"), f = d.querySelector("form");
    ta.value = text || "";
    var kept = Number(localStorage.getItem("slc.pasteDelay"));
    if (kept >= 20 && kept <= 10000) ms.value = String(kept);
    function done() { d.remove(); }
    d.querySelector("button.plain").addEventListener("click", done);
    d.addEventListener("keydown", function (ev) { if (ev.key === "Escape") done(); });
    f.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var delay = Math.max(20, Math.min(10000, Number(ms.value) || 300));
      localStorage.setItem("slc.pasteDelay", String(delay));
      var lines = SLC.pasteLines(ta.value);
      done();
      if (lines.length) go(lines, delay);
    });
    document.body.appendChild(d);
    ta.focus();
  }

  // attach: the button opens the Keys menu. t.send(text) sends those bytes to the device;
  // t.brk() sends a break; t.paste(lines, delay) pastes slowly; t.done() runs after a key
  // went (the terminal takes the keyboard again).
  function attach(btn, t) {
    btn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      popup(btn, function (m) {
        head(m, "Paste");
        var p = button("Paste slowly… (a line at a time)");
        p.addEventListener("click", function () {
          close();
          pasteDialog("", t.paste);
        });
        m.appendChild(p);
        SLC.keyMenu().forEach(function (g) {
          head(m, g.title);
          var box = document.createElement("div");
          box.className = g.items[0].grid ? "keygrid" : "keylist";
          g.items.forEach(function (it) {
            var b = button(it.label);
            if (it.note) b.title = it.note;
            b.addEventListener("click", function () {
              if (it.confirm && !confirm("Send " + it.label + " to the device?")) return;
              if (it.brk) {
                t.brk();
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

  // onPaste catches a paste of three lines or more into a terminal (host holds it) and
  // offers to send it slowly; otherwise, or if declined, it is pasted as usual.
  function onPaste(host, term, paste) {
    host.addEventListener("paste", function (ev) {
      var text = ev.clipboardData ? ev.clipboardData.getData("text/plain") : "";
      if (SLC.pasteLines(text).length < 3) return;
      ev.preventDefault();
      ev.stopPropagation();
      if (confirm("Paste these " + SLC.pasteLines(text).length + " lines slowly, one at a time?\n\n" +
        "OK: slowly (you can check them first). Cancel: all at once.")) {
        pasteDialog(text, paste);
      } else {
        term.paste(text);
      }
    }, true);
  }

  return { attach: attach, close: close, popup: popup, button: button, head: head, slowSend: slowSend, onPaste: onPaste };
})();
