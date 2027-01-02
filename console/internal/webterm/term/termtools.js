// SPDX-License-Identifier: GPL-2.0-only
// The terminals' tools (the main page's panes and the pop-out window). Beside the View
// button: a find box for the scrollback, the copy-on-select switch (kept for the browser)
// and the scrollback as a file. The View menu: the text size and the line ends (kept per
// port) and the colours. Built on xterm.js's buffer; nothing is sent to the device.
"use strict";
var SLCTerm = (function () {
  var copyKey = "slc.copySelect";
  function copyOn() { return localStorage.getItem(copyKey) === "1"; }

  // lines are the terminal's lines, scrollback and screen, as text.
  function lines(term) {
    var b = term.buffer.active, out = [];
    for (var i = 0; i < b.length; i++) {
      var l = b.getLine(i);
      out.push(l ? l.translateToString(true) : "");
    }
    return out;
  }

  // attach gives a terminal its tools: o.term, o.host (its element), o.n (the port), o.label() (its name, for the file), o.fit (the fit addon),
  // o.button (the menu's button; the other tools go just before it), o.done() (the
  // terminal takes the keyboard again). It gives find() (the find box takes the keyboard)
  // and detach() (what it hung on the window comes off: call it when the terminal closes).
  // Colours: one scheme for all terminals (slc.termTheme), and one a port may have of its
  // own (slc.termTheme.N), such as red for the production gear.
  var allKey = "slc.termTheme";
  function schemeOf(n) { return localStorage.getItem(allKey + "." + n) || localStorage.getItem(allKey) || "default"; }
  function colour(term, host, n) {
    var t = SLC.termTheme(schemeOf(n)).theme;
    term.options.theme = t;
    host.style.background = t.background;
  }

  // crlf gives a function that puts an LF after every CR of the device's output (bytes or text), for the
  // screen only. A CR whose LF is there already gets no second one, also when that comes in the next piece.
  function crlf() {
    var after = false; // the last piece ended with a CR, whose LF was put there
    return function (d) {
      var text = typeof d === "string", i, c, out = [];
      for (i = 0; i < d.length; i++) {
        c = text ? d.charCodeAt(i) : d[i];
        if (!(c === 10 && after)) out.push(text ? d.charAt(i) : c);
        after = c === 13;
        if (after) out.push(text ? "\n" : 10);
      }
      return text ? out.join("") : new Uint8Array(out);
    };
  }

  function attach(o) {
    var term = o.term, sizeKey = "slc.font." + o.n;
    // The line ends, for a device that sends only one half of them. Kept per port; what is on the
    // screen already stays as it is, and neither the device nor the port's log sees any of it.
    var lfKey = "slc.lfcr." + o.n, crKey = "slc.crlf." + o.n, addLF = null, write = term.write;
    function lineEnds() {
      term.options.convertEol = localStorage.getItem(lfKey) === "1";
      if (localStorage.getItem(crKey) !== "1") addLF = null; else if (!addLF) addLF = crlf();
    }
    if (write) term.write = function (d, done) { return write.call(term, addLF ? addLF(d) : d, done); };
    lineEnds();
    window.addEventListener("slc-lineends", lineEnds);
    colour(term, o.host, o.n);
    function recolour() { colour(term, o.host, o.n); }
    window.addEventListener("slc-termtheme", recolour);
    var kept = Number(localStorage.getItem(sizeKey));
    if (kept >= 9 && kept <= 28) setSize(kept);
    function setSize(s) {
      term.options.fontSize = s;
      try { if (o.fit) o.fit.fit(); } catch (e) { }
    }
    function size(d) {
      var s = SLC.fontStep(term.options.fontSize, d);
      setSize(s);
      if (d === 0) localStorage.removeItem(sizeKey); else localStorage.setItem(sizeKey, String(s));
    }
    var copyTimer = null;
    term.onSelectionChange(function () {
      if (!copyOn() || !term.hasSelection()) return;
      clearTimeout(copyTimer);
      copyTimer = setTimeout(function () {
        var t = term.getSelection();
        if (t && navigator.clipboard) navigator.clipboard.writeText(t).catch(function () { });
      }, 150);
    });

    // The find box: the latest match first as one types; Enter for a later one,
    // Shift+Enter for an earlier one, Esc to clear it and go back to the terminal.
    var box = document.createElement("input"), at = -1;
    box.type = "search";
    box.className = "tfind";
    box.placeholder = "find";
    box.spellcheck = false;
    var boxTitle = "Find in the scrollback (Ctrl+Shift+F): Enter for a later match, Shift+Enter for an earlier one, Esc to close";
    box.title = boxTitle;
    function find(dir) {
      var q = box.value, ls = lines(term);
      var hit = SLC.findLine(ls, q, at < 0 && dir < 0 ? ls.length : at, dir);
      box.classList.toggle("miss", !!q && !hit);
      if (!hit) { term.clearSelection(); box.title = q ? "not found" : boxTitle; return; }
      at = hit.row;
      term.select(hit.col, hit.row, q.length);
      term.scrollToLine(Math.max(0, hit.row - Math.floor(term.rows / 2)));
      box.title = "line " + (hit.row + 1) + " of " + ls.length;
    }
    function openFind() { box.focus(); box.select(); }
    function closeFind() {
      box.value = "";
      box.classList.remove("miss");
      box.title = boxTitle;
      at = -1;
      term.clearSelection();
      term.scrollToBottom();
      o.done();
    }
    box.addEventListener("input", function () { at = -1; find(-1); });
    box.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") { ev.preventDefault(); find(ev.shiftKey ? -1 : 1); }
      if (ev.key === "Escape") { ev.preventDefault(); closeFind(); }
    });

    // Copy on select: one switch for the browser, so every terminal's button follows it,
    // in this window ("slc-copyselect") and in the others ("storage").
    var copyBtn = SLCKeys.button("📋");
    function drawCopy() {
      var on = copyOn();
      copyBtn.classList.toggle("on", on);
      copyBtn.setAttribute("aria-pressed", on ? "true" : "false");
      copyBtn.title = on ? "Copy on select is on: what is selected goes to the clipboard. Click to turn it off" :
        "Copy on select is off: click so that what is selected goes to the clipboard at once";
    }
    copyBtn.addEventListener("click", function () {
      localStorage.setItem(copyKey, copyOn() ? "0" : "1");
      window.dispatchEvent(new Event("slc-copyselect"));
      o.done();
    });
    function stored(ev) {
      if (ev.key === copyKey) drawCopy();
      if (ev.key === lfKey || ev.key === crKey) lineEnds();
    }
    window.addEventListener("slc-copyselect", drawCopy);
    window.addEventListener("storage", stored);
    drawCopy();

    var saveBtn = SLCKeys.button("💾");
    saveBtn.title = "Download the scrollback as a text file";
    saveBtn.addEventListener("click", function () { download(); o.done(); });

    [box, copyBtn, saveBtn].forEach(function (c) { o.button.parentNode.insertBefore(c, o.button); });

    function download() {
      var ls = lines(term);
      while (ls.length && ls[ls.length - 1] === "") ls.pop();
      var a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([ls.join("\n") + "\n"], { type: "text/plain" }));
      a.download = SLC.scrollbackName(o.n, o.label(), new Date());
      document.body.appendChild(a);
      a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    }

    o.button.addEventListener("click", function (ev) {
      ev.stopPropagation();
      SLCKeys.popup(o.button, function (m) {
        // The menu stays open while the size changes, so A− or A+ can be pressed again.
        var sizeHead = SLCKeys.head(m, "Text size (" + term.options.fontSize + ")");
        var row = document.createElement("div");
        row.className = "keygrid";
        [["A−", -1, "Smaller"], ["A+", 1, "Larger"], ["Default", 0, "The default size"]].forEach(function (s) {
          var b = SLCKeys.button(s[0]);
          b.title = s[2];
          b.addEventListener("click", function () { size(s[1]); sizeHead.textContent = "Text size (" + term.options.fontSize + ")"; });
          row.appendChild(b);
        });
        m.appendChild(row);
        SLCKeys.head(m, "Line ends (this port)");
        var ends = document.createElement("div");
        ends.className = "lineends";
        [["Implicit CR in every LF", lfKey, "For a device whose lines run down the screen like stairs: each new line starts at the left"],
          ["Implicit LF in every CR", crKey, "For a device whose lines overwrite each other: each goes on a line of its own"]].forEach(function (e) {
          var l = document.createElement("label"), on = document.createElement("input");
          on.type = "checkbox";
          on.checked = localStorage.getItem(e[1]) === "1";
          on.addEventListener("change", function () {
            if (on.checked) localStorage.setItem(e[1], "1"); else localStorage.removeItem(e[1]);
            window.dispatchEvent(new Event("slc-lineends"));
          });
          l.appendChild(on);
          l.appendChild(document.createTextNode(" " + e[0]));
          l.title = e[2] + ". From now on, on the screen only: nothing changes for the device or the port's log";
          ends.appendChild(l);
        });
        m.appendChild(ends);
        var sel = function (label, key, withSame) {
          SLCKeys.head(m, label);
          var s = document.createElement("select");
          if (withSame) {
            var o0 = document.createElement("option");
            o0.value = "";
            o0.textContent = "as all terminals";
            s.appendChild(o0);
          }
          SLC.termThemes.forEach(function (t) {
            var op = document.createElement("option");
            op.value = t.key;
            op.textContent = t.label;
            s.appendChild(op);
          });
          s.value = localStorage.getItem(key) || (withSame ? "" : "default");
          s.addEventListener("change", function () {
            if (s.value === "") localStorage.removeItem(key); else localStorage.setItem(key, s.value);
            window.dispatchEvent(new Event("slc-termtheme"));
          });
          m.appendChild(s);
        };
        sel("Colours: all terminals", allKey, false);
        var lab = SLC.portLabel ? SLC.portLabel(o.n) : String(o.n); // a system: NET-A
        sel("Colours: " + (lab === String(o.n) ? "port " + o.n : lab) + " only", allKey + "." + o.n, true);
      });
    });
    function detach() {
      window.removeEventListener("slc-termtheme", recolour);
      window.removeEventListener("slc-copyselect", drawCopy);
      window.removeEventListener("slc-lineends", lineEnds);
      window.removeEventListener("storage", stored);
      clearTimeout(copyTimer);
    }
    return { find: openFind, detach: detach };
  }
  return { attach: attach };
})();
