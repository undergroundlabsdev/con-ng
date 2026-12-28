// SPDX-License-Identifier: GPL-2.0-only
// The terminal on a port: xterm.js on a WebSocket. Binary frames are the device's bytes
// one way and the keyboard's the other; the text frame "break" asks for a break, "dtr" for a drop of DTR.
//
// One file for the unit's web UI and mothership's; the page says what is its own, in data
// attributes of the #terminal element:
//   data-ws       the WebSocket's path (for a unit, a path of its own), on the page's own host (required)
//   data-port     the port's number, for the downloaded scrollback's name
//   data-name     the port's label, for the same; the who-list's label for the port replaces it (and the
//                 text of #portname, if the page has one, and the end of the title), for a page rendered
//                 before its host knew it
//   data-access   "watch": watch only (the Watch button is set and cannot be cleared); any other: not
//   data-buttons  the footer's buttons this page has, by id: break watch view keys (all if absent);
//                 and dtr, no button: the port has a DTR line, and the Keys menu offers to drop it
//   data-who      the path of the list of ports with who is attached (a list the page's host serves);
//                 absent: nobody else is listed. Its shape: a JSON array whose elements have an "n", the
//                 port's number (a person given some ports has only those, so the port is found by its
//                 "n", not by its place), each port an object whose "attached" is an array of {"user": NAME, "via": HOW}, as the
//                 unit's list of ports gives it (more fields are left alone)
//   data-login    where a login that has ended goes (absent: nowhere)
"use strict";
(function () {
  var el = document.getElementById("terminal");
  var port = el.dataset.port || "";
  var offered = (el.dataset.buttons || "break watch view keys").split(/\s+/);
  // button returns the footer's button of that name, or null when the page does not offer it.
  function button(name) { return offered.indexOf(name) >= 0 ? document.getElementById(name) : null; }
  var status = document.getElementById("status");
  var others = document.getElementById("others");

  var term = new Terminal({ cursorBlink: true, scrollback: 5000, convertEol: false,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "DejaVu Sans Mono", monospace', fontSize: 14 });
  var fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(el);
  fit.fit();
  window.addEventListener("resize", function () { fit.fit(); });
  term.focus();

  function show(text, cls) { status.textContent = text; status.className = "status" + (cls ? " " + cls : ""); }

  var ws = new WebSocket("wss://" + location.host + el.dataset.ws);
  ws.binaryType = "arraybuffer";
  var enc = new TextEncoder();
  ws.onopen = function () { show("live", "live"); };
  ws.onmessage = function (ev) { if (ev.data instanceof ArrayBuffer) term.write(new Uint8Array(ev.data)); };
  var whoTimer = null;
  ws.onclose = function (ev) {
    if (whoTimer !== null) { clearInterval(whoTimer); whoTimer = null; } // a closed terminal asks nothing more
    if (pasting) pasting.stop();
    show(ev.reason ? "disconnected: " + ev.reason : "disconnected", "gone");
    term.write("\r\n\x1b[7m disconnected \x1b[0m\r\n");
  };
  var watching = false, pasting = null;
  function send(s) { if (ws.readyState === WebSocket.OPEN && !watching) ws.send(enc.encode(s)); }
  function brk() { if (ws.readyState === WebSocket.OPEN && !watching) ws.send("break"); }
  function dtr() { if (ws.readyState === WebSocket.OPEN && !watching) ws.send("dtr"); }
  var pasteEl = document.getElementById("paste");
  function paste(lines, delay) {
    if (watching) { alert("Watching only: nothing is sent. Click Watch to type again."); return; }
    if (pasting) pasting.stop();
    pasteEl.hidden = false;
    pasting = SLCKeys.slowSend(lines, delay, send, function (i, total, stopped) {
      if (i >= total || stopped) { pasting = null; pasteEl.hidden = true; return; }
      pasteEl.textContent = "pasting " + i + "/" + total + " (Esc stops)";
    });
  }
  document.addEventListener("keydown", function (ev) { if (ev.key === "Escape" && pasting) pasting.stop(); }, true);
  var watchBtn = button("watch");
  function setWatching(on) {
    watching = on;
    if (watching && pasting) pasting.stop();
    document.body.classList.toggle("watching", watching);
    if (watchBtn) {
      watchBtn.classList.toggle("on", watching);
      watchBtn.textContent = watching ? "👁 Watching" : "👁 Watch";
    }
    term.focus();
  }
  if (watchBtn) watchBtn.addEventListener("click", function () { setWatching(!watching); });
  if (el.dataset.access === "watch") { // the server drops what a watcher sends anyway
    setWatching(true);
    if (watchBtn) {
      watchBtn.disabled = true;
      watchBtn.title = "You may only watch this port";
    }
  }
  SLCKeys.onPaste(el, paste);
  // The find box, copy-on-select and download sit beside the View button, so without it the page has none.
  var tools = !button("view") ? null : SLCTerm.attach({ term: term, host: el, n: port, fit: fit, button: button("view"),
    label: function () { return el.dataset.name || ""; }, done: function () { term.focus(); } });
  term.attachCustomKeyEventHandler(function (ev) {
    if (ev.type === "keydown" && ev.ctrlKey && ev.shiftKey && (ev.key === "F" || ev.key === "f") && tools) { tools.find(); return false; }
    return true;
  });
  term.onData(send);
  term.onBinary(function (data) {
    if (ws.readyState !== WebSocket.OPEN || watching) return;
    var b = new Uint8Array(data.length);
    for (var i = 0; i < data.length; i++) b[i] = data.charCodeAt(i) & 255;
    ws.send(b);
  });
  var breakBtn = button("break");
  if (breakBtn) breakBtn.addEventListener("click", function () {
    brk();
    term.focus();
  });
  var keysBtn = button("keys");
  // Without Break among the buttons (a defined system), the Keys menu sends no break either.
  if (keysBtn) SLCKeys.attach(keysBtn, { send: send, brk: offered.indexOf("break") >= 0 ? brk : null,
    dtr: offered.indexOf("dtr") >= 0 ? dtr : null,
    done: function () { term.focus(); } });

  // Who else is on this port.
  async function who() {
    var resp;
    try { resp = await fetch(el.dataset.who, { credentials: "same-origin", cache: "no-store" }); } catch (e) { return; }
    if (resp.status === 401) { ws.close(); if (el.dataset.login) location.href = el.dataset.login; return; }
    if (!resp.ok) return;
    var all = await resp.json(), p = null;
    for (var i = 0; i < all.length; i++) if (all[i].n === Number(port)) { p = all[i]; break; }
    if (!p) return;
    if (p.label && p.label !== el.dataset.name) setName(p.label);
    var list = p.attached.map(function (a) { return a.user + " (" + a.via + ")"; });
    others.textContent = list.length > 1 ? "attached: " + list.join(", ") : "";
  }
  // setName shows the port's label: in #portname, the title's end and the downloads' name.
  function setName(label) {
    var old = el.dataset.name || "", shown = document.getElementById("portname");
    if (shown) shown.textContent = label;
    var title = document.title, tail = " · " + old;
    if (old && title.slice(-tail.length) === tail) document.title = title.slice(0, -tail.length) + " · " + label;
    el.dataset.name = label;
  }
  if (el.dataset.who) {
    who();
    whoTimer = setInterval(who, 3000);
  }
})();
