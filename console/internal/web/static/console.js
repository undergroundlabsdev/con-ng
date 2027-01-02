// SPDX-License-Identifier: GPL-2.0-only
// The console page: the strip of port tiles, the open ports as tabs and panes (each a live
// terminal on its own WebSocket, kept connected while hidden), and the settings panel.
// What to show is decided in logic.js (SLC); this file only draws and listens. Every text
// that comes from the server is put in with textContent, never as markup.
"use strict";
(function () {
  var L = SLC;
  var isAdmin = document.body.dataset.role === "admin";
  var has = SLCUI.offered; // what this unit offers (ui.js); a page without data-offers offers all
  // What the user may do on port n, as the server says: "watch", "use" or "manage".
  function manages(n) { return !!byN[n] && byN[n].access === "manage"; }
  function watchOnly(n) { return !!byN[n] && byN[n].access === "watch"; }
  // A defined system (101-116) is reached over the network: no break, no speed, no line.
  function isSystem(n) { return !!byN[n] && byN[n].kind === "system"; }
  // What a person sees port n called by: its number, a system's NET-A to NET-P, a USB
  // console's USB-1 to USB-16 (logic.js);
  // called is it in a sentence ("port 3", "NET-A"), Called at the head of one.
  function labelOf(n) { return L.portLabel(n, byN[n] && byN[n].kind); }
  function called(n) { return L.called(n, byN[n] && byN[n].kind); }
  function Called(n) { return called(n).replace(/^p/, "P"); }
  function isUSB(n) { return !!byN[n] && byN[n].kind === "usb"; }
  var strip = document.getElementById("strip");
  var tabsEl = document.getElementById("tabs");
  var panesEl = document.getElementById("panes");
  var hint = document.getElementById("hint");
  var panel = document.getElementById("panel");
  var form = document.getElementById("settings");
  var KEY = "con-ng.console." + document.body.dataset.user;

  // A user may be given only some ports (2 and 7, say): everything is looked up by the
  // port's number, never by its place in the list.
  var ports = [];   // the last poll, in order
  var byN = {};     // the same, by port number
  var prevByN = {}; // the poll before, by port number
  var tiles = {};   // tile elements, by port number
  var built = "";   // the port numbers the strip was built for
  var open = {};    // n -> the open port: its pane, tab, terminal, socket
  var order = [];   // open ports in the order opened (the tabs)
  var mru = [];     // open ports, most recently used first
  var view = "1";   // the view's name (data-view of its button); L.paneCount(view) ports
  var panes = [null];
  var editing = 0;  // the port in the settings panel, 0 if it is closed
  // The tag table (GET /api/tags) while the unit is enrolled: /api/ports gives each port's
  // tags as ids into it, and the version it names, so that it is read again only then.
  var tagTable = { version: null, list: [], byId: {} };

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function setText(e, text) { if (e.textContent !== text) e.textContent = text; }

  // chip is a tag drawn as on mothership: its name on its colour, in the ink that reads on it.
  function chip(t) {
    var c = el("span", "tagchip", t.name);
    c.style.background = t.color;
    c.style.color = t.ink;
    if (t.comment) c.title = t.comment;
    return c;
  }
  // drawTags puts the tags into box (as made by each), only when they changed.
  function drawTags(box, tags, each) {
    var key = L.tagsKey(tags);
    if (box.dataset.key === key) return;
    box.dataset.key = key;
    box.textContent = "";
    (tags || []).forEach(function (t) { box.appendChild(each(t)); });
  }

  // --- What the browser keeps: the open ports and the view. ---
  function save() {
    try { localStorage.setItem(KEY, JSON.stringify({ view: view, order: order, mru: mru, panes: panes })); } catch (e) { }
  }
  function restore() {
    var s;
    try { s = JSON.parse(localStorage.getItem(KEY) || "null"); } catch (e) { s = null; }
    if (!s || !Array.isArray(s.order)) return;
    var ok = function (n) { return Number.isInteger(n) && byN[n] !== undefined && !L.proxied(byN[n]); };
    view = L.viewOf(s.view);
    s.order.filter(ok).forEach(function (n) { create(n); });
    mru = (s.mru || []).filter(function (n) { return open[n]; });
    order.forEach(function (n) { if (mru.indexOf(n) < 0) mru.push(n); });
    panes = L.fitPanes((s.panes || []).map(function (n) { return open[n] ? n : null; }), mru, L.paneCount(view));
    layout();
  }

  // --- The strip. ---
  // Its view (the button beside the panes' views): "full", each tile with the port's number,
  // state, name, who is on and tags; or "compact", the number or system ID alone on the
  // state's colour, with the alert mark, the rest in the tile's title. Kept per browser.
  var STRIP_KEY = "con-ng.strip";
  var stripBtn = document.getElementById("strip-mode");
  var stripView = "full";
  try { stripView = L.stripMode(localStorage.getItem(STRIP_KEY)); } catch (e) { }
  function drawStripView() {
    var compact = stripView === "compact";
    strip.dataset.view = stripView;
    if (!stripBtn) return;
    stripBtn.setAttribute("aria-pressed", compact ? "true" : "false");
    stripBtn.classList.toggle("on", compact);
    setText(stripBtn, compact ? "▦" : "▤");
    stripBtn.title = compact ? "Compact port icons (click for the full ones: name, state, who is on). " +
      "A solid bar: a device is there; dashed: nothing seen; red: a fault; striped: off" :
      "Compact port icons: the number alone, the rest in each one's tooltip";
  }
  if (stripBtn) stripBtn.addEventListener("click", function () {
    stripView = stripView === "compact" ? "full" : "compact";
    try { localStorage.setItem(STRIP_KEY, stripView); } catch (e) { }
    drawStripView();
    if (started) { buildStrip(); draw(); }
  });
  drawStripView();

  function buildStrip() {
    strip.textContent = "";
    tiles = {};
    built = stripKey();
    if (ports.length === 0 && newUSB.length === 0) {
      strip.appendChild(el("p", "noports", L.noPortsText(isAdmin, has)));
      return;
    }
    // The USB consoles are a group of their own, between the serial ports and the systems;
    // their adapters that are no port yet at its end, for administrators. The compact strip
    // has no heads: one run of tiles, the serial ports, the systems, then the USB consoles.
    var compact = stripView === "compact";
    var group = "";
    function head(name) {
      if (compact || group === name) return;
      group = name;
      strip.appendChild(el("h2", "group", name));
    }
    var isUSB = function (p) { return p.kind === "usb"; };
    var grouped = newUSB.length > 0 || ports.some(isUSB);
    var news = newUSB.slice();
    function drawNews() {
      news.splice(0).forEach(function (a) {
        head("USB consoles");
        var t = el("div", "tile st-new");
        var b = el("button", "open");
        b.type = "button";
        b.title = "A new USB adapter: " + a.what + " (" + L.usbID(a) + "). It is closed until it is set up: click";
        b.appendChild(el("span", "num", "new"));
        b.appendChild(el("span", "mark", "+"));
        b.appendChild(el("span", "label", a.what));
        b.addEventListener("click", function () { if (SLCSettings) SLCSettings.open("usb"); });
        t.appendChild(b);
        strip.appendChild(t);
      });
    }
    var row = compact ? ports.filter(function (p) { return !isUSB(p); }).concat(ports.filter(isUSB)) : ports;
    row.forEach(function (p) {
      if (!compact && grouped && p.kind === "system") { drawNews(); head("Systems"); }
      if (p.kind === "usb") head("USB consoles");
      var t = el("div", "tile");
      var b = el("button", "open");
      b.type = "button";
      b.appendChild(el("span", "num", L.compactLabel(p)));
      b.appendChild(el("span", "way"));
      b.appendChild(el("span", "mark"));
      b.appendChild(el("span", "label"));
      b.appendChild(el("span", "dots"));
      b.appendChild(el("span", "tags"));
      b.addEventListener("click", function () {
        // a screen has a page, and a browser tab, of its own
        if (byN[p.n] && byN[p.n].screen) window.open("/screen/" + p.n, "con-ng-screen-" + p.n);
        else show(p.n);
      });
      var g = el("button", "gear", "⚙");
      g.type = "button";
      g.title = "Settings of " + called(p.n);
      g.setAttribute("aria-label", g.title);
      g.hidden = isSystem(p.n) && !isAdmin; // a system is changed in Settings › Systems
      g.addEventListener("click", function () { openPanel(p.n); });
      var al = el("button", "alert");
      al.type = "button";
      al.hidden = true;
      al.addEventListener("click", function (ev) { ev.stopPropagation(); alertPopup(p.n, al); });
      t.appendChild(b);
      t.appendChild(al);
      t.appendChild(g);
      strip.appendChild(t);
      tiles[p.n] = t;
    });
    drawNews();
  }
  // stripKey is what the strip is built from: built again only when it changes.
  function stripKey() {
    return ports.map(function (p) { return p.n; }).join(",") + ";" + newUSB.map(function (a) { return a.key + " " + a.what; }).join(",");
  }

  // The USB adapters that are no port yet: asked for by administrators, more seldom than the
  // ports (every fifth poll), and at once after a change (the "usb-changed" event).
  var newUSB = [];
  var usbTurn = 0;
  async function loadUSB() {
    if (!isAdmin || !has("usb-consoles") || usbTurn++ % 5) return;
    var resp = await fetch("/api/usb-consoles", { credentials: "same-origin", cache: "no-store" }).catch(function () { return null; });
    if (!resp || !resp.ok) return;
    var v = await resp.json().catch(function () { return null; });
    newUSB = v && Array.isArray(v.new) ? v.new : [];
  }
  document.addEventListener("usb-changed", function () { usbTurn = 0; poll(); });

  function drawTile(p) {
    var t = tiles[p.n];
    if (!t) return;
    var m = L.mark(p);
    t.className = "tile st-" + m.cls + (open[p.n] ? " is-open" : "") + (editing === p.n ? " is-editing" : "");
    var b = t.firstChild;
    b.title = L.tileTitle(p);
    setText(b.querySelector(".mark"), m.glyph);
    var lab = b.querySelector(".label");
    setText(lab, p.label);
    lab.classList.toggle("unnamed", !p.name);
    var way = b.querySelector(".way");
    setText(way, L.wayName(p));
    way.hidden = !L.wayName(p);
    way.dataset.short = { "Telnet": "T", "insecure": "!", "not encrypted": "!" }[L.wayName(p)] || "";
    var dots = b.querySelector(".dots");
    var on = p.screen ? p.screen.open.map(function () { return { via: "web" }; }) : p.attached;
    if (dots.childElementCount !== on.length || dots.title !== L.who(p)) {
      dots.textContent = "";
      on.forEach(function (a) { dots.appendChild(el("span", "dot via-" + (a.via.indexOf("ssh") === 0 ? "ssh" : "web"))); });
      dots.title = L.who(p);
    }
    // The port's tags (while the unit is enrolled): a bar of their colours, named in the title.
    var tg = b.querySelector(".tags");
    tg.hidden = !(p.tags && p.tags.length);
    drawTags(tg, p.tags, function (x) { var m = el("span"); m.style.background = x.color; return m; });
    drawAlert(t.querySelector(".alert"), p);
    if (L.active(prevByN[p.n], p)) {
      t.classList.remove("act");
      void t.offsetWidth; // start the pulse again
      t.classList.add("act");
    }
  }

  // --- Open ports: a terminal each, on its own WebSocket. ---
  function create(n) {
    if (open[n]) return open[n];
    var o = { n: n };
    o.pane = el("section", "pane");
    o.pane.hidden = true;
    var head = el("div", "ptitle");
    o.mark = el("span", "pmark");
    o.label = el("span", "plabel");
    o.tags = el("span", "ptags");
    o.line = el("span", "pline");
    o.who = el("button", "pwho plain small");
    o.who.type = "button";
    o.who.title = "Who is on this port";
    o.who.addEventListener("click", function (ev) { ev.stopPropagation(); sessions(o, o.who); });
    o.alertBtn = el("button", "alert");
    o.alertBtn.type = "button";
    o.alertBtn.hidden = true;
    o.alertBtn.addEventListener("click", function (ev) { ev.stopPropagation(); alertPopup(o.n, o.alertBtn); });
    o.prog = el("button", "pprog plain small");
    o.prog.type = "button";
    o.prog.hidden = true;
    o.prog.title = "Stop the paste";
    o.prog.addEventListener("click", function () { if (o.pasting) o.pasting.stop(); });
    o.status = el("button", "status", "connecting…");
    o.status.type = "button";
    o.status.title = "Connect again";
    o.status.addEventListener("click", function () { if (!o.term) startTerm(o); else if (o.gone) connect(o); });
    var btns = el("span", "pbtns");
    var gear = el("button", "plain small", "⚙");
    gear.type = "button";
    gear.title = "Settings of this port";
    gear.hidden = isSystem(n) && !isAdmin;
    gear.addEventListener("click", function () { openPanel(n); });
    var keys = el("button", "plain small", "Keys ▾");
    keys.type = "button";
    keys.title = "Keys and sequences for the device: a break, paste slowly, control keys, Cisco, SysRq, the installer's windows, F-keys, any sequence";
    SLCKeys.attach(keys, { send: function (s) { sendText(o, s); }, brk: L.hasBreak(byN[n], isSystem(n)) ? function () { sendBreak(o); } : null,
      dtr: function () { if (live(o) && !o.watch) o.ws.send("dtr"); }, hasDTR: function () { return L.hasDTR(byN[n], isSystem(n)); },
      done: function () { focusTerm(o); } });
    o.watchBtn = el("button", "plain small", "👁");
    o.watchBtn.type = "button";
    o.watchBtn.title = "Watch only: what you type is not sent (click again to type)";
    o.watchBtn.addEventListener("click", function () { setWatch(o, !o.watch); focusTerm(o); });
    var speed = el("button", "plain small", "Speed?");
    speed.type = "button";
    speed.title = "Find the device's speed: tries the usual speeds, a Return at each";
    speed.hidden = !manages(n) || !has("findspeed") || isSystem(n);
    speed.addEventListener("click", function () { findSpeed(n, speed); });
    o.speed = speed;
    var view = el("button", "plain small", "View ▾");
    o.viewBtn = view;
    view.type = "button";
    // its menu comes with the terminal's tools (attachTerm): until then it says so
    view.disabled = true;
    view.title = "Text size, line ends and colours (once the terminal has loaded)";
    var pop = el("a", "plain small button", "↗");
    pop.href = "/port/" + n;
    pop.target = "_blank";
    pop.rel = "noopener";
    pop.title = "Open in a window of its own";
    var logb = el("button", "plain small", "Log");
    logb.type = "button";
    logb.title = "This port's log";
    logb.addEventListener("click", function () { openLog(n); });
    var x = el("button", "plain small", "×");
    x.type = "button";
    x.title = "Close this port's terminal";
    x.addEventListener("click", function () { closePort(n); });
    [o.watchBtn, gear, speed, keys, view, logb, pop, x].forEach(function (b) { if (b) btns.appendChild(b); });
    [o.mark, o.label, o.tags, o.alertBtn, o.line, o.who, o.prog, o.status, btns].forEach(function (c) { head.appendChild(c); });
    o.host = el("div", "pterm");
    o.pane.appendChild(head);
    o.pane.appendChild(o.host);
    panesEl.appendChild(o.pane);
    o.pane.addEventListener("focusin", function () { touch(n); });
    o.pane.addEventListener("mousedown", function () { touch(n); });

    o.tab = el("button", "tab");
    o.tab.type = "button";
    o.tab.setAttribute("role", "tab");
    o.tmark = el("span", "tmark");
    o.tlabel = el("span", "tlabel");
    var tx = el("span", "tclose", "×");
    tx.title = "Close";
    tx.addEventListener("click", function (ev) { ev.stopPropagation(); closePort(n); });
    [o.tmark, o.tlabel, tx].forEach(function (c) { o.tab.appendChild(c); });
    o.tab.addEventListener("click", function () { show(n); });
    tabsEl.appendChild(o.tab);

    open[n] = o;
    order.push(n);
    mru.push(n);
    drawOpen(o);
    startTerm(o);
    return o;
  }

  // --- The terminal library: xterm.js, its fit addon, the terminals' tools (termtools.js)
  // and xterm.css are loaded when the first port opens, not with the page (xterm.js alone is
  // most of the page's bytes): the strip, the tags, the settings and the rest work without
  // them. A port opened meanwhile shows "loading the terminal…" and connects once they run.
  var termLoading = null;
  var TERM_WAIT_MS = 30000; // a load that has not finished by then is given up (try again)
  var termCSS = false;      // xterm.css is in the page (once, whatever the tries)
  var termLoaded = {};      // the scripts that have loaded, not fetched again on a retry
  function haveTerm() {
    return typeof Terminal !== "undefined" && typeof FitAddon !== "undefined" && typeof SLCTerm !== "undefined";
  }
  function loadTerm() {
    if (haveTerm()) return Promise.resolve();
    if (termLoading) return termLoading;
    var files = L.termFiles(document.body.dataset.assets);
    // xterm.css goes before the page's own styles (as it did in the page's head), so that
    // app.css and term.css still win.
    var first = document.querySelector("link[rel=stylesheet]");
    if (!termCSS) files.css.forEach(function (href) {
      var l = document.createElement("link");
      l.rel = "stylesheet";
      l.href = href;
      if (first) document.head.insertBefore(l, first); else document.head.appendChild(l);
    });
    termCSS = true;
    var todo = files.js.filter(function (src) { return !termLoaded[src]; });
    termLoading = new Promise(function (resolve, reject) {
      var left = todo.length;
      var timer = setTimeout(function () { reject(new Error("the terminal took too long to load")); }, TERM_WAIT_MS);
      var done = function () { clearTimeout(timer); resolve(); };
      if (left === 0) done();
      todo.forEach(function (src) {
        var sc = document.createElement("script");
        sc.src = src;
        sc.async = false; // fetched together, run in this order
        sc.onload = function () { termLoaded[src] = true; if (--left === 0) done(); };
        sc.onerror = function () { clearTimeout(timer); reject(new Error(src)); };
        document.head.appendChild(sc);
      });
    }).then(function () { if (!haveTerm()) throw new Error("the terminal's scripts did not define it"); });
    termLoading.catch(function () { termLoading = null; }); // the next try loads them again
    return termLoading;
  }
  function startTerm(o) {
    if (o.term) return;
    if (haveTerm()) { attachTerm(o); return; }
    status(o, "loading the terminal…");
    loadTerm().then(function () {
      if (open[o.n] !== o || o.term) return; // closed meanwhile, or already there
      attachTerm(o);
      requestAnimationFrame(refit);
      if (mru[0] === o.n && panes.indexOf(o.n) >= 0) o.term.focus();
    }, function () {
      if (open[o.n] === o) status(o, "the terminal could not be loaded · try again", "gone");
    });
  }
  function attachTerm(o) {
    var n = o.n;
    o.term = new Terminal({ cursorBlink: true, scrollback: 5000,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "DejaVu Sans Mono", monospace', fontSize: 14 });
    o.fit = new FitAddon.FitAddon();
    o.term.loadAddon(o.fit);
    o.term.open(o.host);
    o.viewBtn.disabled = false;
    o.viewBtn.title = "Text size, line ends and colours";
    o.tools = SLCTerm.attach({ term: o.term, host: o.host, n: n, fit: o.fit, button: o.viewBtn,
      label: function () { return byN[n] ? byN[n].name : ""; }, done: function () { o.term.focus(); } });
    o.term.attachCustomKeyEventHandler(function (ev) {
      if (ev.type === "keydown" && ev.ctrlKey && ev.shiftKey && (ev.key === "F" || ev.key === "f")) { o.tools.find(); return false; }
      return true;
    });
    o.term.onData(function (d) { sendText(o, d); });
    SLCKeys.onPaste(o.host, function (lines, delay) { pasteSlowly(o, lines, delay); });
    o.term.onBinary(function (d) {
      if (!o.ws || o.ws.readyState !== WebSocket.OPEN || o.watch) return;
      var b = new Uint8Array(d.length);
      for (var i = 0; i < d.length; i++) b[i] = d.charCodeAt(i) & 255;
      o.ws.send(b);
    });
    connect(o);
  }
  // focusTerm gives port o's terminal the keyboard, once it is there.
  function focusTerm(o) { if (o && o.term) o.term.focus(); }

  function status(o, text, cls) {
    setText(o.status, text);
    o.status.className = "status" + (cls ? " " + cls : "");
  }

  // --- Sending, watching, pasting. ---
  var enc = new TextEncoder();
  function live(o) { return o.ws && o.ws.readyState === WebSocket.OPEN; }
  function sendText(o, s) { if (live(o) && !o.watch) o.ws.send(enc.encode(s)); }
  function sendBreak(o) { if (live(o) && !o.watch) o.ws.send("break"); }
  function setWatch(o, on) {
    o.watch = on;
    if (on && o.pasting) o.pasting.stop();
    o.watchBtn.classList.toggle("on", on);
    o.pane.classList.toggle("watching", on);
    o.watchBtn.title = on ? "Watching only: what you type is not sent. Click to type again" :
      "Watch only: what you type is not sent (click again to type)";
  }
  function pasteSlowly(o, lines, delay) {
    if (o.watch) { alert("Watching only: nothing is sent. Click 👁 to type again."); return; }
    if (o.pasting) o.pasting.stop();
    o.prog.hidden = false;
    o.pasting = SLCKeys.slowSend(lines, delay, function (s) { sendText(o, s); }, function (i, total, stopped) {
      if (i >= total || stopped) {
        o.pasting = null;
        o.prog.hidden = true;
        return;
      }
      setText(o.prog, "pasting " + i + "/" + total + " · stop");
    });
  }

  // The sessions on a port, each with Disconnect for an administrator.
  function sessions(o, anchor) {
    var p = byN[o.n];
    if (!p) return;
    SLCKeys.popup(anchor, function (m) {
      SLCKeys.head(m, "On " + called(o.n) + (p.idle_min ? " · sessions end after " + p.idle_min + " min without typing" : ""));
      if (!p.attached.length) m.appendChild(el("div", "dim", "nobody"));
      p.attached.forEach(function (a) {
        var row = el("div", "sessrow");
        row.appendChild(el("span", "", L.sessionText(a)));
        if (manages(o.n)) {
          var b = SLCKeys.button("Disconnect");
          b.addEventListener("click", async function () {
            if (!confirm("Disconnect " + a.user + " (" + a.via + ") from " + called(o.n) + "?")) return;
            SLCKeys.close();
            var resp = await fetch("/api/ports/" + o.n + "/sessions/" + a.id + "/disconnect",
              { method: "POST", credentials: "same-origin" }).catch(function () { return null; });
            if (!resp || !resp.ok) alert(resp ? (await resp.json().catch(function () { return {}; })).error || "Not done." : "The unit did not answer.");
            poll();
          });
          row.appendChild(b);
        }
        m.appendChild(row);
      });
    });
  }

  // Find speed: the server tries the speeds; saving the one found is asked here.
  async function findSpeed(n, btn) {
    var p = byN[n];
    if (!p) return;
    if (!confirm("Find " + called(n) + "'s speed? It tries " + "9600, 115200, 19200, 38400, 57600, 4800 and 2400, " +
      "sending a Return at each (about 10 s). The device sees those Returns; the terminal shows garbled text meanwhile.")) return;
    btn.disabled = true;
    setText(btn, "Speed…");
    var resp = await fetch("/api/ports/" + n + "/findspeed", { method: "POST", credentials: "same-origin" })
      .catch(function () { return null; });
    btn.disabled = false;
    setText(btn, "Speed?");
    if (!resp) { alert("The unit did not answer."); return; }
    var r = await resp.json().catch(function () { return {}; });
    if (!resp.ok) { alert(r.error || "Not done."); return; }
    var text = L.speedText(r);
    if (!r.best || r.best === p.settings.baud) { alert(text + (r.best ? " That is the port's speed already." : "")); return; }
    if (!confirm(text + "\n\nSave " + r.best + " as " + called(n) + "'s speed? (now " + p.settings.baud + ")")) return;
    var f = L.formFromPort(byN[n]);
    f.baud = String(r.best);
    var put = await fetch("/api/ports/" + n, { method: "PUT", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(L.configFromForm(f, n)) }).catch(function () { return null; });
    if (!put || !put.ok) alert("The speed was not saved" + (put ? ": " + ((await put.json().catch(function () { return {}; })).error || put.status) : "."));
    poll();
  }

  function connect(o) {
    o.gone = false;
    status(o, "connecting…");
    var ws = new WebSocket("wss://" + location.host + "/ws/port/" + o.n);
    ws.binaryType = "arraybuffer";
    o.ws = ws;
    ws.onopen = function () { status(o, "live", "live"); };
    ws.onmessage = function (ev) { if (ev.data instanceof ArrayBuffer) o.term.write(new Uint8Array(ev.data)); };
    ws.onclose = function (ev) {
      if (o.ws !== ws) return;
      o.gone = true;
      if (o.pasting) o.pasting.stop(); // the rest must not go to a later session, with a hole
      status(o, (ev.reason ? ev.reason : "disconnected") + " · reconnect", "gone");
      o.term.write("\r\n\x1b[7m disconnected" + (ev.reason ? ": " + ev.reason : "") + " \x1b[0m\r\n");
      if (ev.reason === "logged out") location.href = "/login";
    };
  }

  function drawOpen(o) {
    var p = byN[o.n];
    if (!p) return;
    o.speed.hidden = !manages(o.n) || !has("findspeed") || isSystem(o.n);
    drawAlert(o.alertBtn, p);
    if (watchOnly(o.n) && !o.watch) setWatch(o, true);
    o.watchBtn.disabled = watchOnly(o.n);
    if (watchOnly(o.n)) o.watchBtn.title = "You may only watch this port";
    var m = L.mark(p);
    setText(o.mark, m.glyph);
    o.mark.className = "pmark st-" + m.cls;
    setText(o.label, p.name ? labelOf(o.n) + " · " + p.name : p.label);
    o.label.classList.toggle("unnamed", !p.name);
    drawTags(o.tags, p.tags, chip);
    setText(o.line, p.console ? p.state : p.off ? "turned off" : L.lineOf(p));
    var others = p.attached.filter(function (a) { return a.user !== document.body.dataset.user || a.via.replace(", user from mothership", "") !== "web"; });
    setText(o.who, others.length ? "with " + others.map(function (a) { return a.user + " (" + a.via + ")"; }).join(", ") : "just you");
    setText(o.tmark, m.glyph);
    o.tmark.className = "tmark st-" + m.cls;
    setText(o.tlabel, p.name ? labelOf(o.n) + " " + p.name : p.label);
    o.tlabel.classList.toggle("unnamed", !p.name);
    o.tab.title = L.tileTitle(p);
  }

  function closePort(n) {
    var o = open[n];
    if (!o) return;
    var ws = o.ws;
    o.ws = null;
    if (ws) ws.close();
    if (o.tools) o.tools.detach();
    if (o.term) o.term.dispose();
    o.pane.remove();
    o.tab.remove();
    delete open[n];
    order = order.filter(function (q) { return q !== n; });
    mru = mru.filter(function (q) { return q !== n; });
    panes = L.fitPanes(panes.map(function (q) { return q === n ? null : q; }), mru, L.paneCount(view));
    layout();
    if (tiles[n] && byN[n]) drawTile(byN[n]);
  }

  function touch(n) {
    if (mru[0] === n) return;
    mru = [n].concat(mru.filter(function (q) { return q !== n; }));
    markFocus();
    save();
  }

  function markFocus() {
    order.forEach(function (n) {
      var o = open[n];
      var shown = panes.indexOf(n) >= 0;
      o.tab.classList.toggle("shown", shown);
      o.tab.classList.toggle("focus", mru[0] === n);
      o.tab.setAttribute("aria-selected", shown ? "true" : "false");
      o.pane.classList.toggle("focus", mru[0] === n && L.paneCount(view) > 1);
    });
  }

  // show brings port n on screen (opening it if need be) and gives it the keyboard.
  function show(n) {
    if (L.proxied(byN[n])) { SLCOpenings.click(byN[n]); return; } // it has no terminal
    var o = create(n);
    panes = L.placePanes(panes, mru, L.paneCount(view), n);
    touch(n);
    layout();
    focusTerm(o);
  }

  function layout() {
    panesEl.className = "panes view-" + view;
    hint.hidden = order.length > 0;
    order.forEach(function (n) {
      var o = open[n];
      var at = panes.indexOf(n);
      o.pane.hidden = at < 0;
      o.pane.style.order = String(at);
    });
    document.querySelectorAll(".view[data-view]").forEach(function (b) {
      b.classList.toggle("on", b.dataset.view === view);
      b.setAttribute("aria-pressed", b.dataset.view === view ? "true" : "false");
    });
    markFocus();
    requestAnimationFrame(refit);
    ports.forEach(drawTile);
    save();
  }

  function refit() {
    panes.forEach(function (n) {
      if (n === null || !open[n]) return;
      if (open[n].fit) try { open[n].fit.fit(); } catch (e) { }
    });
  }
  window.addEventListener("resize", refit);

  document.querySelectorAll(".view[data-view]").forEach(function (b) {
    b.addEventListener("click", function () {
      view = L.viewOf(b.dataset.view);
      panes = L.fitPanes(panes, mru, L.paneCount(view));
      layout();
      if (mru[0]) focusTerm(open[mru[0]]);
    });
  });

  // --- The settings panel. ---
  function field(name) { return form.elements.namedItem(name); }

  var panelCan = false; // the user manages the port in the panel
  function openPanel(n) {
    var p = byN[n];
    if (!p) return;
    // A defined system's settings are its definition: Settings › Systems (administrators).
    if (isSystem(n)) {
      if (isAdmin && SLCSettings) SLCSettings.open("systems", n);
      return;
    }
    editing = n;
    panelCan = manages(n);
    var f = L.formFromPort(p);
    field("name").value = f.name;
    field("name").placeholder = p.usb ? p.usb.what : "port " + n;
    field("on").checked = f.on;
    field("ssh").checked = f.ssh;
    field("log").checked = f.log;
    if (field("syslog")) field("syslog").checked = !!f.syslog;
    field("alerts").value = f.alerts;
    SLCUI.refresh(form);
    if (form.querySelector("[data-tabs]").showTab) form.querySelector("[data-tabs]").showTab("port");
    field("idle").value = f.idle;
    deviceSel.value = f.device;
    suggest();
    alertWords();
    ["baud", "data_bits", "parity", "stop_bits", "flow", "ssh_port"].forEach(function (k) { field(k).value = f[k]; });
    [field("baud").closest(".row"), field("flow").closest("label")].forEach(function (e) { e.hidden = isSystem(n); });
    Array.prototype.forEach.call(form.elements, function (e) {
      if (e.id !== "panel-cancel" && e.id !== "panel-log" && !e.closest(".tabbar")) e.disabled = !panelCan;
    });
    field("ssh_port").disabled = !panelCan || !f.ssh;
    document.getElementById("panel-note").hidden = panelCan;
    panelButtons("port");
    setText(document.getElementById("panel-title"), (p.usb ? Called(n) : "Port " + n) + " · " + p.label);
    var warn = document.getElementById("panel-usb");
    if (warn) { // absent where the unit does not offer them
      warn.hidden = !p.usb;
      setText(warn, p.usb ? L.usbHow(p.usb) + ". " + L.usbWarn(p.usb) : "");
    }
    panelError("");
    panelState(p);
    openTags(p);
    panel.hidden = false;
    (panelCan ? field("name") : document.getElementById("panel-cancel")).focus();
    ports.forEach(drawTile);
  }

  // panelButtons: the Tags tab has a button of its own, and nothing there waits for Save.
  function panelButtons(tab) {
    var saves = panelCan && tab !== "tags";
    document.getElementById("panel-save").hidden = !saves;
    document.getElementById("panel-cancel").textContent = saves ? "Cancel" : "Close";
  }
  form.querySelector("[data-tabs]").onTab = panelButtons;

  function panelState(p) {
    setText(document.getElementById("panel-state"), L.mark(p).text + " · attached: " + L.who(p) +
      " · last data " + L.ago(p.idle_s));
    var lost = document.getElementById("syslog-dropped"); // absent where the unit does not offer it
    if (lost) setText(lost, p.syslog_dropped ? p.syslog_dropped + " lines were not sent since the unit's service started." : "");
    drawPanelTags(p);
  }

  // --- The port's tags in the panel (only on the page while the unit is enrolled). ---
  var tagsPane = document.getElementById("panel-tags");
  // drawPanelTags shows the tags the port carries now, as each poll says.
  function drawPanelTags(p) {
    if (!tagsPane) return;
    var on = document.getElementById("tags-on");
    if (!p.tags) { // the unit has left mothership since the page was loaded
      on.textContent = p.usb ? "The tags of a USB console are set on mothership, and shown there alone." : "The unit is no longer enrolled with a mothership.";
      on.dataset.key = "";
      document.getElementById("tags-edit").hidden = true;
      return;
    }
    if (!p.tags.length) {
      if (on.dataset.key !== "none") { on.dataset.key = "none"; on.textContent = "No tags."; }
      return;
    }
    drawTags(on, p.tags, function (t) { var c = chip(t); c.classList.add("spaced"); return c; });
  }
  // openTags readies the tags' tab for port p: someone who manages it gets the picker, with
  // every tag of the unit's database, those the port carries ticked.
  function openTags(p) {
    if (!tagsPane) return;
    var edit = document.getElementById("tags-edit");
    var pick = document.getElementById("tags-pick");
    var n = p.n;
    edit.hidden = true;
    pick.textContent = "";
    setText(document.getElementById("tags-state"), "");
    if (!panelCan || !p.tags) return;
    var all = tagTable.list;
    if (!all.length) {
      pick.appendChild(el("p", "dim", "mothership has no tags yet: its administrators make them on its Tags page."));
    }
    L.tagPick(all, p.tags).forEach(function (t) {
      var l = el("label", "check");
      var box = el("input");
      box.type = "checkbox";
      box.dataset.id = String(t.id);
      box.checked = t.on;
      l.appendChild(box);
      l.appendChild(chip(t));
      pick.appendChild(l);
    });
    document.getElementById("tags-send").hidden = !all.length;
    edit.hidden = false;
  }
  if (tagsPane) document.getElementById("tags-send").addEventListener("click", async function () {
    var n = editing;
    if (!n || !panelCan) return;
    var ids = Array.prototype.filter.call(document.querySelectorAll("#tags-pick input"), function (b) { return b.checked; })
      .map(function (b) { return Number(b.dataset.id); });
    var btn = this;
    var state = document.getElementById("tags-state");
    btn.disabled = true;
    panelError("");
    setText(state, "Asking mothership…");
    var resp = await fetch("/api/ports/" + n + "/tags", { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tags: ids }) }).catch(function () { return null; });
    btn.disabled = false;
    var data = resp ? await resp.json().catch(function () { return {}; }) : {};
    if (resp && resp.status === 401) { location.href = "/login"; return; }
    if (editing !== n) return;
    if (!resp || !resp.ok) {
      setText(state, "");
      panelError(resp ? data.error || ("The change was refused (" + resp.status + ").") : "The unit did not answer.");
      return;
    }
    setText(state, "Done: " + (data.message || "mothership took the change."));
  });

  // portTab shows a tab of the port's settings (for an error about what is on it).
  function portTab(name) {
    var t = form.querySelector("[data-tabs]");
    if (t && t.showTab) t.showTab(name);
  }
  // portTabFor picks the tab a message from the unit is about.
  function portTabFor(text) {
    portTab(/alert|text/i.test(text) ? "alerts" : /SSH|TCP port|idle/i.test(text) ? "access" : "port");
  }

  function panelError(text) {
    var e = document.getElementById("panel-error");
    e.hidden = !text;
    setText(e, text);
  }

  function closePanel() {
    if (!editing) return;
    var n = editing;
    editing = 0;
    panel.hidden = true;
    ports.forEach(drawTile);
    if (open[n] && panes.indexOf(n) >= 0) focusTerm(open[n]);
  }

  document.getElementById("panel-cancel").addEventListener("click", closePanel);

  // Device types, and the alert texts each suggests (GET /api/devices).
  var deviceTypes = [];
  // Where the unit does not offer devices ui.js removed the select: a stand-in then, whose value stays "".
  var deviceSel = field("device") || { value: "", addEventListener: function () { } };
  if (has("devices")) (async function () {
    var resp = await fetch("/api/devices", { credentials: "same-origin" }).catch(function () { return null; });
    if (!resp || !resp.ok) return;
    deviceTypes = await resp.json();
    var sel = deviceSel;
    deviceTypes.forEach(function (d) {
      var o = document.createElement("option");
      o.value = d.key;
      o.textContent = d.label;
      sel.appendChild(o);
    });
    if (editing && byN[editing]) sel.value = byN[editing].device || "";
    suggest();
  })();
  // alertWords shows each warning beside what it is about.
  function alertWords() {
    var warn = document.getElementById("syslog-warn"), snap = document.getElementById("panel-snap"); // (absent where not offered)
    if (warn) warn.hidden = !field("syslog").checked;
    if (snap) snap.hidden = !field("alerts").value.trim();
  }
  if (field("syslog")) field("syslog").addEventListener("change", alertWords);
  field("alerts").addEventListener("change", alertWords);
  document.getElementById("panel-log").addEventListener("click", function () { if (editing) openLog(editing); });
  function addToAlerts(texts) {
    var r = L.addAlerts(field("alerts").value, texts);
    if (r.error) { panelError(r.error); return; }
    panelError("");
    field("alerts").value = r.text;
    SLCUI.refresh(form);
    alertWords();
  }
  // suggest shows the device type's texts: the recommended ones in one click, the others
  // (boot loader prompts, "it restarted" lines, texts less sure) one by one.
  function suggest() {
    var box = document.getElementById("suggest");
    var more = document.getElementById("suggest-more");
    if (!box) return; // the alert texts are not offered
    var d = deviceTypes.filter(function (x) { return x.key === deviceSel.value; })[0];
    more.textContent = "";
    box.hidden = !d || !panelCan || (!d.default.length && !d.optional.length);
    if (box.hidden) return;
    var add = document.getElementById("suggest-add");
    add.hidden = !d.default.length;
    add.title = d.default.join(", ");
    d.optional.forEach(function (x) {
      var b = el("button", "plain small", "+ " + x);
      b.type = "button";
      b.title = "Optional: a deliberate reload prints some of these too";
      b.addEventListener("click", function () { addToAlerts([x]); });
      more.appendChild(b);
    });
  }
  if (document.getElementById("suggest-add")) document.getElementById("suggest-add").addEventListener("click", function () {
    var d = deviceTypes.filter(function (x) { return x.key === deviceSel.value; })[0];
    if (d) addToAlerts(d.default);
  });
  deviceSel.addEventListener("change", suggest);
  field("ssh").addEventListener("change", function () { field("ssh_port").disabled = !panelCan || !field("ssh").checked; });
  panel.addEventListener("keydown", function (ev) { if (ev.key === "Escape") closePanel(); });

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    if (!panelCan || !editing) return;
    var f = { name: field("name").value.trim(), on: field("on").checked, baud: field("baud").value,
      data_bits: field("data_bits").value, parity: field("parity").value, stop_bits: field("stop_bits").value,
      flow: field("flow").value, ssh: field("ssh").checked, ssh_port: field("ssh_port").value, log: field("log").checked,
      alerts: field("alerts").value, idle: field("idle").value, device: deviceSel.value };
    if (field("syslog")) f.syslog = field("syslog").checked;
    var idle = Number(f.idle || 0);
    if (!(Number.isInteger(idle) && idle >= 0 && idle <= 1440)) {
      panelError("The idle time is a number of minutes from 0 (never) to 1440.");
      portTab("access");
      return;
    }
    var tcp = Number(f.ssh_port);
    if (f.ssh && !(Number.isInteger(tcp) && tcp >= 1 && tcp <= 65535)) {
      panelError("The TCP port is a number from 1 to 65535.");
      portTab("access");
      return;
    }
    if (!L.validName(f.name)) {
      panelError("A name is at most 32 letters, digits, '.', '-' and '_'.");
      portTab("port");
      return;
    }
    var n = editing;
    var btn = document.getElementById("panel-save");
    btn.disabled = true;
    var resp;
    try {
      resp = await fetch("/api/ports/" + n, { method: "PUT", credentials: "same-origin",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify(L.configFromForm(f, n)) });
    } catch (e) {
      btn.disabled = false;
      panelError("The unit did not answer.");
      return;
    }
    btn.disabled = false;
    var data = {};
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) {
      if (resp.status === 401) { location.href = "/login"; return; }
      panelError(data.error || ("The change was refused (" + resp.status + ")."));
      if (data.error) portTabFor(data.error);
      return;
    }
    data.tags = L.tagsOf(data.tags, tagTable.byId);
    ports = ports.map(function (q) { return q.n === n ? data : q; });
    byN[n] = data;
    closePanel();
    draw();
    if (open[n] && !data.off && open[n].gone) connect(open[n]); // turned on again
  });

  // --- A port's log. ---
  var logsPanel = document.getElementById("logs");
  var logsPort = 0, logsTurn = 0;
  async function getText(path) {
    var resp;
    try { resp = await fetch(path, { credentials: "same-origin", cache: "no-store" }); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    if (!resp.ok) { var d = {}; try { d = await resp.json(); } catch (e) { } return { error: d.error || ("Refused (" + resp.status + ").") }; }
    return { text: await resp.text() };
  }
  // openLog shows port n's log, or its snapshot id. The snapshots are in the list of its days as "s:ID".
  async function openLog(n, id) {
    closePanel();
    var users = document.getElementById("users"); if (users) users.hidden = true;
    var setup = document.getElementById("setup"); if (setup) setup.hidden = true;
    logsPort = n;
    var turn = ++logsTurn; // of opening it: an answer to an earlier one is too late
    var p = byN[n];
    setText(document.getElementById("logs-title"), "Log · " + called(n) + (p && p.name ? " · " + p.name : ""));
    var note = document.getElementById("logs-note");
    var sel = document.getElementById("logs-day");
    var pre = document.getElementById("logs-text");
    sel.textContent = ""; pre.textContent = ""; note.hidden = true;
    if (logsSnap) logsSnap.hidden = true;
    document.getElementById("logs-q").disabled = false;
    logsPanel.hidden = false;
    function choice(value, text) {
      var o = el("option", "", text);
      o.value = value;
      sel.appendChild(o);
    }
    function also(t) { note.hidden = false; setText(note, (note.textContent ? note.textContent + " " : "") + t); }
    setText(note, "");
    var snaps = has("snapshots") ? await getText("/api/snapshots") : { text: "" };
    if (turn !== logsTurn) return;
    var kept = snaps.text ? JSON.parse(snaps.text) : { snapshots: [] };
    if (kept.reading || kept.slow) also(kept.slow ? "The storage does not answer: snapshots may be missing." : "The snapshots are still being read.");
    kept.snapshots.filter(function (s) { return s.port === n; }).forEach(function (s) { choice("s:" + s.id, L.snapshotText(s)); });
    var mine = sel.children.length;
    if (snaps.error) also(snaps.error);
    if (id) {
      sel.value = "s:" + id;
      if (sel.value) showDay(); else also("The snapshot is not there any more.");
    }
    var r = await getText("/api/ports/" + n + "/logs");
    if (turn !== logsTurn) return;
    if (r.error) { also(r.error); return; }
    var d = JSON.parse(r.text);
    if (!d.storage) also(L.noStorageText(has));
    else if (!d.enabled) also("This port is not logged now (its settings). Earlier days are below.");
    d.days.forEach(function (day) { choice(day.day, day.day + " (" + L.sizeText(day.bytes) + ")"); });
    if (!id && d.days.length) sel.value = d.days[0].day; // the days first, as they are asked for most
    if (!id && (d.days.length || mine)) showDay();
    if (!d.days.length && d.storage) also("Nothing logged yet.");
  }
  SLCUI.openLog = openLog;
  async function showDay() {
    var sel = document.getElementById("logs-day");
    var q = document.getElementById("logs-q").value.trim();
    var pre = document.getElementById("logs-text");
    if (!sel.value) return;
    var value = sel.value, snap = value.indexOf("s:") === 0 ? "/api/ports/" + logsPort + "/snapshots/" + value.slice(2) : "";
    if (logsSnap) logsSnap.hidden = !snap;
    document.getElementById("logs-q").disabled = !!snap; // the text to find is looked for in a day's log only
    if (snap) {
      document.getElementById("logs-download").href = snap + "?download=1";
      document.getElementById("logs-delete").hidden = !manages(logsPort);
      var s = await getText(snap);
      if (sel.value !== value) return;
      pre.textContent = s.error || s.text;
      pre.scrollTop = 0;
      return;
    }
    var r = await getText("/api/ports/" + logsPort + "/logs/" + encodeURIComponent(sel.value) + (q ? "?q=" + encodeURIComponent(q) : ""));
    pre.textContent = r.error ? r.error : (r.text || (q ? "Nothing matches on this day." : ""));
    pre.scrollTop = pre.scrollHeight;
  }
  // A snapshot's own buttons; not there where the unit keeps none.
  var logsSnap = document.getElementById("logs-snap");
  if (logsSnap) {
    document.getElementById("logs-again").addEventListener("click", showDay);
    document.getElementById("logs-delete").addEventListener("click", async function () {
      var n = logsPort, value = document.getElementById("logs-day").value;
      if (value.indexOf("s:") !== 0 || !confirm("Delete this snapshot?")) return;
      var resp, d = {};
      try { resp = await fetch("/api/ports/" + n + "/snapshots/" + value.slice(2), { method: "DELETE", credentials: "same-origin" }); } catch (e) { }
      if (resp && !resp.ok) try { d = await resp.json(); } catch (e) { }
      if (logsPort !== n) return;
      if (resp && resp.ok) { openLog(n); return; }
      document.getElementById("logs-text").textContent = !resp ? "The unit did not answer." : d.error || "Refused (" + resp.status + ").";
    });
  }
  document.getElementById("logs-day").addEventListener("change", showDay);
  document.getElementById("logs-q").addEventListener("keydown", function (ev) { if (ev.key === "Enter") showDay(); });
  document.getElementById("logs-close").addEventListener("click", function () { logsPanel.hidden = true; });
  logsPanel.addEventListener("keydown", function (ev) { if (ev.key === "Escape") logsPanel.hidden = true; });

  // --- Keeping current. ---
  // --- Alerts: a port's mark until someone who manages it acknowledges them. ---
  function drawAlert(b, p) {
    if (!b) return;
    var a = p.alert || { count: 0 };
    b.hidden = !a.count;
    setText(b, "⚠ " + a.count);
    b.title = L.alertText(a);
  }
  function alertPopup(n, anchor) {
    var p = byN[n];
    if (!p || !p.alert || !p.alert.count) return;
    SLCKeys.popup(anchor, function (m) {
      SLCKeys.head(m, Called(n) + " · " + p.label);
      m.appendChild(el("div", "alerttext", L.alertText(p.alert)));
      m.appendChild(el("div", "dim", "the last at " + L.whenUTC(p.alert.at)));
      var none = L.snapshotNone(p.alert);
      if (none) m.appendChild(el("div", "dim", none));
      var row = el("div", "sessrow");
      if (p.alert.snapshot && !none) {
        var what = SLCKeys.button("Show what happened");
        what.addEventListener("click", function () { SLCKeys.close(); openLog(n, p.alert.snapshot); });
        row.appendChild(what);
      }
      var view = SLCKeys.button("Show the port");
      view.addEventListener("click", function () { SLCKeys.close(); show(n); });
      row.appendChild(view);
      var logb = SLCKeys.button("Its log");
      logb.addEventListener("click", function () { SLCKeys.close(); openLog(n); });
      row.appendChild(logb);
      if (manages(n)) {
        var ack = SLCKeys.button("Acknowledge");
        ack.addEventListener("click", async function () {
          SLCKeys.close();
          var resp = await fetch("/api/ports/" + n + "/alerts/ack", { method: "POST", credentials: "same-origin",
            headers: { "Content-Type": "application/json" }, body: JSON.stringify({ seen: p.alert.count }) })
            .catch(function () { return null; });
          if (!resp || !resp.ok) alert("Not acknowledged.");
          poll();
        });
        row.appendChild(ack);
      }
      m.appendChild(row);
    });
  }
  var alertsHead = document.getElementById("alerts");
  function drawAlertsHead() {
    if (!alertsHead) return;
    var with_ = ports.filter(function (p) { return p.alert && p.alert.count; });
    var total = with_.reduce(function (s, p) { return s + p.alert.count; }, 0);
    alertsHead.hidden = !total;
    setText(alertsHead, "⚠ " + total + (total === 1 ? " alert" : " alerts"));
    alertsHead.title = with_.map(function (p) { return called(p.n) + ": " + L.alertText(p.alert); }).join("\n");
  }
  if (alertsHead) alertsHead.addEventListener("click", function (ev) {
    ev.stopPropagation();
    var with_ = ports.filter(function (p) { return p.alert && p.alert.count; });
    if (with_.length < 2) { if (with_[0]) alertPopup(with_[0].n, alertsHead); return; }
    SLCKeys.popup(alertsHead, function (m) {
      SLCKeys.head(m, "Alerts");
      with_.forEach(function (p) {
        var b = SLCKeys.button(Called(p.n) + " · " + p.label + ": " + L.alertText(p.alert));
        b.addEventListener("click", function (e) { e.stopPropagation(); SLCKeys.close(); alertPopup(p.n, alertsHead); });
        m.appendChild(b);
      });
    });
  });

  function draw() {
    drawAlertsHead();
    ports.forEach(drawTile);
    order.forEach(function (n) { drawOpen(open[n]); });
    if (editing && byN[editing]) panelState(byN[editing]);
  }

  // The unit's name in the header: it can change in the network settings.
  async function host() {
    var resp;
    try { resp = await fetch("/api/me", { credentials: "same-origin", cache: "no-store" }); } catch (e) { return; }
    if (!resp.ok) return;
    var me = await resp.json();
    var h = L.hostText(me.host);
    setText(document.getElementById("host"), h);
    document.title = "con-ng" + (h ? " · " + h : "");
    var due = L.expiryText(me.password_expires, Date.now() / 1000);
    setText(document.getElementById("password-link"), "Password" + (due ? " (" + due + ")" : ""));
  }
  setInterval(host, 30000);

  // loadTags reads the tag table again when /api/ports names another version of it; one
  // that cannot be read is tried again at the next poll (the ports' tags it lacks are left
  // out meanwhile).
  async function loadTags(version) {
    if (version === null || version === tagTable.version) return;
    var resp = await fetch("/api/tags", { credentials: "same-origin", cache: "no-store" }).catch(function () { return null; });
    if (!resp || !resp.ok) return;
    var t = await resp.json().catch(function () { return null; });
    if (!t || !Array.isArray(t.tags)) return;
    tagTable = { version: t.version, list: t.tags, byId: L.tagIndex(t.tags) };
  }

  var started = false;
  var polling = false;
  async function poll() {
    if (polling) return; // the last one has not finished
    polling = true;
    try { await pollOnce(); } finally { polling = false; }
  }
  // firstPorts is the answer to the request first.js made as the page started (before this
  // script had arrived), for the first poll; null once taken, or when there is none.
  var firstPorts = typeof SLCFirstPorts !== "undefined" ? SLCFirstPorts : null;
  async function pollOnce() {
    var resp, early = firstPorts;
    firstPorts = null;
    try { resp = await (early || fetch("/api/ports", { credentials: "same-origin", cache: "no-store" })); } catch (e) { resp = null; }
    if (!resp && early) {
      try { resp = await fetch("/api/ports", { credentials: "same-origin", cache: "no-store" }); } catch (e) { return; }
    }
    if (!resp) return;
    if (resp.status === 401) { location.href = "/login"; return; }
    if (resp.status === 403) { location.href = "/password"; return; }
    if (!resp.ok) return;
    var next = await resp.json();
    await loadTags(resp.headers.get("Tags-Version"));
    next.forEach(function (p) { p.tags = L.tagsOf(p.tags, tagTable.byId); });
    prevByN = byN;
    ports = next;
    byN = {};
    ports.forEach(function (p) { byN[p.n] = p; });
    await loadUSB();
    if (!started || stripKey() !== built) buildStrip();
    if (!started) {
      started = true;
      restore();
    }
    draw();
    SLCOpenings.update(ports);
  }
  document.addEventListener("openings-changed", poll);
  poll();
  setInterval(poll, 2000);
})();

// The systems reached through a TCP port of this unit: a line for each that this login has open
// (or tried to open), with what is to be known and done; click(p) is the click on a tile.
var SLCOpenings = (function () {
  var L = SLC;
  var box = document.getElementById("openings");
  if (!box) return { click: function () { }, update: function () { } };
  var lines = {}; // n -> { p: the port, st: its opening (null: not known), error, until, key, el }
  var busy = false;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function button(text, title, fn) {
    var b = el("button", "plain small", text);
    b.type = "button";
    if (title) b.title = title;
    b.addEventListener("click", fn);
    return b;
  }
  async function call(method, n, rest, body) {
    var opts = { method: method, credentials: "same-origin", cache: "no-store", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp, data = null;
    try { resp = await fetch("/api/ports/" + n + "/open" + rest, opts); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok || !data) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data };
  }
  function take(l, r) {
    if (lines[l.p.n] !== l) return; // closed meanwhile
    if (r.error) l.error = r.error;
    else {
      l.st = r.data;
      l.error = "";
      // the time as it was first said: it does not go back and forth by a second
      var until = Date.now() + r.data.until_s * 1000;
      if (!l.until || Math.abs(l.until - until) > 5000) l.until = until;
    }
    draw(l);
  }
  function drop(l) {
    if (l.el) l.el.remove();
    delete lines[l.p.n];
    box.hidden = Object.keys(lines).length === 0;
  }
  async function act(l, method, rest, body) {
    take(l, await call(method, l.p.n, rest, body));
    document.dispatchEvent(new Event("openings-changed"));
  }
  function draw(l) {
    var p = l.p, st = l.st, open = !!(st && st.open);
    var until = l.until ? new Date(l.until).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
    var way = L.proxied(p) || {};
    var text = l.error || (st ? L.openText(st, until) : "Opening…");
    var note = st && !l.error ? L.openNote(st) : "";
    var asks = open ? st.refused.map(function (r) { return r.address; }) : [];
    var others = st && p.access === "manage" ? st.others : 0;
    var key = JSON.stringify([p.label, p.present, text, note, asks, others, open, st && st.port]);
    if (l.key === key) return; // (a button under the pointer stays)
    l.key = key;
    var e = el("div", "opening" + (open ? "" : " ended"));
    e.appendChild(el("b", "", L.portLabel(p.n, "system") + " " + p.label));
    if (way.mark) e.appendChild(el("span", "badge", way.mark));
    if (open && p.present !== "link") {
      var at = L.openAt(location.hostname, st.port, way.web);
      e.appendChild(el("code", "", at));
      e.appendChild(button("Copy", "Copy the address", async function (ev) {
        var b = ev.currentTarget;
        try { await navigator.clipboard.writeText(at); b.textContent = "Copied"; } catch (x) { b.textContent = "Select it and copy it by hand"; }
      }));
    }
    e.appendChild(el("span", l.error ? "bad" : "", text));
    if (note) e.appendChild(el("span", "bad", note));
    var acts = el("span", "acts");
    if (open && way.web && p.present !== "port") {
      var a = el("a", "button plain small", "Open the page");
      a.href = "/open/" + p.n;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      ["click", "auxclick"].forEach(function (k) { a.addEventListener(k, function () { L.noteOpening(localStorage, p.n, Date.now()); }); });
      acts.appendChild(a);
    }
    if (open) {
      acts.appendChild(button("Open longer", "Its whole time again, from now", function () { act(l, "POST", ""); }));
      acts.appendChild(button("Close", "Its connections end now", async function () {
        var r = await call("DELETE", p.n, "");
        if (r.error) take(l, r); else drop(l);
        document.dispatchEvent(new Event("openings-changed"));
      }));
    } else if (p.access !== "watch") {
      acts.appendChild(button("Open", "", function () { act(l, "POST", ""); }));
    }
    if (others) {
      acts.appendChild(button("Close for " + (others === 1 ? "1 other" : others + " others") + " too", "Ends everybody's connections with this system", function () { act(l, "DELETE", "?all=1"); }));
    }
    if (!open) acts.appendChild(button("×", "Take this line away", function () { drop(l); }));
    e.appendChild(acts);
    asks.forEach(function (address) {
      var q = el("div", "asks");
      q.appendChild(el("span", "", "A connection from " + address + " was refused just now. Is it yours?"));
      q.appendChild(button("Yes, let it in", "From now on, everybody at this address can reach the device while it is open", function () { act(l, "POST", "/allow", { address: address }); }));
      e.appendChild(q);
    });
    if (l.el) box.replaceChild(e, l.el); else box.appendChild(e);
    l.el = e;
    box.hidden = false;
  }
  function line(p) {
    var l = lines[p.n];
    if (!l) l = lines[p.n] = { p: p, st: null, error: "" };
    l.p = p;
    return l;
  }
  return {
    // A link's click opens a tab of its own, at con-ng's address: that page opens the system and
    // goes on to it, and cannot reach back here. Any other opens the port, and says where it is.
    click: function (p) {
      var way = L.proxied(p);
      if (!way) return;
      if (way.web && p.present === "link") {
        L.noteOpening(localStorage, p.n, Date.now());
        window.open("/open/" + p.n, "_blank", "noopener,noreferrer");
        return;
      }
      var l = line(p);
      if (l.st && l.st.open) return; // its line is there
      draw(l);
      act(l, "POST", "");
    },
    update: async function (ports) {
      if (busy) return;
      busy = true;
      try {
        var now = {};
        ports.forEach(function (p) {
          now[p.n] = p;
          if (L.proxied(p) && (p.opened || lines[p.n])) line(p);
        });
        var all = Object.keys(lines).map(function (n) { return lines[n]; });
        for (var i = 0; i < all.length; i++) {
          var l = all[i], p = now[l.p.n];
          if (!p || !L.proxied(p)) { drop(l); continue; }
          if (!p.opened && !(l.st && l.st.open)) continue; // nothing new of it
          var r = await call("GET", p.n, "");
          if (r.data && !r.data.open && !r.data.failure) { if (lines[p.n] === l) drop(l); continue; }
          take(l, r);
        }
      } finally { busy = false; }
    }
  };
})();

// The users panel (administrators only: it is on the page only for them).
(function () {
  var panel = document.getElementById("users");
  if (!panel) return;
  var L = SLC;
  var me = document.body.dataset.user;
  var list = document.getElementById("users-list");
  var form = document.getElementById("user-form");
  var users = [];
  var editing = null; // the name being changed, "" when adding, null when the form is closed
  // The unit's USB consoles and defined systems ({n, name}, from GET /api/ports: kinds "usb"
  // and "system"), which are given one by one, and its serial ports' count. A unit without systems has no systems in the form, and its
  // requests have no "systems" (the Opengear's service refuses a field it does not know).
  var systems = [];
  var serial = 0;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function field(name) { return form.elements.namedItem(name); }
  function show(id, text) {
    var e = document.getElementById(id);
    e.hidden = !text;
    e.textContent = text || "";
  }
  function count() { return serial || document.querySelectorAll("#strip .tile").length || 16; }

  async function call(method, path, body) {
    var opts = { method: method, credentials: "same-origin", headers: {} };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    var resp;
    try { resp = await fetch(path, opts); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    var data = null;
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ")."), untested: !!(data && data.untested) };
    return { data: data };
  }

  // What the LDAP directory gives, and how asking it goes; null where the unit has no LDAP or it is off.
  var ldapBox = document.getElementById("ldap-state"); // absent where the unit does not offer ldap
  var ldapNow = null;
  function ldapOf(name) {
    return ldapNow ? ldapNow.people.filter(function (p) { return p.name === name; })[0] || null : null;
  }
  function ldapDraw(d) {
    ldapNow = d.on ? d : null;
    ldapBox.hidden = !d.on;
    document.getElementById("ldap-now").textContent = L.ldapStateText(d);
    document.getElementById("ldap-gone").hidden = !d.in_doubt.length;
    document.getElementById("ldap-fetch").disabled = d.fetching;
    draw();
  }
  async function loadLDAP() {
    if (!ldapBox) return;
    var r = await call("GET", "/api/aaa/ldap");
    if (!r.error) ldapDraw(r.data);
  }
  async function ldapDo(what, name, names) {
    var r = await call("POST", "/api/aaa/ldap", { do: what, user: name || "", names: names || [] });
    if (r.error) { show("users-error", r.error); return; }
    show("users-error", "");
    ldapDraw(r.data);
    setTimeout(loadLDAP, 5000); // the answer comes in the background
  }
  if (ldapBox) document.getElementById("ldap-fetch").addEventListener("click", function () { ldapDo("fetch"); });
  if (ldapBox) document.getElementById("ldap-gone").addEventListener("click", function () {
    var names = ldapNow ? ldapNow.in_doubt : [];
    if (!names.length || !confirm("Really gone: " + names.join(", ") + "? Their SSH keys from LDAP go now, and without a server their own passwords are refused over the network.")) return;
    ldapDo("gone", "", names);
  });

  async function load() {
    var p = await call("GET", "/api/ports");
    if (!p.error && Array.isArray(p.data)) {
      systems = p.data.filter(function (x) { return x.kind === "system" || x.kind === "usb"; }).map(function (x) { return { n: x.n, name: x.name || x.label || String(x.n) }; });
      serial = p.data.length - systems.length;
    }
    var r = await call("GET", "/api/users");
    if (r.error) { show("users-error", r.error); return; }
    show("users-error", "");
    users = r.data;
    draw();
    if (ldapBox && aaaSaved) {
      var keep = af("own").value;
      aaaOwners(aaaSaved.own, aaaSaved.asked);
      af("own").value = keep;
    }
    loadLDAP();
  }

  // The systems' levels in the form: one choice a system, by its name.
  var sysBox = el("fieldset");
  sysBox.id = "user-systems";
  sysBox.hidden = true;
  var sysLegend = el("legend", "", "Systems");
  sysBox.appendChild(sysLegend);
  var sysList = el("div", "row2");
  sysBox.appendChild(sysList);
  form.insertBefore(sysBox, field("keys").closest("label"));
  function drawSystems(u) {
    var grants = (u && u.systems) || {};
    sysList.textContent = "";
    sysBox.hidden = !systems.length;
    var usb = systems.filter(function (s) { return s.n > 200; }).length;
    sysLegend.textContent = !usb ? "Systems" : usb === systems.length ? "USB consoles" : "USB consoles and systems";
    systems.forEach(function (s) {
      var label = el("label");
      label.appendChild(el("span", "", L.portLabel(s.n) + " · " + s.name));
      var sel = el("select");
      sel.setAttribute("name", "system-" + s.n);
      [["", "none"], ["watch", "watch only"], ["use", "use"], ["manage", "manage (and disconnect others)"]].forEach(function (o) {
        var opt = el("option", "", o[1]);
        opt.value = o[0];
        sel.appendChild(opt);
      });
      sel.value = grants[String(s.n)] || "";
      label.appendChild(sel);
      sysList.appendChild(label);
    });
  }
  function systemPicks() {
    return systems.map(function (s) { return { n: s.n, level: field("system-" + s.n).value }; });
  }

  function draw() {
    list.textContent = "";
    users.forEach(function (u) {
      var tr = el("tr", editing === u.name ? "sel" : "");
      var name = el("td", "name", u.name);
      if (u.must_change) {
        var b = el("span", "badge", "must change password");
        name.appendChild(b);
      } else if (u.password_expired) {
        name.appendChild(el("span", "badge", "password expired"));
      }
      if (u.left_out) {
        name.appendChild(el("span", "badge", "web UI only"));
        name.appendChild(el("div", "dim", "One of the unit's own accounts has this name: no login by SSH or at the serial console. " +
          "Make a user with another name in its place, then delete this one."));
      }
      tr.appendChild(name);
      tr.appendChild(el("td", "", u.role === "admin" ? "administrator" : "user"));
      var access = u.role === "admin" ? "all" : L.portsText(u.ports);
      if (u.role !== "admin" && u.watch.length) access += " · watch " + L.portsText(u.watch);
      if (u.role !== "admin" && u.manage.length) access += " · manage " + L.portsText(u.manage);
      if (u.role !== "admin") access += L.givenText(u.systems, systems);
      if (u.server_rights) access += " (now, from the login server: " + u.server_rights + ")";
      tr.appendChild(el("td", "", access));
      var kd = el("td", "", String(u.keys.length));
      var dir = ldapOf(u.name), said = L.ldapUserText(dir);
      if (said) {
        var ld = el("div", "dim", said);
        ld.title = dir.keys.join("\n");
        kd.appendChild(ld);
      }
      tr.appendChild(kd);
      var td = el("td");
      if (dir && (dir.out || dir.doubt || dir.keys.length)) {
        var fg = el("button", "plain small", "Forget");
        fg.type = "button";
        fg.title = "Forget what the directory last said of " + u.name + ", and the SSH keys from there. It is asked again at once.";
        fg.addEventListener("click", function () {
          if (dir.out && !confirm("The directory last refused " + u.name + ". Forget that? Until it is heard again, " + u.name + "'s own password on the unit works while no server answers.")) return;
          ldapDo("forget", u.name);
        });
        td.appendChild(fg);
      }
      var edit = el("button", "plain small", "Edit");
      edit.type = "button";
      edit.addEventListener("click", function () { openForm(u); });
      td.appendChild(edit);
      tr.appendChild(td);
      list.appendChild(tr);
    });
  }

  function syncPorts() {
    var admin = field("role").value === "admin";
    document.getElementById("user-ports").disabled = admin;
    field("ports").disabled = admin || field("all").checked;
    field("watch").disabled = admin || field("all").checked;
    field("manage").disabled = admin;
    sysBox.disabled = admin;
  }
  field("role").addEventListener("change", syncPorts);
  field("all").addEventListener("change", syncPorts);

  function openForm(u) {
    editing = u ? u.name : "";
    form.reset();
    show("user-error", "");
    document.getElementById("user-title").textContent = u ? "Change " + u.name : "Add user";
    document.getElementById("user-name-label").hidden = !!u;
    document.getElementById("user-pw-hint").textContent = u ? (u.name === me ? "(your own: use the Password page)" : "(only to set a new one; they must change it)") : "(they must change it at their first login)";
    field("password").disabled = field("again").disabled = !!u && u.name === me;
    field("role").value = u ? u.role : "user";
    field("role").disabled = !!u && u.name === me;
    field("all").checked = !u || u.ports === null;
    field("ports").value = u && u.ports ? L.portsText(u.ports) : "";
    field("watch").value = u && u.watch.length ? L.portsText(u.watch) : "";
    field("manage").value = u && u.manage.length ? L.portsText(u.manage) : "";
    field("keys").value = u ? u.keys.join("\n") : "";
    document.getElementById("user-delete").hidden = !u || u.name === me;
    drawSystems(u);
    syncPorts();
    form.hidden = false;
    draw();
    (u ? field("keys") : field("name")).focus();
  }

  function closeForm() {
    editing = null;
    form.hidden = true;
    draw();
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var adding = editing === "";
    var f = { name: field("name").value.trim(), password: field("password").value, again: field("again").value,
      role: field("role").value, all: field("all").checked, ports: field("ports").value, keys: field("keys").value,
      watch: field("all").checked ? "" : field("watch").value, manage: field("manage").value };
    var made = L.userBody(f, adding, count());
    if (made.error) { show("user-error", made.error); return; }
    if (systems.length) made.body.systems = L.systemsBody(systemPicks(), f.role);
    if (!adding && editing === me) { delete made.body.role; delete made.body.password; }
    var r = adding ? await call("POST", "/api/users", made.body) : await call("PUT", "/api/users/" + encodeURIComponent(editing), made.body);
    if (r.error) { show("user-error", r.error); return; }
    closeForm();
    load();
  });

  document.getElementById("user-delete").addEventListener("click", async function () {
    if (!editing) return;
    var u = users.filter(function (x) { return x.name === editing; })[0];
    if (!confirm("Remove the user " + editing + "? Their sessions end now." + (u && u.also_pushed ? "\n\nNote: " + u.also_pushed + "." : ""))) return;
    var r = await call("DELETE", "/api/users/" + encodeURIComponent(editing));
    if (r.error) { show("user-error", r.error); return; }
    closeForm();
    load();
  });

  // Passwords for SSH (the ports, and port 22 for administrators): one switch for the unit.
  var pwBox = document.getElementById("ssh-passwords");
  async function loadSSH() {
    var r = await call("GET", "/api/ssh");
    if (!r.error) pwBox.checked = r.data.passwords;
  }
  pwBox.addEventListener("change", async function () {
    var said = document.getElementById("ssh-passwords-state");
    said.textContent = "";
    var r = await call("PUT", "/api/ssh", { passwords: pwBox.checked });
    show("users-error", r.error || "");
    if (r.error) loadSSH(); else said.textContent = "Saved.";
  });

  // The password policy (the Passwords tab): the four numbers, saved whole.
  var policyForm = document.getElementById("policy-form");
  async function loadPolicy() {
    show("policy-error", "");
    document.getElementById("policy-state").textContent = "";
    var r = await call("GET", "/api/password-policy");
    if (r.error) { show("policy-error", r.error); return; }
    ["min_length", "classes", "max_age_days", "history"].forEach(function (k) { policyForm.elements.namedItem(k).value = String(r.data[k]); });
  }
  if (policyForm) policyForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var made = L.policyBody(function (k) { return policyForm.elements.namedItem(k).value; });
    document.getElementById("policy-state").textContent = "";
    if (made.error) { show("policy-error", made.error); return; }
    var r = await call("PUT", "/api/password-policy", made.body);
    show("policy-error", r.error || "");
    if (!r.error) { document.getElementById("policy-state").textContent = "Saved: it is asked of every password set from now on."; load(); }
  });

  // The outside password check: TACACS+ or RADIUS for the web login and SSH.
  var aaaForm = document.getElementById("aaa-form"); // absent where the unit does not offer aaa
  function af(n) { return aaaForm.elements.namedItem(n); }
  var givesRights = false; // the unit takes rights from the server (its answer has the setting)
  function aaaBody() {
    var b = { mode: af("mode").value, servers: af("servers").value.split(",").map(function (x) { return x.trim(); })
      .filter(function (x) { return x !== ""; }), secret: af("secret").value, timeout_s: Number(af("timeout").value) || 3,
      transport: af("transport").value, server_name: af("server_name").value.trim() };
    if (b.mode === "radius" && b.transport === "") b.ma_optional = af("ma_optional").checked;
    if (b.transport === "tls") b.secret = "";
    if (ldapBox && af("own").value !== "?") b.own = { name: af("own").value };
    if (b.mode === "ldap") {
      b.secret = b.transport = "";
      if (af("ca").value.trim()) b.ca = af("ca").value;
      b.ldap = L.ldapBody({ kind: af("ldap_kind").value, encryption: af("ldap_encryption").value, account: af("ldap_account").value, password: af("ldap_password").value,
        base: af("ldap_base").value, filter: af("ldap_filter").value, group: af("ldap_group").value, keys: af("ldap_keys").checked,
        key_field: af("ldap_key_field").value, keep_hours: af("ldap_keep_hours").value });
    }
    if (givesRights) {
      b.rights = L.rightsBody({ on: af("rights_on").checked && b.mode !== "ldap", admin: af("rights_admin").checked, level: af("rights_level").value,
        ports: af("rights_ports").value, except: af("rights_except").value });
    }
    return b;
  }
  // aaaShape shows what the chosen server type and transport need, and their usual ports.
  function aaaShape() {
    var m = af("mode").value, t = af("transport").value;
    var dir = m === "ldap", tls = t === "tls" && !dir;
    document.getElementById("aaa-more").hidden = document.getElementById("aaa-try").hidden = m === "off";
    af("timeout").disabled = m === "off"; // (a number out of its range, out of sight, would stop the Save)
    if (af("ldap_keep_hours")) af("ldap_keep_hours").disabled = m !== "ldap";
    document.getElementById("aaa-classic").hidden = tls || dir;
    document.getElementById("aaa-tls").hidden = !(tls || dir) || m === "off";
    if (ldapBox) {
      ["ldap-kind", "ldap-fields", "ldap-ca", "ldap-test"].forEach(function (id) { document.getElementById(id).hidden = !dir; });
      ["aaa-transport", "aaa-secret", "aaa-ca-actions", "aaa-unit-cert"].forEach(function (id) { document.getElementById(id).hidden = dir; });
      document.getElementById("aaa-own").hidden = m === "off";
      document.getElementById("ldap-keys").hidden = !af("ldap_keys").checked;
      af("ldap_base").placeholder = L.ldapPresets[af("ldap_kind").value].base;
      if (aaaTLS) aaaTLSState(aaaTLS);
    }
    document.getElementById("aaa-ma").hidden = !(m === "radius" && !tls);
    af("secret").disabled = tls || m === "off";
    document.getElementById("aaa-rights").hidden = !givesRights || m === "off" || dir;
    document.getElementById("aaa-rights-more").hidden = !af("rights_on").checked;
    document.getElementById("aaa-rights-tac").hidden = !(m === "tacacs" && !tls);
    var hint = {
      "ldap": "LDAPS: port 636. The unit asks for the user with the search account, then tries the user's password. Rights stay those set here.",
      "radius": "RADIUS: port 1812 (UDP). Microsoft NPS, Cisco ISE, ClearPass.",
      "radiustls": "RadSec: port 2083 (TCP), TLS 1.2 or later (on 1.2 the server must offer ECDHE with AES-GCM and the Extended Master Secret: FIPS mode), the shared secret is not used. Aruba ClearPass 6.7.4 and later; FreeRADIUS. (Cisco ISE and Microsoft NPS do not have it.)",
      "tacacs": "TACACS+: port 49 (TCP). Cisco ISE, ClearPass. Its answers are not protected: a management network you trust end to end.",
      "tacacstls": "TACACS+ over TLS 1.3 (RFC 9887): port 300, or 6049 on Cisco ISE (3.4 patch 2 and later). The shared secret is not used." }[m + (tls ? "tls" : "")];
    document.getElementById("aaa-hint").textContent = hint || "";
  }
  if (aaaForm) af("mode").addEventListener("change", function () {
    if (af("mode").value === "ldap" && !af("ldap_filter").value) ldapPreset();
    if (ldapBox && aaaSaved && af("mode").value === "ldap" && aaaSaved.mode !== "ldap" && af("own").value === "") aaaOwners("", false); // asked for once
    aaaShape();
  });
  // ldapPreset puts a kind's ready-made values where nothing else was typed.
  function ldapPreset() {
    var p = L.ldapPresets, to = p[af("ldap_kind").value];
    [["ldap_filter", "filter"], ["ldap_key_field", "key_field"]].forEach(function (f) {
      var now = af(f[0]).value.trim();
      if (!now || Object.keys(p).some(function (k) { return p[k][f[1]] === now; })) af(f[0]).value = to[f[1]];
    });
  }
  var aaaSaved = null; // the setting's mode and own, and whether that was ever asked, as last read
  // aaaOwners offers the unit's administrators; "?" is no choice made yet.
  function aaaOwners(now, asked) {
    var sel = af("own");
    sel.textContent = "";
    var add = function (v, t) { var o = el("option", "", t); o.value = v; sel.appendChild(o); };
    if (!asked) add("?", "choose one, or nobody");
    add("", "nobody");
    users.filter(function (u) { return u.role === "admin" || u.name === now; }).forEach(function (u) { add(u.name, u.name); });
    if (now && !users.some(function (u) { return u.name === now; })) add(now, now);
    sel.value = asked ? now : "?";
  }
  if (ldapBox) af("ldap_kind").addEventListener("change", function () { ldapPreset(); aaaShape(); });
  if (ldapBox) af("ldap_keys").addEventListener("change", aaaShape);
  if (aaaForm) af("transport").addEventListener("change", aaaShape);
  if (aaaForm) af("rights_on").addEventListener("change", aaaShape);
  var aaaTLS = null; // as last shown
  function aaaTLSState(t) {
    aaaTLS = t;
    if (af("mode").value === "ldap") {
      document.getElementById("aaa-tls-state").textContent = "CA: " + (t.cas.length ? t.cas.join("; ") : "none") + ".";
      return;
    }
    document.getElementById("aaa-tls-state").textContent =
      "CA: " + (t.cas.length ? t.cas.join("; ") : "none") + ". The unit's certificate: " +
      (t.cert ? t.cert + " (" + t.names.join(", ") + "), until " + t.expires : "none") +
      (t.pending ? "; a new key's request waits for its certificate" : "") +
      (t.key_lost ? "; its private key cannot be read on this unit: upload it again, or make a new request" : "") + ".";
  }
  if (aaaForm) document.getElementById("aaa-request").addEventListener("click", async function () {
    if (!confirm("Make a new key and certificate request? The certificate in use keeps working until the new one is given.")) return;
    var r = await call("POST", "/api/aaa/request");
    if (r.error) { document.getElementById("aaa-cert-state").textContent = r.error; return; }
    var ta = document.getElementById("aaa-csr");
    ta.value = r.data.csr;
    ta.hidden = false;
    ta.select();
    document.getElementById("aaa-cert-state").textContent = "Have this request signed, then paste the certificate below. Until then the certificate in use (if any) stays.";
    aaaTLSState(r.data.tls);
  });
  if (aaaForm) document.getElementById("aaa-cert-save").addEventListener("click", async function () {
    var body = { cert: af("cert").value };
    if (af("key").value.trim()) body.key = af("key").value;
    var r = await call("PUT", "/api/aaa/cert", body);
    af("key").value = "";
    document.getElementById("aaa-cert-state").textContent = r.error ? r.error :
      "Saved." + (r.data.warnings.length ? " Note: " + r.data.warnings.join("; ") + "." : "");
    if (!r.error) { af("cert").value = ""; aaaTLSState(r.data.tls); document.getElementById("aaa-csr").hidden = true; }
  });
  if (aaaForm) document.getElementById("aaa-ca-save").addEventListener("click", async function () {
    var r = await call("PUT", "/api/aaa/ca", { ca: af("ca").value });
    document.getElementById("aaa-cert-state").textContent = r.error ? r.error : "CA saved.";
    if (!r.error) { af("ca").value = ""; aaaTLSState(r.data); }
  });
  async function loadAAA(saved) {
    var r = await call("GET", "/api/aaa");
    if (r.error) return;
    af("mode").value = r.data.mode;
    af("servers").value = r.data.servers.join(", ");
    SLCUI.refresh(aaaForm);
    af("secret").value = "";
    af("secret").placeholder = r.data.secret_set ? "set: leave empty to keep it" : "";
    document.getElementById("aaa-secret-state").textContent = r.data.secret_lost ? "(the saved one cannot be read on this unit: enter it again)" : r.data.secret_set ? "(set)" : "";
    af("timeout").value = String(r.data.timeout_s || 3);
    af("transport").value = r.data.transport || "";
    af("server_name").value = r.data.server_name || "";
    af("ma_optional").checked = !!r.data.ma_optional;
    var g = r.data.rights;
    givesRights = !!g;
    if (g) {
      af("rights_on").checked = g.on;
      af("rights_admin").checked = g.admin;
      af("rights_level").value = g.level;
      af("rights_ports").value = g.ports;
      af("rights_except").value = g.except.join(", ");
    }
    var d = r.data.ldap;
    if (d && ldapBox) {
      af("ldap_kind").value = d.kind || "ad";
      af("ldap_encryption").value = d.encryption;
      af("ldap_account").value = d.account;
      af("ldap_password").value = "";
      af("ldap_password").placeholder = d.password_set ? "set: leave empty to keep it" : "";
      document.getElementById("ldap-password-state").textContent = r.data.mode === "ldap" && r.data.secret_lost ? "(the saved one cannot be read on this unit: enter it again)" : d.password_set ? "(set; to be entered again with another server, name, CA or account)" : "";
      af("ldap_base").value = d.base;
      af("ldap_filter").value = d.filter;
      af("ldap_group").value = d.group;
      af("ldap_keys").checked = d.keys;
      af("ldap_key_field").value = d.key_field;
      af("ldap_keep_hours").value = String(d.keep_hours);
      if (saved) af("ca").value = "";
      aaaSaved = { mode: r.data.mode, own: r.data.own, asked: r.data.mode !== "off" || r.data.own !== "" };
      aaaOwners(aaaSaved.own, aaaSaved.asked);
      var v = document.getElementById("aaa-own-void");
      v.textContent = r.data.own_void ? r.data.own + " does not always log in with the unit's own password any more: " + r.data.own_void + ". Choose again." : "";
      v.hidden = !r.data.own_void;
    }
    document.getElementById("aaa-rights-word").hidden = !givesRights;
    aaaTLSState(r.data.tls);
    aaaShape();
    document.getElementById("aaa-state").textContent = ((saved ? "Saved: logins from now on." : "") + L.aaaWarnText(r.data)).trim();
  }
  if (aaaForm) aaaForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var st = document.getElementById("aaa-state");
    var b = aaaBody();
    if (b.ma_optional && !confirm("Believe RADIUS answers without a Message-Authenticator? Anyone on the network path could then forge a yes (Blast-RADIUS). Only for a server that cannot sign them.")) return;
    if (b.mode === "ldap" && !b.own) { st.textContent = "Choose who always logs in with the unit's own password: one administrator, or nobody."; return; }
    var r = await call("PUT", "/api/aaa", b);
    if (r.untested) {
      if (!confirm(r.error + "\n\nSave all the same?")) { st.textContent = "Not saved: test it first."; return; }
      b.untested = true;
      r = await call("PUT", "/api/aaa", b);
    }
    st.textContent = r.error ? r.error : "Saved: logins from now on." + L.aaaWarnText(r.data);
    if (!r.error) { await loadAAA(true); st.textContent = "Saved: logins from now on." + L.aaaWarnText(r.data); loadLDAP(); }
  });
  if (aaaForm) document.getElementById("aaa-test").addEventListener("click", async function () {
    var st = document.getElementById("aaa-test-state");
    st.textContent = "Asking...";
    var steps = document.getElementById("ldap-steps");
    if (steps) steps.textContent = "";
    var r = await call("POST", "/api/aaa/test", { user: af("test_user").value, password: af("test_password").value, config: aaaBody() });
    af("test_password").value = "";
    if (r.error) { st.textContent = r.error; return; }
    st.textContent = L.aaaTestText(r.data);
    if (steps) L.ldapSteps(r.data).forEach(function (t) { steps.appendChild(el("li", "", t)); });
  });

  // The login notice: one text for the unit, shown wherever someone logs in.
  var noticeText = document.getElementById("notice-text");
  var noticeState = document.getElementById("notice-state");
  async function loadNotice() {
    noticeState.textContent = "";
    var r = await call("GET", "/api/notice");
    if (!r.error) noticeText.value = r.data.text;
  }
  document.getElementById("notice-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    noticeState.textContent = "";
    var r = await call("PUT", "/api/notice", { text: noticeText.value });
    if (r.error) { show("users-error", r.error); return; }
    noticeText.value = r.data.text;
    noticeState.textContent = "Saved.";
  });

  document.getElementById("user-cancel").addEventListener("click", closeForm);
  document.getElementById("user-add").addEventListener("click", function () { openForm(null); });
  document.getElementById("users-open").addEventListener("click", function () {
    document.getElementById("panel").hidden = true;
    var setup = document.getElementById("setup");
    if (setup) setup.hidden = true;
    panel.hidden = false;
    closeForm();
    load();
    loadSSH();
    loadNotice();
    if (aaaForm) loadAAA();
    if (policyForm) loadPolicy();
  });
  function closePanel() { panel.hidden = true; }
  document.getElementById("users-close").addEventListener("click", closePanel);
  panel.addEventListener("keydown", function (ev) { if (ev.key === "Escape") closePanel(); });
})();

// The Settings panel (administrators): its tabs, each with its own
// code below. A tab's code registers its loader in SLCSettings.loaders; opening the panel
// (or choosing a tab for the first time since it was opened) calls the loader of the tab.
var SLCSettings = (function () {
  var panel = document.getElementById("setup");
  if (!panel) return null;
  var tabs = panel.querySelector("[data-tabs]");
  var loaders = {};
  var loaded = {};
  function enter(name, arg) {
    if (loaded[name]) return;
    loaded[name] = true;
    if (loaders[name]) loaders[name](arg);
  }
  // open shows the panel at a tab; arg goes to the tab's loader (Systems: the system to show).
  function open(name, arg) {
    // The tab asked for may not be on the page (the unit does not offer it): the first there is.
    var here = Array.prototype.filter.call(tabs.querySelectorAll("[data-tab]"), function (b) { return b.closest("[data-tabs]") === tabs; })
      .map(function (b) { return b.dataset.tab; });
    if (here.indexOf(name) < 0) name = here[0];
    if (!name) return;
    ["panel", "users", "logs", "activity"].forEach(function (id) { var e = document.getElementById(id); if (e) e.hidden = true; });
    loaded = {};
    panel.hidden = false;
    tabs.showTab(name);
    enter(name, arg);
  }
  function close() { panel.hidden = true; }
  // Only this panel's own tab buttons: the inner tabs (General, eth0, TLS...) are not its.
  Array.prototype.filter.call(tabs.querySelectorAll("[data-tab]"), function (b) { return b.closest("[data-tabs]") === tabs; })
    .forEach(function (b) { b.addEventListener("click", function () { enter(b.dataset.tab); }); });
  document.getElementById("settings-open").addEventListener("click", function () { open("network"); });
  document.getElementById("setup-close").addEventListener("click", close);
  panel.addEventListener("keydown", function (ev) { if (ev.key === "Escape") close(); });
  // also adds a loader to a tab that has one: its parts have code of their own.
  function also(name, f) {
    var before = loaders[name];
    loaders[name] = function (arg) { if (before) before(arg); f(arg); };
  }
  return { open: open, close: close, loaders: loaders, also: also };
})();

// The Network tab of Settings and the trial banner (administrators only).
(function () {
  var panel = document.getElementById("network");
  if (!panel) return;
  var L = SLC;
  var form = document.getElementById("net-form");
  var banner = document.getElementById("trial");
  var trialID = "";

  function field(n) { return form.elements.namedItem(n); }
  function show(id, text) {
    var e = document.getElementById(id);
    e.hidden = !text;
    e.textContent = text || "";
  }
  async function call(method, path, body) {
    var opts = { method: method, credentials: "same-origin", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp;
    try { resp = await fetch(path, opts); } catch (e) { return { error: "The unit did not answer (it may be changing its address)." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    var data = null;
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ")."), more: data };
    return { data: data };
  }
  var dhcpFields = ["eth0_dhcp_from", "eth0_dhcp_to", "eth1_dhcp_from", "eth1_dhcp_to"];
  var raFields = ["eth0_accept_ra", "eth1_accept_ra"]; // tick boxes
  // A unit whose DHCP server is for eth1 only (the SLC) has no fields for one on eth0.
  if (SLCUI.offered("dhcp-server-eth1")) document.querySelectorAll('.dhcpsrv[data-for="eth0"]').forEach(function (e) { e.remove(); });
  function syncModes() {
    ["eth0", "eth1"].forEach(function (s) {
      form.querySelector('.fixed6[data-for="' + s + '"]').hidden = field(s + "_v6").value !== "static";
      // "both" (DHCP and a fixed address) shows the address too, no gateway; the DHCP server's
      // fields (where offered) only for a fixed address alone.
      var ra = field(s + "_accept_ra");
      if (ra) ra.closest("[data-needs]").hidden = ["", "auto"].indexOf(field(s + "_v6").value) < 0;
      var mode = field(s + "_mode").value;
      form.querySelector('.fixed[data-for="' + s + '"]').hidden = mode !== "static" && mode !== "both";
      var gw = field(s + "_gateway");
      if (gw) gw.parentNode.hidden = mode === "both";
      var srv = form.querySelector('.dhcpsrv[data-for="' + s + '"]');
      if (srv) srv.hidden = mode !== "static";
    });
  }
  ["eth0_mode", "eth1_mode", "eth0_v6", "eth1_v6"].forEach(function (n) { field(n).addEventListener("change", syncModes); });

  async function load() {
    var r = await call("GET", "/api/network");
    if (r.error) { show("net-error", r.error); return null; }
    return r.data;
  }

  // netTabFor shows the tab an error is about (Routes, eth0, eth1, DNS and time; else General).
  function netTabFor(text) {
    var t = form.querySelector("[data-tabs]");
    if (!t || !t.showTab) return;
    var m = /^the route |static routes$/.test(text) ? [0, "routes"] : /\b(eth0|eth1)\b/.exec(text) || (/DNS|name server|NTP|time server/i.test(text) ? [0, "dns"] : null);
    t.showTab(m ? m[1] : "general");
  }

  // Tabs of this form that only some units have come from their own scripts (neighbours.js),
  // which add {fill(settings in force), read(what is sent)} here; read may give an error's text.
  var parts = [], inForce = null;
  SLCSettings.netPart = function (p) { parts.push(p); if (inForce) p.fill(inForce); };

  // The Routes tab: a row for each static route (network, gateway, socket), up to 16.
  var routeList = document.getElementById("routes-list"), routeAdd = document.getElementById("routes-add");
  function routeRow(r) {
    var e = document.createElement("div"), del = document.createElement("button");
    e.className = "lrow";
    [["to", "Network", "198.51.100.0/24"], ["via", "Gateway", "192.0.2.254"]].forEach(function (c) {
      var i = document.createElement("input");
      i.dataset.col = c[0];
      i.setAttribute("aria-label", c[1]);
      i.placeholder = c[2];
      i.spellcheck = false;
      i.value = r[c[0]];
      e.appendChild(i);
    });
    var dev = document.createElement("select");
    dev.dataset.col = "dev";
    dev.setAttribute("aria-label", "Socket");
    ["eth0", "eth1"].forEach(function (s) {
      var o = document.createElement("option");
      o.value = o.textContent = s;
      dev.appendChild(o);
    });
    dev.value = r.dev;
    e.appendChild(dev);
    del.type = "button";
    del.className = "plain";
    del.textContent = "−";
    del.title = "Remove";
    del.addEventListener("click", function () { e.remove(); routeAdd.disabled = false; });
    e.appendChild(del);
    routeList.appendChild(e);
    routeAdd.disabled = routeList.childElementCount >= 16;
    return e;
  }
  routeAdd.addEventListener("click", function () { routeRow({ to: "", via: "", dev: "eth0" }).querySelector("input").focus(); });
  SLCSettings.netPart({
    fill: function (c) {
      routeList.textContent = "";
      routeAdd.disabled = false;
      (c.routes || []).forEach(routeRow);
    },
    read: function (body) {
      var made = L.routesBody(Array.prototype.map.call(routeList.querySelectorAll(".lrow"), function (e) {
        var v = function (c) { return e.querySelector("[data-col=" + c + "]").value; };
        return { to: v("to"), via: v("via"), dev: v("dev") };
      }));
      body.routes = made.routes;
      return made.error;
    },
  });
  if (SLCUI.offered("neighbours") || SLCUI.offered("neighbours-send")) {
    var extra = document.createElement("script");
    extra.src = "/static/neighbours.js?v=" + document.body.dataset.assets;
    document.head.appendChild(extra);
  }

  // The two sockets used as one, where offered: the choice, what it means before it is made, eth1's
  // tab greyed, and how each cable does.
  var joinedNow = document.getElementById("joined-now"), oneSocket = false, routerNew = null;
  function joinedChoice() {
    var to = field("joined").value;
    document.getElementById("joined-before").hidden = !to;
    form.querySelectorAll("[data-joined]").forEach(function (e) { e.hidden = e.dataset.joined !== to; });
    document.getElementById("eth1-joined").hidden = !to;
    form.querySelectorAll('[data-pane="eth1"] input, [data-pane="eth1"] select').forEach(function (e) { e.disabled = !!to; });
  }
  function joinedShow(d) {
    if (!joinedNow || !d.joining) return;
    joinedNow.textContent = "";
    L.joinedLines(d.joining).forEach(function (t) {
      var li = document.createElement("li");
      li.textContent = t;
      joinedNow.appendChild(li);
    });
    var by = (d.addresses.eth1 || []).some(function (a) { return a.split("/")[0] === location.hostname.replace(/^\[|\]$/g, ""); });
    var at = (d.addresses.eth0 || [])[0];
    routerNew = d.joining.router || null;
    document.getElementById("router-learn").hidden = !routerNew;
    show("joined-by-eth1", by ? "You are connected by eth1. In the bond, its address goes away: go on " + (at ? "at https://" + at.split("/")[0].replace(/^(.*:.*)$/, "[$1]") + "/ ." : "at eth0's address.") : "");
  }
  if (joinedNow) {
    // Another device at the gateway's address: only a person can say that it is the router now.
    document.getElementById("router-learn").addEventListener("click", async function () {
      var d = routerNew;
      if (!d || !confirm(d.question + " Learn it as the router?")) return;
      show("net-error", "");
      var r = await call("POST", "/api/network/router", { ip: d.ip, mac: d.mac, by: d.by });
      if (r.error) show("net-error", r.error); else show("net-note", "Asked for: within half a minute the unit looks whether it still answers there, and learns it.");
    });
    field("joined").addEventListener("change", joinedChoice);
    SLCSettings.netPart({
      fill: function (c) { field("joined").value = c.joined || ""; joinedChoice(); },
      read: function (body) { body.joined = field("joined").value; },
    });
  }

  var trialMin = 2; // minutes a change waits to be confirmed, as of the last time the tab loaded
  async function loadNet() {
    show("net-error", ""); show("net-note", "");
    var d = await load();
    if (!d) return;
    // A change waits for its confirmation for the time in the confirmed settings (none: 2 minutes).
    trialMin = (d.good && d.good.rollback_minutes) || 2;
    document.getElementById("net-rollback").textContent = String(trialMin);
    // An undone change is not what runs: the form shows the good settings, or with none the
    // unit's defaults, which the server gives as wanted then (each make has its own).
    var running = d.undone ? (d.good || d.wanted) : d.wanted;
    if (d.undone) show("net-note", "The last change was not confirmed in time and was undone. These are the settings in use.");
    var f = L.netForm(running);
    dhcpFields.forEach(function (k) { if (field(k)) field(k).value = ""; });
    Object.keys(f).forEach(function (k) { if (field(k)) field(k)[raFields.indexOf(k) < 0 ? "value" : "checked"] = f[k]; });
    SLCUI.refresh(form);
    if (form.querySelector("[data-tabs]").showTab) form.querySelector("[data-tabs]").showTab("general");
    inForce = running;
    parts.forEach(function (p) { p.fill(running); });
    ["eth0", "eth1"].forEach(function (s) {
      var a = d.addresses[s] || [];
      document.getElementById("net-now-" + s).textContent = "Address now: " + (a.join(", ") || "none");
    });
    joinedShow(d);
    syncModes();
    field("hostname").focus();
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var read = function (k) { return field(k)[raFields.indexOf(k) < 0 ? "value" : "checked"]; };
    var made = L.netBody(L.netRead(read, dhcpFields.concat(raFields).filter(function (k) { return field(k); })));
    if (made.error) { show("net-error", made.error); netTabFor(made.tab || made.error); return; }
    show("net-error", "");
    var wrong = parts.map(function (p) { return p.read(made.body); }).filter(Boolean)[0];
    if (wrong) { show("net-error", wrong); netTabFor(wrong); return; }
    var r = await call("PUT", "/api/network", made.body);
    if (r.error) { show("net-error", r.error); netTabFor(r.error); return; }
    var note = r.data.note ? r.data.note.charAt(0).toUpperCase() + r.data.note.slice(1) + ". " : ""; // a route to a network the unit is on
    if (r.data.kept) { show("net-note", "Saved. " + note); return; } // nothing of it can cut anyone off
    var next = L.whereNext(made.body, location.hostname);
    var mins = r.data.trial_minutes || trialMin; // (longer for joining the sockets)
    show("net-note", note + (next ?
      "Applying. Within " + mins + " minutes open https://" + next + "/ , log in, and press Confirm in the yellow bar; otherwise the unit goes back to its old settings." :
      "Applying. Press Confirm, here or in the yellow bar, within " + mins + " minutes to keep it; otherwise the unit goes back to its old settings."));
    trialSeen = false;
    if (!next) {
      noteConfirm = document.createElement("button");
      noteConfirm.type = "button";
      noteConfirm.textContent = "Confirm";
      noteConfirm.addEventListener("click", confirmTrial);
      document.getElementById("net-note").appendChild(document.createTextNode(" "));
      document.getElementById("net-note").appendChild(noteConfirm);
    }
    if (next) {
      var a = document.createElement("a");
      a.href = location.protocol + "//" + next + "/"; // the unit itself, at its new address
      a.textContent = " Open https://" + next + "/";
      document.getElementById("net-note").appendChild(a);
    }
    setTimeout(poll, 3000);
  });

  // The Confirm button beside the note of a change just applied; it goes with the trial.
  var noteConfirm = null, trialSeen = false;
  function noteDone(text) {
    if (!noteConfirm) return;
    noteConfirm = null;
    show("net-note", text);
  }
  async function poll() {
    var r = await call("GET", "/api/network");
    if (!r.error) joinedShow(r.data);
    if (!r.error && r.data.trial) trialSeen = true;
    else if (!r.error && trialSeen) noteDone(r.data.undone ? "The change was not confirmed in time and was undone." : "");
    if (r.error || !r.data.trial) { banner.hidden = true; trialID = ""; oneSocket = false; return; }
    if (oneSocket) return; // its question stands in the bar
    trialID = r.data.trial.id;
    banner.hidden = false;
    document.getElementById("trial-text").textContent = "A network change is applied: it is rolled back in " +
      L.clock(r.data.trial.seconds_left) + " unless confirmed." + (r.data.joining && r.data.wanted.joined ? " " + L.joinedLines(r.data.joining).join(". ").replace(/\.*$/, ".") : "");
  }
  async function confirmTrial() {
    if (!trialID) await poll();
    if (!trialID) return;
    var said = function (text) {
      document.getElementById("trial-text").textContent = text;
      if (noteConfirm) noteConfirm.parentNode.firstChild.textContent = text + " ";
    };
    var body = { id: trialID };
    if (oneSocket) body.one_socket = true;
    var r = await call("POST", "/api/network/confirm", body);
    // Joined sockets, and one has not answered: the second press is the second yes.
    if (r.more && r.more.one_socket) {
      oneSocket = true;
      said(r.error + " Press Confirm again to keep it all the same.");
      setTimeout(function () { oneSocket = false; }, 20000);
      return;
    }
    oneSocket = false;
    if (r.error) { said(r.error); return; }
    document.getElementById("trial-text").textContent = "Confirmed.";
    noteDone("Confirmed: the settings are kept.");
    setTimeout(poll, 3000);
  }
  document.getElementById("trial-confirm").addEventListener("click", confirmTrial);
  SLCSettings.loaders.network = loadNet;
  document.getElementById("trial-show").addEventListener("click", function () { SLCSettings.open("network"); });
  document.getElementById("net-cancel").addEventListener("click", SLCSettings.close);
  poll();
  setInterval(poll, 5000);
})();

// The Mothership tab of Settings (administrators), filled from /api/mothership and
// /api/mothership/policy. Not enrolled, it has the join form, and the two settings worth
// making before a join; enrolled, Leave, the "over the Internet" box, which is saved at once,
// and all that mothership may do, with one Save.
(function () {
  var panel = document.getElementById("mothership");
  if (!panel || !SLCSettings) return;
  var L = SLC;
  function show(id, text) {
    var e = document.getElementById(id);
    e.hidden = !text;
    e.textContent = text || "";
  }
  async function call(method, path, body) {
    var opts = { method: method, credentials: "same-origin", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp, data = null;
    try { resp = await fetch(path, opts); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data };
  }
  function when(t) { return t ? new Date(t).toLocaleString() : ""; }
  function row(dl, k, v) {
    var dt = document.createElement("dt"), dd = document.createElement("dd");
    dt.textContent = k; dd.textContent = v;
    dl.appendChild(dt); dl.appendChild(dd);
  }
  var joinBox = document.getElementById("mship-join"), joinedBox = document.getElementById("mship-joined");
  var mshipBusy = false;
  // policy is the last answer of /api/mothership/policy; internet the unit's setting, as the
  // last /api/mothership gave it: which defaults are in force.
  var policy = null, internet = false;
  function policyNote() {
    document.getElementById("mship-pol-note").textContent = policy ? L.mshipPolicyNote(policy, internet) : "";
  }
  function policyShow(d) {
    policy = d;
    var f = L.mshipPolicyForm(d.set);
    Object.keys(f).forEach(function (id) { document.getElementById(id).value = f[id]; });
    // The defined systems' setting, from its own file (only where the unit offers systems).
    var sys = document.getElementById("mship-sys");
    if (sys) sys.value = d.systems || "";
    if (sys && d.systems_error) show("mship-error", "The defined systems' setting cannot be read (" + d.systems_error + "): none is allowed until it is saved again.");
    drawMay();
    if (d.switches_error) show("mship-error", "A switch for mothership cannot be read (" + d.switches_error + "): it is off until it is set again.");
    policyNote();
    usersShow();
  }
  // Whether people from mothership may log in here. To turn it on, the fingerprint shown goes along:
  // the unit keeps the certificate that has it, and no other.
  var mshipLast = null;
  function usersShow(changed) {
    var u = policy && policy.users, level = document.getElementById("mship-users-level");
    document.getElementById("mship-users").hidden = !u || !joined;
    if (!u) return;
    if (!changed) { level.value = u.state.level; document.getElementById("mship-users-same").checked = false; }
    document.getElementById("mship-users-full").hidden = level.value !== "administrators";
    document.getElementById("mship-users-ask").hidden = level.value === "off" || u.state.level !== "off" || !u.ca;
    document.getElementById("mship-users-ca").textContent = u.ca || "";
    var box = document.getElementById("mship-users-state");
    box.textContent = "";
    L.mshipUsers(policy, mshipLast, when).forEach(function (t) {
      var p = document.createElement("p");
      p.textContent = t;
      box.appendChild(p);
    });
  }
  document.getElementById("mship-users-level").addEventListener("change", function () { usersShow(true); });
  document.getElementById("mship-users-save").addEventListener("click", async function () {
    show("mship-error", ""); show("mship-note", "");
    var body = { level: document.getElementById("mship-users-level").value }, u = policy.users;
    if (body.level !== "off" && u.state.level === "off") {
      if (!u.ca) { show("mship-error", "This unit has not joined a mothership."); return; }
      if (!document.getElementById("mship-users-same").checked) { show("mship-error", "Compare the fingerprint of the CA with the one that mothership shows first, and tick the box."); return; }
      body.fingerprint = u.ca;
    }
    var r = await call("PUT", "/api/mothership/users", body);
    if (r.error) { show("mship-error", r.error); return; }
    policyShow(r.data);
    show("mship-note", body.level === "off" ? "Saved: people from mothership cannot log in any more; their sessions end within seconds." :
      "Saved. On mothership, an administrator accepts this unit's key on the Users page.");
  });
  // What needs both the policy and the switch for the mothership joined is one control here: on
  // only when both are, and then why not is said. was: the controls as they were filled.
  var mayBox = document.getElementById("mship-may"), restart = document.getElementById("mship-restart"),
    take = document.getElementById("mship-take"), usb = document.getElementById("mship-usb"); // (usb: absent without USB consoles)
  var was = {}, joined = false;
  function drawMay() {
    var sw = policy.switches || {}, e = policy.effective || {};
    var r = L.mshipBoth(e.admin === "on", !!sw.restart, "restart"), u = L.mshipBoth(e.updates === "on", (policy["take-updates"] || "off") !== "off", "updates");
    restart.checked = r.on;
    show("mship-restart-why", r.why);
    take.value = u.on ? policy["take-updates"] : "off";
    show("mship-take-why", u.why);
    if (usb) usb.checked = !!sw.usb;
    was = { restart: restart.checked, take: take.value, usb: !!usb && usb.checked };
  }
  function drawJoined() {
    document.getElementById("mship-switches").hidden = !joined;
    document.getElementById("mship-may-title").textContent = joined ? "What mothership may do on this unit" : "Before you join: what mothership may do";
    mayBox.open = joined;
    if (policy) usersShow(true);
  }
  async function loadPolicy() {
    var r = await call("GET", "/api/mothership/policy");
    if (r.error) { show("mship-error", r.error); return; }
    policyShow(r.data);
  }
  // One Save. What is turned off goes first by its switch and then in the policy, what is
  // turned on first in the policy and then by its switch: never more than was asked for, wherever it stops.
  async function saveMay() {
    show("mship-error", ""); show("mship-note", "");
    var now = { restart: restart.checked, take: take.value, usb: !!usb && usb.checked };
    if (joined && now.take !== "off" && was.take === "off" && !confirm("Whoever controls mothership can then replace all software on this unit, and so gets everything on it: passwords, keys and all ports. Turn it on?")) { take.value = was.take; return; }
    var body = L.mshipPolicyRead(function (id) { return document.getElementById(id).value; }, policy, joined ? was : now, now);
    var sys = document.getElementById("mship-sys");
    var before = [], after = [];
    function sw(name, changed, on, value) { if (joined && changed) (on ? after : before).push(["PUT", "/api/mothership/" + name, value]); }
    sw("restart", now.restart !== was.restart, now.restart, { on: now.restart });
    sw("take-updates", now.take !== was.take, now.take !== "off", { value: now.take });
    sw("usb", now.usb !== was.usb, now.usb, { on: now.usb });
    var steps = before.concat([["PUT", "/api/mothership/policy", body]]);
    if (sys && sys.value !== (policy.systems || "")) steps.push(["PUT", "/api/mothership/systems", { systems: sys.value }]);
    steps = steps.concat(after);
    var last = null;
    for (var i = 0; i < steps.length; i++) {
      var r = await call.apply(null, steps[i]);
      if (r.error) {
        if (last || i) await loadPolicy(); // what was saved before it holds
        show("mship-error", (i ? "Not all of it was saved: " : "") + r.error);
        return;
      }
      last = r.data;
    }
    policyShow(last);
    show("mship-note", joined ? "Saved: mothership is told within 10 seconds on the open link. The link and the terminals through it go on; a terminal that is no longer allowed ends." : "Saved.");
  }
  document.getElementById("mship-pol-save").addEventListener("click", function () { if (policy) saveMay(); });
  async function showMothership() {
    var state = document.getElementById("mship-state"), dl = document.getElementById("mship-detail"),
      ul = document.getElementById("mship-links");
    dl.textContent = ""; ul.textContent = ""; dl.hidden = true;
    var r = await call("GET", "/api/mothership");
    internet = !r.error && !!r.data.internet;
    policyNote();
    if (r.error) { state.textContent = r.error; joinBox.hidden = joinedBox.hidden = true; return; }
    var d = mshipLast = r.data;
    state.textContent = L.mshipState(d);
    joined = !!(d.configured || d.enrolled);
    joinBox.hidden = joined;
    joinedBox.hidden = !joined;
    drawJoined();
    var box = document.getElementById("mship-internet-on");
    box.checked = !!d.internet;
    box.parentNode.hidden = !d.configured; // the setting is shown once con-uplink tells it
    if (!d.configured) return;
    dl.hidden = false;
    row(dl, "CA fingerprint", d.ca_fingerprint);
    row(dl, "Certificate expires", when(d.cert_expires));
    row(dl, "Database", L.mshipDB(d));
    row(dl, "Tag database", L.mshipTags(d));
    (d.links || []).forEach(function (l) {
      var li = document.createElement("li");
      li.textContent = L.mshipLink(l, d.internet, when);
      ul.appendChild(li);
    });
  }
  // mshipDo sends a join, a leave or the setting, and shows con-uplink's message; the tab
  // is filled again a few seconds later, once console-sync has started or stopped the link.
  async function mshipDo(path, body) {
    if (mshipBusy) return;
    mshipBusy = true;
    show("mship-error", ""); show("mship-note", path === "/api/mothership/join" ? "Joining (up to a minute)..." : "");
    var r = await call("POST", path, body);
    mshipBusy = false;
    if (r.error) { show("mship-note", ""); show("mship-error", r.error); showMothership(); return false; }
    show("mship-note", r.data.message);
    showMothership();
    setTimeout(showMothership, 5000);
    return true;
  }
  async function mshipJoin() {
    var made = L.mshipJoin(function (id) {
      if (id === "mship-usb") {
        var usb = Array.from(document.querySelectorAll("#mship-join [name=mship-usb]"));
        return usb.length ? usb.filter(function (b) { return b.checked; }).map(function (b) { return b.value; })[0] || "" : undefined;
      }
      var e = document.getElementById(id);
      return e.type === "checkbox" ? e.checked : e.value;
    });
    if (made.error) { show("mship-error", made.error); return; }
    if (await mshipDo("/api/mothership/join", made.body)) document.getElementById("mship-code").value = "";
  }
  joinBox.addEventListener("submit", function (ev) { ev.preventDefault(); mshipJoin(); });
  document.getElementById("mship-leave").addEventListener("click", function () {
    if (!confirm("Leave mothership? This unit forgets its address, its CA, and this unit's key and certificate; the link ends. Joining again needs a new join code from mothership.")) return;
    mshipDo("/api/mothership/leave");
  });
  document.getElementById("mship-internet-on").addEventListener("change", function (ev) {
    mshipDo("/api/mothership/internet", { on: ev.target.checked });
  });
  SLCSettings.loaders.mothership = function () { show("mship-error", ""); show("mship-note", ""); showMothership(); loadPolicy(); };
})();

// The activity record (administrators only).
(function () {
  var panel = document.getElementById("activity");
  if (!panel) return;
  var pre = document.getElementById("activity-text");
  var q = document.getElementById("activity-q");
  async function load() {
    var path = "/api/audit" + (q.value.trim() ? "?q=" + encodeURIComponent(q.value.trim()) : "");
    var resp;
    try { resp = await fetch(path, { credentials: "same-origin", cache: "no-store" }); } catch (e) { pre.textContent = "The unit did not answer."; return; }
    if (resp.status === 401) { location.href = "/login"; return; }
    pre.textContent = resp.ok ? ((await resp.text()) || "Nothing recorded" + (q.value ? " that matches." : " yet.")) : "Refused (" + resp.status + ").";
    pre.scrollTop = pre.scrollHeight;
  }
  document.getElementById("activity-open").addEventListener("click", function () {
    ["panel", "users", "setup", "logs"].forEach(function (id) { var e = document.getElementById(id); if (e) e.hidden = true; });
    panel.hidden = false;
    load();
    q.focus();
  });
  q.addEventListener("keydown", function (ev) { if (ev.key === "Enter") load(); });
  document.getElementById("activity-close").addEventListener("click", function () { panel.hidden = true; });
  panel.addEventListener("keydown", function (ev) { if (ev.key === "Escape") panel.hidden = true; });
})();

// The status line in the header (everyone): bank, uptime, temperature, memory, log card.
(function () {
  var el = document.getElementById("status");
  if (!el) return;
  // A start that is not good (boot-confirm): what is missing, and that the unit restarts by itself, which an
  // administrator can hold.
  var start = document.getElementById("start");
  var text = document.getElementById("start-text");
  var hold = document.getElementById("start-hold");
  if (hold) hold.addEventListener("click", async function () {
    hold.disabled = true;
    var error = "The unit did not answer.";
    try {
      var resp = await fetch("/api/power/hold", { method: "POST", credentials: "same-origin" });
      var data = resp.ok ? null : await resp.json();
      error = resp.ok ? "" : (data && data.error) || "Refused (" + resp.status + ").";
    } catch (e) { }
    if (error) alert("The restart is not held: " + error);
    setTimeout(function () { hold.disabled = false; poll(); }, 12000); // (boot-confirm looks every 10 s)
  });
  // The safe shutdown at a low battery, for everyone; an administrator can go and stop it.
  var down = document.getElementById("shutdown"), downText = document.getElementById("shutdown-text"), toUPS = document.getElementById("shutdown-ups");
  if (toUPS) toUPS.addEventListener("click", function () { SLCSettings.open("ups"); });
  var next = null;
  async function poll() {
    var data = null;
    clearTimeout(next);
    try {
      var resp = await fetch("/api/status", { credentials: "same-origin" });
      if (resp.ok) data = await resp.json();
    } catch (e) { }
    clearTimeout(next);
    next = setTimeout(poll, SLC.statusEvery(data));
    if (!data) { el.textContent = el.title = ""; return; }
    if (down) {
      downText.textContent = SLC.shutdownText(data);
      down.hidden = !downText.textContent;
    }
    if (start) {
      text.textContent = SLC.startText(data);
      start.hidden = !text.textContent;
      if (hold) hold.hidden = !SLC.startHolds(data);
    }
    var parts = SLC.statusParts(data, SLCUI.offered);
    el.textContent = parts.join(" · ");
    el.title = parts.join("\n");
  }
  poll();
})();

// The Backup tab of Settings (administrators): download a backup, restore one.
(function () {
  var panel = document.getElementById("backup");
  if (!panel) return;
  var file = document.getElementById("backup-file");
  var go = document.getElementById("backup-restore");
  var note = document.getElementById("backup-note");
  var err = document.getElementById("backup-error");
  function say(box, text) { box.textContent = text; box.hidden = !text; }
  // What is restored only if chosen: off for each file anew.
  var picks = ["systems", "usb"].map(function (k) { return document.getElementById("backup-" + k); })
    .reduce(function (all, set) { return set ? all.concat(Array.from(set.querySelectorAll("input"))) : all; }, []);
  document.getElementById("backup-choices-text").hidden = !picks.length;
  function clear() { picks.forEach(function (p) { p.checked = false; }); }
  file.addEventListener("change", function () { go.disabled = !file.files.length; clear(); say(err, ""); say(note, ""); });
  go.addEventListener("click", async function () {
    if (!file.files.length) return;
    if (!confirm("Replace the users, port and network settings, login notice and certificate with the ones in " + file.files[0].name + "?")) return;
    go.disabled = true;
    say(err, ""); say(note, "Restoring...");
    var resp, data = null;
    try {
      var chosen = picks.filter(function (p) { return p.checked; }).map(function (p) { return p.getAttribute("name") + "=1"; }).join("&");
      resp = await fetch("/api/settings/restore" + (chosen && "?" + chosen), { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/gzip" }, body: file.files[0] });
      try { data = await resp.json(); } catch (e) { }
    } catch (e) { say(note, ""); say(err, "The unit did not answer."); go.disabled = false; return; }
    if (!resp.ok) { say(note, ""); say(err, (data && data.error) || ("Refused (" + resp.status + ").")); go.disabled = false; return; }
    say(note, "Restored. The service starts again; this page reloads in 10 seconds. Confirm a network change if one is shown.");
    // The page goes to the login when the service starts again: what was left out waits for the person.
    if (data && data.notes && data.notes.length) alert("Restored, but:\n\n" + data.notes.join("\n"));
    setTimeout(function () { location.reload(); }, 10000);
  });
})();

// Copies of the settings on a server (the Backup tab): the setting, saved whole, with a password
// typed; the server's host key, fetched and accepted by a person, which saves it too; the password and
// key, never shown again; a copy sent now, and how the last one went.
(function () {
  var form = document.getElementById("ob-form");
  if (!form || !SLCSettings) return;
  var L = SLC;
  var url = "/api/backup/offbox";
  var state = document.getElementById("ob-state");
  var hostKey = "";
  var fields = ["schedule", "at", "weekday", "host", "port", "user", "method", "dir", "keep"];
  var numbers = ["weekday", "port", "keep"];
  function id(x) { return document.getElementById(x); }
  function field(n) { return form.elements.namedItem(n); }
  // shape shows the time and the day only where they count; all: an error may be about them.
  function shape(all) {
    var when = field("schedule").value;
    id("ob-at").hidden = when === "off" && all !== true;
    id("ob-day").hidden = when !== "weekly" && all !== true;
  }
  field("schedule").addEventListener("change", shape);
  function say(t) { var e = id("ob-error"); e.textContent = t || ""; e.hidden = !t; if (t && /time|day|HH/.test(t)) shape(true); }
  async function call(method, path, body) {
    var opts = { method: method, credentials: "same-origin", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp, data = null;
    try { resp = await fetch(url + path, opts); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data || {} };
  }
  function when(t) { return new Date(t * 1000).toLocaleString(); }
  // status draws all but the form's fields, which may be being typed in.
  function status(v) {
    id("ob-pw-state").textContent = v.login_lost ? "(the saved password or key cannot be read on this unit: enter it again)" : v.password_set ? "(one is set)" : "(none is set)";
    id("ob-public").textContent = v.public_key || "none made";
    id("ob-key-remove").disabled = !v.public_key;
    id("ob-last").textContent = L.offboxLast(v, when);
    id("ob-run").disabled = !!v.running;
    if (v.running) setTimeout(refresh, 2000);
  }
  function fill(v) {
    fields.forEach(function (n) { field(n).value = String(v[n]); });
    hostKey = v.host_key || "";
    id("ob-hostkey").textContent = v.fingerprint || "none accepted";
    id("ob-leftout").textContent = (v.left_out || []).join("; ") + ".";
    shape();
    status(v);
  }
  async function refresh() {
    var r = await call("GET", "");
    if (!r.error) status(r.data);
  }
  async function load() {
    say(""); state.textContent = "";
    field("ob_password").value = "";
    var r = await call("GET", "");
    if (r.error) say(r.error); else fill(r.data);
  }
  // act: a request whose answer is the setting as it is now.
  async function act(method, path, body, done) {
    say(""); state.textContent = "";
    var r = await call(method, path, body);
    if (r.error) { say(r.error); return false; }
    status(r.data);
    state.textContent = done;
    return r.data;
  }
  // Another server has another host key.
  ["host", "port"].forEach(function (n) {
    field(n).addEventListener("change", function () { hostKey = ""; id("ob-hostkey").textContent = "none accepted"; });
  });
  // save keeps the whole form, with a password typed.
  async function save(done) {
    var body = { host_key: hostKey }, word = field("ob_password").value;
    fields.forEach(function (n) { body[n] = numbers.indexOf(n) >= 0 ? Number(field(n).value) : field(n).value.trim(); });
    var v = await act("PUT", "", body, done);
    if (!v) return false;
    fill(v);
    if (!word) return true;
    v = await act("PUT", "/password", { password: word }, done.replace(/\.$/, ", with the password."));
    if (v) field("ob_password").value = "";
    else say("Saved, but not the password: " + id("ob-error").textContent);
    return !!v;
  }
  form.addEventListener("submit", function (ev) { ev.preventDefault(); return save("Saved."); });
  id("ob-fetch").addEventListener("click", async function () {
    say(""); state.textContent = "Asking the server...";
    var host = field("host").value.trim(), port = field("port").value;
    var r = await call("POST", "/hostkey", { host: host, port: Number(port) });
    state.textContent = "";
    if (r.error) { say(r.error); return; }
    if (!confirm("The server shows this host key:\n\n" + r.data.host_key.split(" ")[0] + "\n" + r.data.fingerprint + "\n\nCompare it with the server's own. Accept it? What is in the form is saved with it.")) return;
    if (field("host").value.trim() !== host || field("port").value !== port) { say("The server was changed meanwhile: fetch its key again."); return; }
    hostKey = r.data.host_key;
    id("ob-hostkey").textContent = r.data.fingerprint;
    if (!await save("Accepted and saved.") && !/^Saved/.test(id("ob-error").textContent)) say("Accepted, but not saved yet: " + id("ob-error").textContent);
  });
  id("ob-pw-forget").addEventListener("click", function () { act("PUT", "/password", { password: "" }, "The password is forgotten."); });
  id("ob-key-make").addEventListener("click", function () {
    if (id("ob-public").textContent !== "none made" && !confirm("Make a new key in place of the one there? The server must then be given the new one.")) return;
    act("POST", "/key", undefined, "A key is made: put its line in the server's authorized_keys.");
  });
  id("ob-key-remove").addEventListener("click", function () { act("DELETE", "/key", undefined, "The key is removed."); });
  id("ob-run").addEventListener("click", async function () {
    say(""); state.textContent = "";
    var r = await call("POST", "/run");
    if (r.error) { say(r.error); return; }
    refresh();
  });
  SLCSettings.also("backup", load);
})();

// The Update tab of Settings (administrators): a kernel and a system image sent to the bank
// not running, one after the other, then the restart into it.
(function () {
  var form = document.getElementById("up-form");
  if (!form || !SLCSettings) return;
  var L = SLC;
  var kinds = ["kernel", "rootfs"];
  var restart = document.getElementById("up-restart");
  var write = document.getElementById("up-write");
  var note = document.getElementById("up-note");
  var drop = document.getElementById("up-mship-drop");
  var writing = false, now = null, timer = null;
  drop.addEventListener("click", async function () {
    if (!confirm("Drop the update that mothership brings?")) return;
    say("");
    var r = await call("DELETE", "/mothership");
    if (r.error) { say(r.error); refresh(); } else draw(r.data);
  });
  // The way back: into the other bank as it is, while nothing was written to it, if the unit says
  // that it can start.
  var back = document.getElementById("up-back"), backGo = document.getElementById("up-back-go"), backWhy = document.getElementById("up-back-why");
  async function askBack() {
    backGo.hidden = true;
    backWhy.textContent = "Looking whether bank " + now.target + " can start...";
    var r = await call("GET", "/back");
    var why = r.error || r.data.why;
    backWhy.textContent = why ? "No way back from here: " + why.replace(/\.$/, "") + "." : "Bank " + r.data.bank + " holds the system that was there before.";
    backGo.hidden = !!why;
  }
  backGo.addEventListener("click", function () { go("?back=1", backGo); });
  function field(n) { return form.elements.namedItem(n); }
  function say(t) { var e = document.getElementById("up-error"); e.textContent = t || ""; e.hidden = !t; }
  async function call(method, path, body) {
    var resp, data = null;
    try { resp = await fetch("/api/update" + path, { method: method, credentials: "same-origin", cache: "no-store", body: body }); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ")."), more: data };
    return { data: data || {} };
  }
  function draw(v) {
    now = v;
    document.getElementById("up-state").textContent = L.updateState(v);
    document.getElementById("up-state").title = v.version || "";
    write.textContent = "Write to bank " + v.target;
    restart.textContent = "Restart into bank " + v.target;
    backGo.textContent = "Go back: restart into bank " + v.target;
    back.hidden = !!(v.kernel || v.rootfs || writing);
    kinds.forEach(function (k) { document.getElementById("up-" + k + "-state").textContent = L.updateImage(v, k); });
    var m = L.updateFrom(v.mothership);
    document.getElementById("up-mship").hidden = !m;
    document.getElementById("up-mship-state").textContent = m ? m.text : "";
    drop.hidden = !(m && m.drop);
    var busy = writing || !!(v.last && v.last.busy);
    write.disabled = busy;
    restart.disabled = busy || !v.ready;
    backGo.disabled = busy;
    clearTimeout(timer);
    if (busy) timer = setTimeout(refresh, 2000);
    else if (v.refuse || m && !m.over) timer = setTimeout(refresh, 20000); // (a start is confirmed after a minute)
  }
  async function refresh() {
    var r = await call("GET", "");
    if (!r.error) draw(r.data);
    else if (writing) timer = setTimeout(refresh, 2000);
  }
  async function load() {
    say("");
    var r = await call("GET", "");
    if (r.error) { say(r.error); return; }
    draw(r.data);
    if (!back.hidden) askBack();
    if (!writing && r.data.last && r.data.last.error) say("The last " + (r.data.last.kind === "restart" ? "restart" : "write") + " failed: " + r.data.last.error);
  }
  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    say(""); note.textContent = "";
    var todo = [], i;
    var sums = kinds.map(function (k) { return field(k + "_sha256").value.trim().toLowerCase(); });
    for (i = 0; i < kinds.length; i++) {
      var f = field(kinds[i]).files[0];
      if (f) todo.push({ kind: kinds[i], file: f, query: "?sha256=" + sums[i] + "&with=" + sums[1 - i] });
    }
    if (!todo.length) { say("Choose the kernel, the system, or both."); return; }
    // Both sums, even for one file: the unit restarts only into a kernel and a system of one release.
    for (i = 0; i < kinds.length; i++) {
      var chosen = field(kinds[i]).files[0];
      if (!/^[0-9a-f]{64}$/.test(sums[i])) { say("The SHA-256 of " + (chosen ? chosen.name : "the same release's " + (i ? "system" : "kernel")) + ": 64 hexadecimal digits, from the release's manifest."); return; }
    }
    if (!confirm("Write to bank " + (now ? now.target : "") + "? What is there now is replaced.")) return;
    writing = true;
    write.disabled = restart.disabled = true;
    timer = setTimeout(refresh, 1000);
    var last = null, failed = "";
    for (i = 0; i < todo.length && !failed; i++) {
      note.textContent = "Sending " + todo[i].file.name + ": keep this page open.";
      var r = await call("PUT", "/" + todo[i].kind + todo[i].query, todo[i].file);
      if (r.error) failed = todo[i].file.name + ": " + r.error; else last = r.data;
    }
    writing = false;
    note.textContent = failed ? "" : "Written and verified.";
    if (failed || !last) await refresh(); else draw(last);
    say(failed);
    if (failed) write.disabled = false;
  });
  restart.addEventListener("click", function () { go("", restart); });
  async function go(query, button) {
    if (!confirm("Restart the unit into bank " + now.target + (query ? ", the system that was there before," : "") + " now? Every session ends.")) return;
    say("");
    button.disabled = write.disabled = true;
    var r = await call("POST", "/restart" + query);
    // Joined network sockets, and a system there that runs one alone: a second yes.
    if (r.more && r.more.one_socket && confirm(r.error + " Restart all the same?")) r = await call("POST", "/restart" + (query ? query + "&" : "?") + "one_socket=1");
    if (r.error) { say(r.error); refresh(); return; }
    note.textContent = "The unit is restarting into bank " + r.data.bank + ": log in again in a few minutes and see here which bank is running.";
  }
  SLCSettings.loaders.update = load;
})();

// The Update tab of a unit whose flash holds one image (the Opengear): the image sent and
// checked, then started once from the internal USB drive, or written to the flash. On an ACM7000
// (v.target) it is written at once, to the volume that does not run; then the unit restarts into that, or
// back into it as it was.
(function () {
  var form = document.getElementById("fw-form");
  if (!form || !SLCSettings || !SLCUI.offered("update-image")) return;
  var L = SLC;
  function id(n) { return document.getElementById("fw-" + n); }
  var now = {}, timer = null, sending = false, leaving = false;
  function line(n, t) { id(n).textContent = t || ""; id(n).hidden = !t; }
  async function call(method, path, body) {
    var resp, data = null;
    try { resp = await fetch("/api/" + path, { method: method, credentials: "same-origin", cache: "no-store", body: body }); } catch (e) { return { away: true, error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { away: resp.status >= 502, error: (data && data.error) || ("Refused (" + resp.status + ")."), more: data };
    return { data: data || {} };
  }
  // Joined network sockets, and a system there that runs one alone: a second yes.
  async function start(path, body) {
    var r = await call("POST", path, body);
    if (r.more && r.more.one_socket && confirm(r.error + " Restart all the same?")) r = await call("POST", path + (path.indexOf("?") < 0 ? "?" : "&") + "one_socket=1", body);
    return r;
  }
  function draw(v) {
    now = v;
    if (v.restarting) leaving = true;
    var busy = sending || leaving || !!v.busy;
    if (v.target) {
      if (leaving) v.restarting = true;
      id("send").textContent = "Send and write to volume " + v.target;
      id("write").textContent = "Restart into volume " + v.target;
      id("back").hidden = !!v.ready || busy;
      id("back-go").textContent = "Go back: restart into volume " + v.target;
    }
    id("state").textContent = L.fwState(v);
    id("drive").textContent = L.fwDrive(v);
    line("doubt", L.fwDoubt(v));
    line("ready", L.fwReady(v));
    id("note").textContent = L.fwNote(v);
    id("send").disabled = busy;
    id("write").disabled = busy || !v.ready;
    id("try").hidden = !v.ready || v.ready.where !== "drive" || !!L.fwDoubt(v);
    id("try").disabled = busy;
    if (!busy) line("error", v.error);
    var m = L.updateFrom(v.mothership);
    id("mship").hidden = !m;
    id("mship-state").textContent = m ? m.text : "";
    id("mship-drop").hidden = !(m && m.drop);
    again(busy || v.looking);
    if (!busy && !v.looking && (m && !m.over || v.target && v.refuse)) timer = setTimeout(refresh, 20000);
  }
  function again(on) {
    clearTimeout(timer);
    if (on) timer = setTimeout(refresh, 2000);
  }
  async function refresh() {
    var r = await call("GET", "update/image");
    if (!r.error) { draw(r.data); return; }
    // Its web server is stopped while the flash is written; back, it asks for a login.
    if (leaving && now.target) id("note").textContent = "The unit restarts: it does not answer for a few minutes. This page asks for a login once it is back; see here then which volume runs.";
    else if (leaving) id("note").textContent = "The unit does not answer while it writes and restarts: about five minutes. Do not cut its power. This page asks for a login once it is back.";
    again(sending || leaving);
    if (!sending && !leaving) line("error", r.error);
  }
  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var file = form.elements.namedItem("image").files[0];
    var sum = form.elements.namedItem("image_sha256").value.trim().toLowerCase();
    line("error", "");
    if (!file) { line("error", "Choose the image (" + (now.target ? "acm7000-flash.img" : "image.bin") + ")."); return; }
    if (!/^[0-9a-f]{64}$/.test(sum)) { line("error", "The SHA-256 of " + file.name + ": 64 hexadecimal digits, from where the image is from."); return; }
    var head = [];
    try { head = new Uint8Array(await file.slice(0, 4).arrayBuffer()); } catch (e) { }
    var bad = L.fwFile(file.size, head, now.target);
    if (bad) { line("error", file.name + ": " + bad + "."); return; }
    if (now.target) {
      if (!confirm("Write to volume " + now.target + "? What is there now is replaced.")) return;
      id("back").hidden = id("back-go").hidden = true; // (it is asked anew when the tab is opened)
      id("back-why").textContent = "";
    }
    sending = true;
    id("send").disabled = id("write").disabled = id("try").disabled = true;
    id("note").textContent = "Sending " + file.name + ": keep this page open.";
    again(true);
    var r = await call("PUT", "update/image?sha256=" + sum, file);
    sending = false;
    if (r.error) { await refresh(); line("error", file.name + ": " + r.error); } else draw(r.data);
  });
  id("mship-drop").addEventListener("click", async function () {
    if (!confirm("Drop the update that mothership brings?")) return;
    var r = await call("DELETE", "update/mothership");
    if (r.error) { await refresh(); line("error", r.error); } else draw(r.data);
  });
  async function leave(trial) {
    var v = now;
    if (!v.ready) return;
    var p = await call("GET", "ports");
    if (!confirm(L.fwConfirm(v, trial, Array.isArray(p.data) ? p.data : null))) return;
    line("error", "");
    id("send").disabled = id("write").disabled = id("try").disabled = true;
    var r = await start("update/image/" + (trial ? "try" : "write"), JSON.stringify({ sha256: v.ready.sha256 }));
    if (r.error && !r.away) { await refresh(); line("error", r.error); return; }
    leaving = true;
    if (r.error) refresh(); else draw(r.data);
  }
  id("write").addEventListener("click", function () { leave(false); });
  id("try").addEventListener("click", function () { leave(true); });
  // The way back, into the other volume as it is, while nothing was written to it.
  if (id("back-go")) id("back-go").addEventListener("click", async function () {
    var p = await call("GET", "ports");
    if (!confirm(L.fwConfirm(now, false, Array.isArray(p.data) ? p.data : null))) return;
    line("error", "");
    id("send").disabled = true;
    id("back").hidden = true;
    var r = await start("update/restart?back=1");
    if (r.error && !r.away) { await refresh(); line("error", r.error); return; }
    leaving = true;
    refresh();
  });
  async function askBack() {
    id("back-go").hidden = true;
    id("back-why").textContent = "Looking whether volume " + now.target + " can start...";
    var r = await call("GET", "update/back"), why = r.error || r.data.why;
    id("back-why").textContent = why ? "No way back from here: " + why.replace(/\.$/, "") + "." : "Volume " + r.data.bank + " holds the system that was there before.";
    id("back-go").hidden = !!why;
  }
  SLCSettings.loaders["update-image"] = async function () {
    await refresh();
    if (now.target && !id("back").hidden) askBack();
  };
})();

// The front panel (the SLC's, owner 2026-12-22; the Opengear's Erase button): the banner of what it is doing (everyone: a
// reset from it ends every session), and its settings in the tab Restart and reset
// (administrators), saved as soon as one is changed.
(function () {
  if (!SLCUI.offered("panel")) return;
  var L = SLC;
  var banner = document.getElementById("fp-banner");
  if (banner) {
    var bannerText = document.getElementById("fp-banner-text");
    var last = null; // the last event the unit gave
    // A poll the unit does not answer (no answer, 401 once a users reset ended the session,
    // 5xx) keeps a reset held or under way said: the unit is most likely restarting for it.
    // Only an answer clears the banner.
    var poll = async function () {
      var data = null, answered = false;
      try {
        var resp = await fetch("/api/panel/event", { credentials: "same-origin", cache: "no-store" });
        if (resp.ok) { data = await resp.json(); answered = true; }
      } catch (e) { }
      var t;
      if (answered) {
        last = (data && data.event) || null;
        t = L.panelBanner(data, SLCUI.offered("erase-button"));
      } else {
        t = L.panelBannerLost(last, SLCUI.offered("erase-button"));
      }
      bannerText.textContent = t;
      banner.hidden = !t;
    };
    poll();
    setInterval(poll, 3000);
  }
  var fr = document.getElementById("fp-factory-reset");
  var ru = document.getElementById("fp-reset-users");
  var rs = SLCUI.offered("erase-button") ? null : document.getElementById("fp-restart");
  if (!fr || !SLCSettings) return;
  var users = true; // reset_users as the unit has it: kept when the page has no box for it (the Erase button)
  var err = document.getElementById("fp-error");
  var state = document.getElementById("fp-state");
  function say(t) { err.textContent = t || ""; err.hidden = !t; }
  async function call(method, body) {
    var opts = { method: method, credentials: "same-origin", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp, data = null;
    try { resp = await fetch("/api/panel", opts); } catch (e) { return { error: "The unit did not answer." }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data || {} };
  }
  async function load() {
    var r = await call("GET");
    if (r.error) { say(r.error); return; }
    fr.checked = r.data.factory_reset !== false;
    users = r.data.reset_users !== false;
    if (ru) ru.checked = users;
    if (rs) rs.checked = r.data.restart !== false;
    say(r.data.error || "");
  }
  async function save() {
    state.textContent = "";
    var r = await call("PUT", L.panelBody(fr.checked, ru ? ru.checked : users, rs ? rs.checked : undefined));
    if (r.error) { say(r.error); load(); return; }
    say("");
    state.textContent = "Saved: the panel takes it within 2 seconds.";
  }
  fr.addEventListener("change", save);
  if (ru) ru.addEventListener("change", save);
  if (rs) rs.addEventListener("change", save);
  SLCSettings.also("power", load);
})();

// Port 1 as the unit's own console (administrators; a unit that offers it): saved as soon as it is
// changed, in force from the next restart on. Turning it on asks first.
(function () {
  if (!SLCUI.offered("port1-console") || !SLCSettings) return;
  var box = document.getElementById("p1-console");
  if (!box) return;
  var err = document.getElementById("p1-error"), state = document.getElementById("p1-state");
  function say(t) { err.textContent = t || ""; err.hidden = !t; }
  function draw(d) {
    box.checked = d.console;
    box.disabled = d.ram;
    say(d.error);
    state.textContent = d.ram ? "This system runs from RAM (network recovery): port 1 is the unit's console already, and no setting is kept." :
      "Now port 1 is " + (d.now ? "the unit's own console" : "a device port") + (d.now === d.console ? "." :
        "; from the next restart of the unit on it is " + (d.console ? "the unit's own console." : "a device port."));
  }
  async function call(opts) {
    opts.credentials = "same-origin";
    var resp, data = null;
    try { resp = await fetch("/api/port1", opts); } catch (e) { say("The unit did not answer."); return false; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok || !data) { say((data && data.error) || ("Refused (" + resp.status + ").")); return false; }
    draw(data);
    return true;
  }
  box.addEventListener("change", async function () {
    var on = box.checked;
    if (on && !confirm("From the next restart on, a device wired to port 1 gets a login prompt as typed input, and can no longer be reached through this unit. Take it off port 1 before the restart. Make port 1 the unit's own console?")) {
      box.checked = false;
      return;
    }
    if (!await call({ method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ console: on }) })) box.checked = !on;
  });
  SLCSettings.also("power", function () { call({ method: "GET" }); });
})();

// The tab Restart and reset of Settings (administrators): the restart, and the safe shutdown, for which the
// unit's name is typed. The unit's root half may still refuse; then this page waits for the
// restarted unit: a new uptime, not only an answer, says that it is back.
(function () {
  if (!SLCUI.offered("power") || !SLCSettings) return;
  var L = SLC;
  var id = function (n) { return document.getElementById("pw-" + n); };
  var restart = id("restart"), shut = id("shutdown"), typed = id("typed");
  if (!restart) return;
  var panel = !SLCUI.offered("erase-button");
  var v = null, timer = 0, busy = false, gone = 0, action = "";
  function line(n, t) { id(n).textContent = t || ""; id(n).hidden = !t; }
  async function call(method, path, body) {
    var opts = { method: method, credentials: "same-origin", cache: "no-store" };
    if (body) { opts.headers = { "Content-Type": "application/json" }; opts.body = JSON.stringify(body); }
    var resp, data = null;
    try { resp = await fetch(path, opts); } catch (e) { return { away: true, error: "The unit did not answer." }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { status: resp.status, away: resp.status >= 502, error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data || {} };
  }
  function can() {
    restart.disabled = busy || !v;
    shut.disabled = busy || !v || typed.value !== v.name;
  }
  function settle() { busy = false; gone = 0; can(); }
  // follow: a request under way (by anyone) until it is refused or the unit has gone, and back.
  async function follow() {
    timer = 0;
    var r = await call("GET", "/api/power");
    if (r.data) {
      v = r.data;
      if (v.state === "refused") { line("note", ""); line("error", "Not done: " + v.error + "."); settle(); return; }
      if (v.state === "") {
        if (gone) line("note", L.powerNote("restart", "back", panel));
        settle();
        return;
      }
      action = v.action;
      line("note", L.powerNote(action, v.state, panel));
    } else if (r.status === 401 && gone) {
      // The sessions went with the restart: the login page says the rest.
      line("note", L.powerNote("restart", "back", panel) + " Log in again.");
      settle();
      return;
    } else {
      if (!gone) gone = Date.now();
      line("note", L.powerNote(action, Date.now() - gone > 600000 ? "long" : "away", panel));
    }
    timer = setTimeout(follow, gone ? 5000 : 1000);
  }
  function watch() { busy = true; can(); if (!timer) timer = setTimeout(follow, 1000); }
  async function load() {
    if (busy) return;
    var r = await call("GET", "/api/power");
    if (r.error) { line("error", r.error); can(); return; }
    v = r.data;
    line("error", "");
    id("name").textContent = v.name;
    if (v.state === "asked" || v.state === "going") { action = v.action; line("note", L.powerNote(action, v.state, panel)); watch(); }
    can();
  }
  async function ask(what) {
    if (busy || !v) return;
    busy = true; can();
    line("error", ""); line("note", "");
    var ports = await call("GET", "/api/ports");
    if (!confirm(L.powerConfirm(v, what, Array.isArray(ports.data) ? ports.data : null))) { settle(); return; }
    var r = await call("POST", "/api/power", what === "shutdown" ? { action: what, name: typed.value } : { action: what });
    if (r.error) { line("error", r.error); settle(); return; }
    typed.value = "";
    action = what;
    line("note", L.powerNote(what, "asked", panel));
    watch();
  }
  restart.addEventListener("click", function () { ask("restart"); });
  shut.addEventListener("click", function () { ask("shutdown"); });
  typed.addEventListener("input", can);
  SLCSettings.also("power", load);
})();

// The Crypto tab of Settings (administrators): TLS versions, groups and ciphers for the
// web UI; key exchanges, ciphers and MACs for SSH. The unit refuses a choice that would cut off this
// very browser.
(function () {
  var panel = document.getElementById("crypto");
  if (!panel) return;
  var L = SLC;
  var err = document.getElementById("crypto-error");
  var note = document.getElementById("crypto-note");
  var lists = ["tls_groups", "tls_ciphers", "ssh_kex", "ssh_ciphers", "ssh_macs"];
  var titles = { tls_groups: "Key exchange groups", tls_ciphers: "Ciphers", ssh_kex: "Key exchange", ssh_ciphers: "Ciphers", ssh_macs: "MACs" };
  var data = null;
  function say(box, text) { box.textContent = text; box.hidden = !text; }
  function current() {
    var c = { tls12: document.getElementById("crypto-tls12").checked };
    lists.forEach(function (k) {
      c[k] = Array.prototype.filter.call(document.querySelectorAll("#crypto-" + k + " input"), function (i) { return i.checked; })
        .map(function (i) { return i.value; });
    });
    return c;
  }
  function warn() {
    var ul = document.getElementById("crypto-warn");
    ul.textContent = "";
    L.cryptoWarnings(current(), data && data.this).forEach(function (w) {
      var li = document.createElement("li");
      li.textContent = w;
      ul.appendChild(li);
    });
  }
  function fill(c) {
    document.getElementById("crypto-tls12").checked = !!c.tls12;
    lists.forEach(function (k) {
      Array.prototype.forEach.call(document.querySelectorAll("#crypto-" + k + " input"), function (i) {
        i.checked = c[k].indexOf(i.value) >= 0;
      });
    });
    warn();
  }
  function build() {
    lists.forEach(function (k) {
      var box = document.getElementById("crypto-" + k);
      box.textContent = "";
      var h = document.createElement("div");
      h.className = "dim";
      h.textContent = titles[k];
      box.appendChild(h);
      data.catalog[k].forEach(function (ch) {
        var lab = document.createElement("label");
        lab.className = "check";
        var i = document.createElement("input");
        i.type = "checkbox";
        i.value = ch.name;
        i.addEventListener("change", warn);
        lab.appendChild(i);
        lab.appendChild(document.createTextNode(" " + ch.name + " "));
        if (ch.pq) {
          var b = document.createElement("span");
          b.className = "badge pq";
          b.textContent = "PQ";
          lab.appendChild(b);
        }
        var d = document.createElement("span");
        d.className = "dim";
        d.textContent = " " + ch.note;
        lab.appendChild(d);
        box.appendChild(lab);
      });
    });
    var me = data.this;
    document.getElementById("crypto-this").textContent = me.version ? [me.version, me.group || "?", me.cipher || "?"].join(", ") : "not known to this unit's web server";
  }
  async function load() {
    say(err, ""); say(note, "");
    var resp = await fetch("/api/crypto", { credentials: "same-origin", cache: "no-store" }).catch(function () { return null; });
    if (!resp || !resp.ok) { say(err, "The unit did not answer."); return; }
    data = await resp.json();
    build();
    fill(data.config);
    if (data.not_in_force) say(err, "The saved choice is not in force: " + data.not_in_force);
  }
  document.getElementById("crypto-tls12").addEventListener("change", warn);
  document.getElementById("crypto-pq").addEventListener("click", function () {
    var c = current();
    ["tls_groups", "ssh_kex"].forEach(function (k) {
      c[k] = data.catalog[k].filter(function (x) { return x.pq; }).map(function (x) { return x.name; });
    });
    fill(c);
    say(err, ""); say(note, "Filled in, for the web and SSH. Press Save to use it.");
  });
  document.getElementById("crypto-default").addEventListener("click", function () {
    var c = { tls12: false };
    lists.forEach(function (k) { c[k] = data.catalog[k].filter(function (x) { return x["default"]; }).map(function (x) { return x.name; }); });
    fill(c);
    say(err, ""); say(note, "Filled in, for the web and SSH. Press Save to use it.");
  });
  document.getElementById("crypto-save").addEventListener("click", async function () {
    say(err, ""); say(note, "");
    var c = current();
    var w = L.cryptoWarnings(c, data && data.this);
    if (w.length && !confirm("Save it?\n\n" + w.join("\n"))) return;
    var resp = await fetch("/api/crypto", { method: "PUT", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(c) }).catch(function () { return null; });
    if (!resp) { say(err, "The unit did not answer."); return; }
    var r = await resp.json().catch(function () { return {}; });
    if (!resp.ok) { say(err, r.error || ("Refused (" + resp.status + ").")); return; }
    data = r;
    fill(r.config);
    say(note, "Saved" + (r.pq_only ? ": every key exchange is post-quantum." : ".") + " New connections use it; ones already open keep what they have.");
  });
  SLCSettings.loaders.crypto = load;
})();

// The USB consoles tab of Settings (administrators, on a unit that offers "usb-consoles"): the
// new adapters, each to be set up as a port, and the ports remembered.
(function () {
  var pane = document.getElementById("usb");
  if (!pane || !SLCSettings) return;
  var L = SLC;
  var newList = document.getElementById("usb-new");
  var portList = document.getElementById("usb-ports");

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function show(id, text) {
    var e = document.getElementById(id);
    e.hidden = !text;
    e.textContent = text || "";
  }
  async function call(method, path, body) {
    var opts = { method: method, credentials: "same-origin", cache: "no-store", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp;
    try { resp = await fetch(path, opts); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    var data = null;
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data };
  }

  // change does one thing to an adapter or a port, says how it went, and reads all again.
  async function change(btn, method, path, body, done) {
    btn.disabled = true;
    show("usb-error", "");
    show("usb-done", "");
    var r = await call(method, path, body);
    btn.disabled = false;
    if (!r.error) show("usb-done", done(r.data));
    await load();
    if (r.error) show("usb-error", r.error);
    document.dispatchEvent(new Event("usb-changed"));
  }

  function drawNew(a, view) {
    var box = el("fieldset", "usbnew");
    box.dataset.key = a.key;
    box.appendChild(el("legend", "", a.what));
    box.appendChild(el("p", "dim", L.usbID(a) + ". Recognized by " + (a.by === "serial" ? "its serial number, in any socket." : "socket: it is the same port only in this one.")));
    if (L.usbWarn(a)) box.appendChild(el("p", "note", L.usbWarn(a)));
    if (a.unsteady) box.appendChild(el("p", "note", "It comes and goes: it is opened when it has stayed 30 seconds."));
    var choices = L.usbChoices(a, view);
    if (!choices.length) {
      box.appendChild(el("p", "note", view.max + " USB consoles are remembered: forget one below first."));
      return box;
    }
    var sel = el("select");
    sel.setAttribute("aria-label", "What to do with this adapter");
    choices.forEach(function (c) {
      var o = el("option", "", c.text);
      o.value = String(c.n);
      sel.appendChild(o);
    });
    sel.value = String(choices[0].n);
    var name = el("input");
    name.setAttribute("maxlength", "32");
    name.setAttribute("placeholder", "name (optional)");
    name.setAttribute("aria-label", "Name");
    name.spellcheck = false;
    var go = el("button", "small", "Set up");
    go.type = "button";
    function sync() { name.hidden = sel.value !== "0"; }
    sel.addEventListener("change", sync);
    sync();
    go.addEventListener("click", function () {
      var n = Number(sel.value);
      if (n) {
        var p = view.ports.filter(function (x) { return x.n === n; })[0];
        if (!confirm("Use the settings of " + p.label + (p.name ? " (" + p.name + ")" : "") + " for this adapter? It gets the name, the users' rights and the log of that port.")) return;
        change(go, "PUT", "/api/usb-consoles/" + n + "/adapter", { key: a.key }, function (d) { return d.label + " uses this adapter now."; });
        return;
      }
      if (!L.validName(name.value.trim())) { show("usb-error", "A name is at most 32 letters, digits, '.', '-' and '_'."); return; }
      change(go, "POST", "/api/usb-consoles", { key: a.key, name: name.value.trim() }, function (d) {
        return "It is " + d.label + ": 9600 8N1, open to administrators until you give it to others (Users)." +
          " Its speed and the rest are in its settings, the ⚙ on its tile.";
      });
    });
    var row = el("div", "actions");
    [sel, name, go].forEach(function (x) { row.appendChild(x); });
    box.appendChild(row);
    return box;
  }

  function drawPort(p) {
    var tr = el("tr");
    tr.appendChild(el("td", "name", p.label));
    tr.appendChild(el("td", "", p.name || ""));
    var what = el("td");
    what.appendChild(el("div", "", p.what));
    what.title = L.usbID(p) + "\n" + L.usbHow(p) + (L.usbWarn(p) ? "\n" + L.usbWarn(p) : "");
    if (p.by === "socket") what.appendChild(el("div", "dim", "recognized by socket " + p.path));
    if (L.usbWarn(p)) what.appendChild(el("div", "dim", L.usbWarn(p)));
    tr.appendChild(what);
    tr.appendChild(el("td", "", L.usbState(p)));
    var td = el("td");
    var b = el("button", "plain small", "Forget");
    b.type = "button";
    b.disabled = !L.usbForgettable(p);
    b.title = b.disabled ? "Unplug it or turn it off first" : "Forget this port";
    b.addEventListener("click", function () {
      if (!confirm("Forget " + p.label + (p.name ? " (" + p.name + ")" : "") + "? Its settings and everybody's rights to it go; its log is set aside in the log storage.")) return;
      change(b, "DELETE", "/api/usb-consoles/" + p.n, undefined, function () { return p.label + " is forgotten."; });
    });
    td.appendChild(b);
    tr.appendChild(td);
    return tr;
  }

  async function load() {
    var r = await call("GET", "/api/usb-consoles");
    newList.textContent = "";
    portList.textContent = "";
    if (r.error) { show("usb-error", r.error); return; }
    show("usb-error", "");
    var v = r.data;
    if (!v.new.length) newList.appendChild(el("p", "dim", "No new adapter is plugged in."));
    v.new.forEach(function (a) { newList.appendChild(drawNew(a, v)); });
    show("usb-ignored", v.ignored ? v.ignored + " more are plugged in than the unit looks at." : "");
    v.ports.forEach(function (p) { portList.appendChild(drawPort(p)); });
    document.getElementById("usb-count").textContent = v.ports.length + " of " + v.max;
    if (askMship) {
      var p = await call("GET", "/api/mothership/policy");
      document.getElementById("usb-mship").hidden = !!p.error || !p.data.usb_ask;
      askMship = !p.error && !!p.data.usb_ask;
    }
  }
  // A unit that had joined its mothership before USB consoles were shown there: asked once.
  var askMship = SLCUI.offered("mothership");
  ["yes", "no"].forEach(function (a) {
    document.getElementById("usb-mship-" + a).addEventListener("click", async function () {
      show("usb-error", ""); show("usb-done", "");
      var r = await call("PUT", "/api/mothership/usb", { on: a === "yes" });
      if (r.error) { show("usb-error", r.error); return; }
      askMship = false;
      document.getElementById("usb-mship").hidden = true;
      show("usb-done", (a === "yes" ? "Mothership shows them within 10 seconds." : "Mothership does not see them.") + " This can be changed under Mothership in the settings.");
    });
  });
  document.getElementById("usb-again").addEventListener("click", function () { show("usb-done", ""); load(); });
  SLCSettings.loaders.usb = load;
})();

// The Systems tab of Settings (administrators, on a unit that offers "systems"): the keys the
// unit logs in with (made on the unit or pasted; a private half is never sent back), and the
// defined systems, each a port 101-116 the unit reaches by SSH, naming its key, or by Telnet. A saved
// password is never sent back: the form says whether it is saved, and sends it only when it
// is typed or cleared.
(function () {
  var pane = document.getElementById("systems");
  if (!pane || !SLCSettings) return;
  var L = SLC;
  var list = document.getElementById("sys-list");
  var form = document.getElementById("sys-form");
  var algoBox = document.getElementById("sys-algo-list");
  var LISTS = ["kex", "ciphers", "macs", "hostkeys"];
  var tabs = document.getElementById("sys-tabs");
  var tested = {}; // by system: the last test made on this page (L.connState's last)
  var systems = [];
  var catalogue = null;
  var editing = null; // the system's number in the form, 0 when adding, null when closed
  var fetched = null; // {n, fingerprint} of the host key the last connection fetched
  var steps = document.getElementById("sys-steps");
  var connectBtn = document.getElementById("sys-connect");
  var acceptBtn = document.getElementById("sys-accept");
  var applyBtn = document.getElementById("sys-apply");
  var proposal = null; // {n, body} of the choices last proposed, as shown
  var keyList = document.getElementById("key-list");
  var keyForm = document.getElementById("key-form");
  var keys = [];
  var job = null;      // the key being made (or the last one made), as the unit last said
  var waiting = null;  // the name of the key this page asked to be made, until it is done
  var pollTimer = null;
  var tickTimer = null; // counts the time the key being made has run, every second

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function field(name) { return form.elements.namedItem(name); }
  function show(id, text) {
    var e = document.getElementById(id);
    e.hidden = !text;
    e.textContent = text || "";
  }
  async function call(method, path, body) {
    var opts = { method: method, credentials: "same-origin", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp;
    try { resp = await fetch(path, opts); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    var data = null;
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data };
  }
  function byN(n) { return systems.filter(function (s) { return s.n === n; })[0] || null; }
  // credText is what is saved to log in with: password, key NAME, both, or none.
  function credText(v) {
    var parts = [];
    if (v.password_set) parts.push("password");
    if (v.key) parts.push("key " + v.key + (v.key_missing ? " (not on this unit)" : ""));
    if (v.login_lost) parts.push("a saved login that cannot be read on this unit: enter it again");
    return parts.join(" and ") || "none";
  }
  // cut is a cell whose text may be shortened (an ellipsis, ruling E-31): its full text, or
  // more, in its tooltip.
  function cut(text, title) {
    var td = el("td", "cut", text);
    td.title = title || text;
    return td;
  }
  function keyField(name) { return keyForm.elements.namedItem(name); }
  function keyByName(name) { return keys.filter(function (k) { return k.name === name; })[0] || null; }

  // loadKeys asks for the keys and the key being made; while one is, it asks again every few
  // seconds; once the one this page asked for is done, its public key is shown (or why not).
  function askAgain() {
    if (!pollTimer) pollTimer = setTimeout(function () { pollTimer = null; loadKeys(); }, 3000);
  }
  async function loadKeys() {
    var r = await call("GET", "/api/system-keys");
    if (r.error) {
      show("sys-error", r.error);
      // A key being made is asked for again all the same: one failed request does not end it.
      if (waiting || (job && !job.done)) askAgain();
      return;
    }
    var d = r.data || {};
    keys = Array.isArray(d.keys) ? d.keys : [];
    job = d.job || null;
    drawKeys();
    if (editing !== null) drawKeyChoices(field("sys_key").value);
    if (job && !job.done) {
      askAgain();
      return;
    }
    if (waiting && job && job.name === waiting) {
      waiting = null;
      if (job.error) show("sys-error", job.error);
      else if (keyByName(job.name)) showPublic(keyByName(job.name));
    }
  }
  function drawKeys() {
    keyList.textContent = "";
    document.getElementById("key-count").textContent = "(" + keys.length + (job && !job.done ? ", one being made" : "") + ")";
    keys.forEach(function (k) {
      var tr = el("tr");
      // The fingerprint only in the name's tooltip (E-31).
      tr.appendChild(cut(k.name, k.name + ": " + k.fingerprint));
      var type = el("td");
      type.appendChild(el("span", "", L.keyTypeText(k)));
      if (!k.private) {
        var mark = el("span", "badge", "private half missing");
        mark.title = "Its private half is not on this unit: make or paste it again.";
        type.appendChild(mark);
      }
      tr.appendChild(type);
      tr.appendChild(cut(L.usedByText(k.used_by)));
      var td = el("td", "acts");
      var showBtn = el("button", "plain small", "Show public key");
      showBtn.type = "button";
      showBtn.addEventListener("click", function () { showPublic(k); });
      var rm = el("button", "plain small danger", "Remove");
      rm.type = "button";
      rm.addEventListener("click", function () { removeKey(k); });
      td.appendChild(showBtn);
      td.appendChild(rm);
      tr.appendChild(td);
      keyList.appendChild(tr);
    });
    if (job && !job.done) {
      var tr = el("tr");
      tr.appendChild(el("td", "name", job.name));
      var words = L.KEY_TYPES.filter(function (t) { return t[0] === job.type; })[0];
      tr.appendChild(el("td", "", words ? L.keyTypeText({ type: job.type }) : job.type));
      // Name, Type, the time it has run (in Used by's place), Cancel: the table's four columns.
      var running = el("td", "dim", "being made… " + L.runningFor(job.started, Date.now()));
      tr.appendChild(running);
      var td = el("td", "acts");
      var cancel = el("button", "plain small", "Cancel");
      cancel.type = "button";
      cancel.addEventListener("click", cancelJob);
      td.appendChild(cancel);
      tr.appendChild(td);
      keyList.appendChild(tr);
      // The time it has run, counted here from the server's start time.
      var started = job.started;
      if (tickTimer) clearTimeout(tickTimer);
      var tick = function () {
        tickTimer = null;
        if (!running.parentNode || !job || job.done) return;
        running.textContent = "being made… " + L.runningFor(started, Date.now());
        tickTimer = setTimeout(tick, 1000);
      };
      tickTimer = setTimeout(tick, 1000);
    }
  }
  async function cancelJob() {
    var r = await call("DELETE", "/api/system-keys/job");
    // Made before the cancel came: the key is kept, and its box opens as for any key made.
    if (r.error === "the key was already made") { loadKeys(); return; }
    if (r.error) show("sys-error", r.error);
    waiting = null;
    loadKeys();
  }
  var shownKey = null; // the key whose public key the box shows
  function showPublic(k) {
    shownKey = k;
    document.getElementById("key-public-name").textContent = k.name;
    document.getElementById("key-public-line").value = k.public || "";
    document.getElementById("key-public").hidden = false;
    document.getElementById("key-sect").open = true;
  }
  // copyForm copies one of the shown key's forms (oneLine, wrapped, ssh2): through the
  // clipboard where the browser has one, else by selecting it in the box; the button says
  // which for two seconds. When neither worked, the form stays in the box, to copy by hand.
  async function copyForm(btn, label, form) {
    if (!shownKey) return;
    var text = L.publicForms(shownKey.public, shownKey.name)[form];
    var box = document.getElementById("key-public-line");
    var ok = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch (e) { }
    if (!ok) {
      box.value = text;
      try { box.select(); ok = document.execCommand("copy") === true; } catch (e) { }
    }
    if (ok) box.value = shownKey.public || "";
    btn.textContent = ok ? "Copied" : "Select the text and copy it by hand";
    setTimeout(function () { btn.textContent = label; }, 2000);
  }
  async function removeKey(k) {
    if (!confirm("Remove key " + k.name + "? Its private half is deleted from the unit; the systems it is on keep its public key.")) return;
    var r = await call("DELETE", "/api/system-keys/" + encodeURIComponent(k.name));
    if (r.error) { show("sys-error", r.error); return; }
    show("sys-error", "");
    if (document.getElementById("key-public-name").textContent === k.name) document.getElementById("key-public").hidden = true;
    loadKeys();
  }
  function openKeyForm() {
    var sel = keyField("key_type");
    if (!sel.firstChild) {
      L.KEY_TYPES.forEach(function (t) {
        var o = el("option", "", t[1]);
        o.value = t[0];
        sel.appendChild(o);
      });
    }
    keyField("key_name").value = "";
    sel.value = L.KEY_TYPES[0][0];
    sel.disabled = false;
    keyField("key_paste").checked = false;
    keyField("key_private").value = "";
    document.getElementById("key-paste-box").hidden = true;
    show("key-form-error", "");
    keyForm.hidden = false;
    keyField("key_name").focus();
  }
  function closeKeyForm() {
    keyField("key_private").value = ""; // a pasted key does not stay in the page
    keyForm.hidden = true;
  }

  async function load(n) {
    if (!catalogue) {
      var c = await call("GET", "/api/systems/catalogue");
      if (!c.error && Array.isArray(c.data)) catalogue = c.data;
    }
    var r = await call("GET", "/api/systems");
    if (r.error) { show("sys-error", r.error); return; }
    show("sys-error", "");
    systems = Array.isArray(r.data) ? r.data : [];
    await loadKeys();
    draw();
    if (n && byN(n)) openForm(byN(n)); else if (n === undefined) closeForm();
  }

  function draw() {
    list.textContent = "";
    systems.forEach(function (v) {
      var tr = el("tr", editing === v.n ? "sel" : "");
      tr.appendChild(el("td", "", L.portLabel(v.n, "system")));
      // The host in the name's tooltip; what is saved to log in with and the host key's
      // fingerprint in the state's (E-31: no sideways scrolling).
      // Its log keeps nothing now: said under the name, why in the tooltip.
      var kind = L.protocolOf(v);
      var name = v.name + " (" + v.host + (String(v.tcp_port) !== L.defaultPort(kind) ? ":" + v.tcp_port : "") + ")";
      tr.appendChild(v.log_stopped ? cut(v.name + " · log stopped", name + ". Its log stopped " + v.log_stopped) : cut(v.name, name));
      var way = L.proxied(v);
      var proto = el("td", "", way ? way.name + " " : kind === "telnet" ? "Telnet " : kind === "ssh" ? "SSH" : kind === "vnc" ? "VNC " : kind === "rdp" ? "RDP " : v.protocol);
      if (way && way.mark) proto.appendChild(el("span", "badge", way.mark));
      if (kind === "telnet") proto.appendChild(el("span", "badge", "not encrypted"));
      if (v.screen && L.screenMark(v.screen.sec)) proto.appendChild(el("span", "badge", L.screenMark(v.screen.sec)));
      tr.appendChild(proto);
      tr.appendChild(el("td", "", L.systemPresentation(v)));
      // Held after a refused login: the time and what lets it go in the tooltip.
      var state = el("td", "", L.systemState(v, SLCUI.offered("telnet"), SLCUI.offered("proxy")));
      state.title = kind === "ssh" ? (v.login_refused ? L.refusedNote(v.login_refused) + ". " : "") + "Login: " + v.username + ", " + credText(v) +
        ". Host key: " + (v.host_key_fingerprint || "none accepted") : kind === "telnet" ? "People log in by hand" : way && way.cert ? L.certNow(v) + (v.cert ? " SHA-384 " + v.cert.sha384 : "") : "";
      tr.appendChild(state);
      var td = el("td", "acts");
      var edit = el("button", "plain small", "Edit");
      edit.type = "button";
      edit.addEventListener("click", function () { openForm(v); });
      td.appendChild(edit);
      tr.appendChild(td);
      list.appendChild(tr);
    });
  }

  // The algorithm pickers: every name the client offers, list by list, with its
  // mark.
  function drawAlgos(chosen) {
    LISTS.forEach(function (l) {
      var group = algoBox.querySelector("[data-list=" + l + "]");
      group.textContent = "";
      (catalogue || []).filter(function (c) { return c.list === l; }).forEach(function (c) {
        var lab = el("label", "check");
        var box = el("input");
        box.type = "checkbox";
        box.value = c.name;
        box.dataset.of = l;
        box.checked = ((chosen && chosen[l]) || []).indexOf(c.name) >= 0;
        lab.appendChild(box);
        lab.appendChild(el("span", "", " " + c.name + " "));
        lab.appendChild(el("span", c.mark === "default" ? "dim" : "warn", c.mark === "default" ? "(default)" : c.mark));
        if (c.hint) lab.appendChild(el("span", "dim", " " + c.hint));
        group.appendChild(lab);
      });
    });
    drawLegacy();
  }
  function readAlgos() {
    var out = { kex: [], ciphers: [], macs: [], hostkeys: [] };
    algoBox.querySelectorAll("input").forEach(function (b) { if (b.checked) out[b.dataset.of].push(b.value); });
    return out;
  }
  function tabButton(name) { return tabs.querySelector("[data-tab=" + name + "]"); }
  // drawLegacy marks the algorithms' sub-tab with the legacy choices ticked.
  function drawLegacy() {
    var b = tabButton("sys-algos"), text = L.legacyText(readAlgos(), catalogue);
    var mark = b.querySelector(".badge");
    if (mark) mark.remove();
    if (text) b.appendChild(el("span", "badge", text));
  }
  // drawKind shows what belongs to how the system is reached: with Telnet nothing of a saved
  // login, of host keys and algorithms, and no test.
  function drawKind() {
    var type = field("sys_type").value, kind = L.protocolOf({ protocol: type }), v = byN(editing);
    document.getElementById("sys-telnet").hidden = kind !== "telnet";
    document.getElementById("sys-from-ssh").hidden = !(kind === "telnet" && v && L.protocolOf(v) === "ssh");
    document.getElementById("sys-newer").hidden = kind !== "";
    var way = L.proxied({ protocol: type });
    document.getElementById("sys-conn").hidden = kind !== "ssh" && !way;
    document.getElementById("sys-oldtls").hidden = !(way && way.old);
    document.getElementById("sys-plain").hidden = !(way && !way.cert);
    document.getElementById("sys-was-ssh").hidden = !(way && v && L.protocolOf(v) === "ssh");
    form.querySelectorAll(".by-terminal").forEach(function (e) { e.hidden = !!way || L.isScreen(kind); }); // (a screen has no port)
    form.querySelectorAll(".by-proxy").forEach(function (e) { e.hidden = !way; });
    form.querySelectorAll(".by-web").forEach(function (e) { e.hidden = !(way && way.web); });
    field("sys_ssh_port").disabled = field("sys_idle").disabled = !!way; // (what is hidden cannot be refused)
    field("sys_open_min").disabled = !way;
    tabButton("sys-login").hidden = !!way;
    tabButton("sys-cert").hidden = !(way && way.cert);
    tabs.hidden = !!way && !way.cert;
    drawPresent();
    form.querySelectorAll(".by-ssh").forEach(function (e) { e.hidden = kind !== "ssh"; });
    // a screen: a login too, nothing of a terminal's
    form.querySelectorAll(".by-login").forEach(function (e) { e.hidden = kind !== "ssh" && !L.isScreen(kind); });
    form.querySelectorAll(".by-screen").forEach(function (e) { e.hidden = !L.isScreen(kind); });
    form.querySelectorAll(".by-vnc").forEach(function (e) { e.hidden = kind !== "vnc"; });
    form.querySelectorAll(".by-rdp").forEach(function (e) { e.hidden = kind !== "rdp"; });
    tabButton("sys-logs").hidden = L.isScreen(kind) || !!way;
    tabButton("sys-hostkeys").hidden = tabButton("sys-algos").hidden = kind !== "ssh";
  }
  // drawPresent: a link's port is con-ng's to choose, any other the administrator's.
  function drawPresent() {
    var way = L.proxied({ protocol: field("sys_type").value }), port = field("sys_proxy_port");
    var link = !!(way && way.web) && field("sys_show").value === "link";
    port.disabled = !way || link;
    document.getElementById("sys-proxy-who").textContent = link ? "(con-ng chooses it)" : "(1024 to 65535)";
    document.getElementById("sys-proxy-at").textContent = !way || !port.value ? "" :
      (way.web ? "" : "With TLS: ") + L.openAt(location.hostname, port.value, way.web);
  }
  // firstTab is the sub-tab that is shown first.
  function firstTab() { return L.proxied({ protocol: field("sys_type").value }) ? "sys-cert" : "sys-login"; }
  // drawConn says the connection's state and what its button does, now.
  function drawConn() {
    var v = byN(editing), changed = dirty();
    var s = L.connState(v, v ? tested[v.n] : null, !!v && changed);
    var line = document.getElementById("sys-conn-state");
    line.textContent = "";
    if (s.word) line.appendChild(el("b", s.cls, s.word));
    line.appendChild(el("span", "", s.text));
    connectBtn.textContent = L.connButton(v, changed);
    document.getElementById("sys-log-read").disabled = !v || changed; // (its panel takes the place of the form)
    drawScreen(v, changed);
  }
  // drawScreen says what is accepted for a system with a screen, and whether the device can be
  // asked: only as the system is saved.
  function drawScreen(v, changed) {
    var is = !!(v && v.screen), sec = is ? v.screen.sec : "";
    screenOpen.hidden = !sec || changed;
    screenOpen.href = v ? "/screen/" + v.n : "#";
    screenAsk.textContent = !sec ? L.connButton(null, changed) : changed ? "Save and look at the device again" : "Look at the device again";
    screenAsk.disabled = asking;
    if (offered && (!is || changed)) noOffer();
    document.getElementById("sys-screen-state").textContent = !is ? "Not connected yet. The connection is made from the saved form." :
      changed ? "The form has changes that are not saved: the button saves them first." :
      !sec ? "Nothing is accepted for this device yet: make the first connection. A password can be saved after it." :
      v.login_lost ? "The saved password cannot be read on this unit: enter it again." :
      "Accepted" + (L.screenMark(sec) ? " (" + L.screenMark(sec) + ")" : "") + ". If the device's certificate changes, the unit does not connect until the new one is accepted here." + (v.cert_ends ? " " + L.certEnds(v.cert_ends) : "");
  }

  // --- A screen's first connection, and later another certificate: what the device offers, and
  // one of its logins accepted. As with an SSH system's host key: here only. ---
  var screenAsk = document.getElementById("sys-screen-ask"), screenOpen = document.getElementById("sys-screen-open");
  var screenAccept = document.getElementById("sys-screen-accept"), screenOffer = document.getElementById("sys-screen-offer");
  var asking = false, offered = null; // {n, a: the answer, pick}
  // held: a password typed before anything was accepted. The unit keeps none for such a system
  // yet: it is back in its field once there is something to save it with.
  var held = "";
  function noOffer() {
    offered = null; screenOffer.textContent = ""; screenAccept.hidden = true;
    if (held) { field("sys_password").value = held; held = ""; }
  }
  screenAsk.addEventListener("click", async function () {
    if (editing === null || asking) return;
    noOffer();
    var v = byN(editing);
    if (dirty()) {
      if (!(v && v.screen && v.screen.sec)) { held = field("sys_password").value; field("sys_password").value = ""; }
      if (dirty() && !await save()) { noOffer(); return; }
      v = byN(editing);
      drawSaved(v);
      drawConn();
      draw();
    }
    if (!v || !v.screen) return;
    asking = screenAsk.disabled = true;
    screenOffer.appendChild(el("p", "", "Asking the device which logins it offers (up to 45 s). No password is sent."));
    var r = await call("POST", "/api/systems/" + v.n + "/screen/look", { tls: field("sys_screen_old").checked ? "old" : "new" });
    asking = false;
    if (editing !== v.n || dirty()) { if (editing !== null) drawConn(); return; }
    screenAsk.disabled = false;
    screenOffer.textContent = "";
    if (r.error) { screenOffer.appendChild(el("p", "error", r.error)); return; }
    drawOffer(v, r.data);
  });
  function drawOffer(v, a) {
    offered = { n: v.n, a: a, pick: "" };
    var say = function (cls, text, to) { if (text) (to || screenOffer).appendChild(el("p", cls, text)); };
    if (!a.sec.length) say("error", "This device offers no login that con-ng can make.");
    say("caution", L.screenStrength(a.tls));
    say("", a.others && "It also offers what con-ng does not have: " + a.others);
    a.sec.forEach(function (s) {
      var i = el("input"), l = el("label", "check way");
      i.type = "radio";
      i.name = "sys_screen_sec";
      i.value = s;
      i.checked = s === a.proposal;
      if (i.checked) offered.pick = s;
      i.addEventListener("change", function () { offered.pick = s; pick(); });
      l.appendChild(i);
      l.appendChild(el("span", "", " " + L.screenWay(s)[0] + (s === a.proposal ? " (proposed)" : "")));
      if (L.screenWay(s)[1]) l.appendChild(el("small", "", L.screenWay(s)[1]));
      screenOffer.appendChild(l);
    });
    var c = a.cert, cert = el("div"), was = v.cert && v.cert.sha384;
    if (c) {
      if (was && was !== c.sha384) say("caution", "This is not the accepted certificate (" + was.slice(0, 16) + "…). Accept it only if you know why it changed.", cert);
      say("", "The device's certificate, SHA-384:", cert);
      say("print", c.sha384, cert);
      say("dim", (was === c.sha384 ? "The accepted one. " : "") + "Compare it with the one at the device itself.", cert);
      [["The device says it is for", c.subject], ["Made by", c.issuer], ["Good", c.from && c.from + " to " + c.until], ["Key", c.key], ["TLS", c.tls]].forEach(function (x) { say("", x[1] && x[0] + ": " + x[1], cert); });
    }
    screenOffer.appendChild(cert);
    var change = el("div");
    screenOffer.appendChild(change);
    function pick() {
      change.textContent = "";
      var said = offered.pick ? L.screenChange(v.screen, offered.pick, /^(vnc|none)$/.test(offered.pick) ? "" : a.tls, v.password_set) : [];
      if (!said.length && offered.pick === v.screen.sec && v.password_set && c && was && was !== c.sha384) said = ["The saved password goes on being used with it."];
      said.forEach(function (x) { say("caution", x, change); });
      var by = !!c && L.screenCert(offered.pick);
      cert.hidden = !by;
      screenAccept.hidden = !offered.pick;
      screenAccept.textContent = by ? "Accept this login and certificate" : "Accept this login";
    }
    pick();
  }
  screenAccept.addEventListener("click", async function () {
    var o = offered;
    if (!o || !o.pick || o.n !== editing) return;
    var c = L.screenCert(o.pick) ? o.a.cert : null;
    screenAccept.hidden = true;
    var r = await call("POST", "/api/systems/" + o.n + "/screen/accept", { sec: o.pick, sha384: c ? c.sha384 : "", tls: o.a.tls, ver: c ? c.tls : "" });
    if (offered !== o) return;
    noOffer();
    if (r.error) { screenOffer.appendChild(el("p", "error", r.error)); return; }
    systems = systems.map(function (x) { return x.n === o.n ? r.data : x; });
    shownScreen = { sec: r.data.screen.sec, tls: r.data.screen.tls };
    shownCert = (r.data.cert && r.data.cert.sha384) || "";
    drawConn();
    draw();
    tabs.showTab("sys-login");
    field("sys_password").focus(); // what is most often still missing
  });
  function result(n, ok, why) {
    tested[n] = { ok: ok, why: why || "", at: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) };
    if (editing === n) drawConn();
  }
  // refused shows why the form was not kept, on the sub-tab it is about.
  function refused(text) {
    show("sys-form-error", text);
    var tab = L.systemErrorTab(text);
    if (tab && !tabButton(tab).hidden) tabs.showTab(tab);
  }

  var shownScreen = null, shownCert = ""; // and for a screen, what is accepted for it
  var shownPin = ""; // the host key that a password typed in the form goes with
  function drawKeyNow(v) {
    var now = document.getElementById("sys-key-now");
    // The accepted key's fingerprint in the tooltip; only the accept step shows one.
    now.textContent = v && v.host_key_fingerprint ? "Accepted" :
      "None accepted yet: the unit does not connect until a host key is accepted.";
    now.title = (v && v.host_key_fingerprint) || "";
    shownPin = now.title;
    shownCert = (v && v.cert && v.cert.sha384) || "";
  }
  function drawCertNow(v) {
    var now = document.getElementById("sys-cert-now");
    now.textContent = L.certNow(v);
    now.title = v && v.cert ? "SHA-384 " + v.cert.sha384 : "";
  }
  function drawKey(v) {
    drawKeyNow(v);
    drawCertNow(v);
    fetched = offered = null;
    steps.textContent = "";
    acceptBtn.hidden = true;
    acceptBtn.textContent = "Accept this key and test the login";
    applyBtn.hidden = true;
    applyBtn.textContent = "Apply these choices";
    proposal = null;
  }
  // step adds a line to the connection's steps (text only: what the system sent is in it
  // only as names the unit checked).
  function step(text, cls) { return steps.appendChild(el("p", cls || "", text)); }
  function markOf(list, name) {
    var c = (catalogue || []).filter(function (x) { return x.list === list && x.name === name; })[0];
    return c ? c.mark : "";
  }
  // offerText is what the system offers, kind by kind: the names the unit has (retired ones
  // marked), and how many it does not have.
  function offerText(o) {
    return [["kex", "key exchange"], ["hostkeys", "host keys"], ["ciphers", "ciphers"], ["macs", "MACs"]].map(function (k) {
      var names = (o && o[k[0]]) || [];
      var known = names.filter(function (n) { return markOf(k[0], n); });
      var words = known.map(function (n) { return markOf(k[0], n) === "default" ? n : n + " (" + markOf(k[0], n) + ")"; });
      if (known.length < names.length) words.push((names.length - known.length) + " the unit does not have");
      return k[1] + ": " + (words.join(", ") || "none");
    }).join("; ");
  }
  function formFields() {
    return { type: field("sys_type").value, name: field("sys_name").value.trim(), host: field("sys_host").value, tcp_port: field("sys_tcp_port").value,
      username: field("sys_user").value, domain: field("sys_domain").value, view_only: field("sys_view_only").checked, ssh_port: field("sys_ssh_port").value,
      log: field("sys_log").checked, idle: field("sys_idle").value, alerts: field("sys_alerts") ? field("sys_alerts").value : "",
      key: field("sys_key").value, present: field("sys_show").value, proxy_port: field("sys_proxy_port").value, open_min: field("sys_open_min").value };
  }
  // drawKeyChoices fills "Key for logging in", current chosen.
  function drawKeyChoices(current) {
    var sel = field("sys_key");
    sel.textContent = "";
    var value = "";
    L.keyChoices(keys, current).forEach(function (c) {
      var o = el("option", "", c.text);
      o.value = c.value;
      o.disabled = c.disabled;
      if (c.selected) value = c.value;
      sel.appendChild(o);
    });
    sel.value = value;
  }
  // dirty says whether the form holds what is not saved.
  function dirty() {
    var v = byN(editing);
    if (!v || field("sys_type").value !== (v.protocol || "ssh")) return true;
    if (field("sys_password").value || field("sys_pw_clear").checked) return true;
    var saved = { kex: [], ciphers: [], macs: [], hostkeys: [] };
    Object.keys(saved).forEach(function (k) {
      saved[k] = ((v.algorithms && v.algorithms[k]) || []).filter(function (n) { return markOf(k, n); });
    });
    var now = L.systemBody(formFields(), editing, readAlgos()), was = L.systemBody(L.systemForm(v), editing, saved);
    return !!(now.error || was.error) || JSON.stringify(now.body) !== JSON.stringify(was.body);
  }
  // save keeps the form: the definition, then the credentials typed. The system's number, or
  // 0 when something was refused (said in the form).
  async function save() {
    var n = editing || Number(field("sys_n").value);
    if (!form.reportValidity()) return 0; // a number out of range: its sub-tab is opened (invalid, below)
    var made = L.systemBody(formFields(), n, readAlgos());
    if (made.error) { refused(made.error); return 0; }
    var r;
    if (editing) {
      r = await call("PUT", "/api/systems/" + n, made.body);
    } else {
      made.body.n = n;
      r = await call("POST", "/api/systems", made.body);
    }
    if (r.error) { refused(r.error); return 0; }
    show("sys-form-error", "");
    delete tested[n]; // the test was of what was there before
    editing = n; // defined now: a failure below leaves the form on it
    if (r.data && r.data.n) systems = systems.filter(function (x) { return x.n !== n; }).concat([r.data]);
    var goes = made.body, pin = shownPin;
    if (goes.screen) {
      goes = Object.assign({}, goes, { screen: Object.assign({}, goes.screen, shownScreen) });
      pin = shownCert;
    }
    var sec = made.body.protocol && !made.body.screen ? null : L.secretBody({ password: field("sys_password").value, pw_clear: field("sys_pw_clear").checked },
      L.shownOf(goes, pin));
    if (sec) {
      var s2 = await call("PUT", "/api/systems/" + n + "/secret", sec);
      if (s2.error) { await load(n); refused("The system was saved, but not its password: " + s2.error); return 0; }
      if (s2.data && s2.data.n) systems = systems.filter(function (x) { return x.n !== n; }).concat([s2.data]);
      field("sys_password").value = "";
      field("sys_pw_clear").checked = false;
    }
    return n;
  }

  // drawSaved is what the form shows of the system being there already, or not yet.
  function drawSaved(v) {
    document.getElementById("sys-title").textContent = v ? "Change system " + L.portLabel(v.n, "system") : "Add system";
    field("sys_n").disabled = !!v;
    field("sys_pw_clear").disabled = !(v && v.password_set);
    document.getElementById("sys-pw-state").textContent = v && v.login_lost ? "(the saved password or key cannot be read on this unit: enter it again)" : v && v.password_set ? "(saved: type a new one to replace it)" : "(none saved)";
    document.getElementById("sys-delete").hidden = !v;
  }
  // drawType chooses how the system is reached. One the form has no choice for (Telnet where
  // the unit's software has none, or a newer con-ng's) is said as it is, and sent as it is:
  // the unit refuses it.
  function drawType(type) {
    var sel = field("sys_type");
    sel.querySelectorAll("option").forEach(function (o) { if (o.dataset.extra) o.remove(); });
    var there = false;
    sel.querySelectorAll("option").forEach(function (o) { there = there || o.value === type; });
    if (!there) {
      var o = el("option", "", type === "telnet" ? "Telnet (left out of this unit's software)" :
        L.proxied({ protocol: type }) ? L.proxied({ protocol: type }).name + " (left out of this unit's software)" : type + " (needs a newer con-ng)");
      o.value = type;
      o.dataset.extra = "1";
      sel.appendChild(o);
    }
    sel.value = type;
  }
  // drawExample names the usual port on this unit of the system chosen.
  function drawExample() {
    var n = Number(field("sys_n").value);
    document.getElementById("sys-port-usual").textContent = n ? String(3000 + n) : "3101";
  }
  function openForm(v) {
    editing = v ? v.n : 0;
    form.reset();
    show("sys-form-error", "");
    var sel = field("sys_n");
    sel.textContent = "";
    for (var n = 101; n <= 116; n++) {
      if (v ? n !== v.n : byN(n)) continue;
      var o = el("option", "", L.portLabel(n, "system"));
      o.value = String(n);
      sel.appendChild(o);
    }
    sel.value = v ? String(v.n) : (sel.firstChild ? sel.firstChild.value : "");
    var f = L.systemForm(v);
    drawType(f.type);
    held = "";
    field("sys_name").value = f.name;
    field("sys_host").value = f.host;
    field("sys_tcp_port").value = f.tcp_port;
    field("sys_user").value = f.username;
    field("sys_domain").value = f.domain || "";
    field("sys_view_only").checked = !!f.view_only;
    shownScreen = v && v.screen ? { sec: v.screen.sec, tls: v.screen.tls } : null;
    field("sys_password").value = "";
    field("sys_pw_clear").checked = false;
    drawSaved(v);
    drawKeyChoices(f.key);
    field("sys_ssh_port").value = f.ssh_port;
    field("sys_show").value = f.present || "link";
    field("sys_proxy_port").value = f.proxy_port || "";
    field("sys_open_min").value = f.open_min || "60";
    drawExample();
    field("sys_idle").value = f.idle;
    field("sys_log").checked = f.log;
    if (field("sys_alerts")) field("sys_alerts").value = f.alerts;
    SLCUI.refresh(form);
    drawAlgos(v && v.algorithms);
    drawKey(v);
    drawKind();
    drawConn();
    tabs.showTab(firstTab());
    form.hidden = false;
    draw();
    field("sys_name").focus();
  }
  function closeForm() {
    editing = null;
    // What was typed for credentials does not stay in the page.
    field("sys_password").value = held = "";
    form.hidden = true;
    draw();
  }

  // Another protocol: its usual port, unless another than the usual one was chosen.
  field("sys_type").addEventListener("change", function () {
    var type = field("sys_type").value, port = field("sys_tcp_port");
    if (!port.value || ["22", "23", "80", "443", "5900", "3389"].indexOf(port.value) >= 0) port.value = L.defaultPort(type);
    // What stands for the login of a protocol that has none, such as tls(no-login), is no user name.
    if (type === "ssh" && /\(no-login\)$/.test(field("sys_user").value)) field("sys_user").value = "";
    drawKind();
    tabs.showTab(firstTab());
  });
  // What the connection's line and the sub-tabs' marks say follows what is typed and ticked.
  ["input", "change"].forEach(function (ev) {
    form.addEventListener(ev, function () { if (editing !== null) { drawLegacy(); drawPresent(); drawConn(); } });
  });
  document.getElementById("sys-log-read").addEventListener("click", function () { if (editing) SLCUI.openLog(editing); });
  // The browser refuses a number out of range, and can only show it where it is in view.
  form.addEventListener("invalid", function (ev) {
    var pane = ev.target.closest("[data-pane]");
    if (pane && pane.closest("[data-tabs]") === tabs) tabs.showTab(pane.dataset.pane);
  }, true);
  field("sys_n").addEventListener("change", drawExample);

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    if (editing === null) return;
    if (!await save()) return;
    closeForm();
    load(null);
  });

  // First connection (no key accepted) or Test connection: on the saved definition (the
  // form is saved first if it changed), the system is asked what it offers, what it needs
  // is set and ticked, its key is shown; an accepted key that is the same goes straight to
  // the login test, another one waits for an administrator's accept.
  connectBtn.addEventListener("click", async function () {
    if (editing === null) return;
    steps.textContent = "";
    acceptBtn.hidden = applyBtn.hidden = true;
    fetched = proposal = shownCert = null;
    acceptBtn.textContent = "Accept this key and test the login";
    var n = editing;
    if (dirty()) {
      step("Saving the form first…");
      if (!(n = await save())) { step("Not saved, so nothing was tested: see above.", "error"); return; }
      drawSaved(byN(n));
      drawConn();
    }
    if (L.proxied(byN(n))) { await lookAt(n); return; }
    step("Asking the system what it offers…");
    await connectTo(n);
  });
  // lookAt connects to a device that is reached through a port of this unit: is it there, and
  // which certificate does it show? What it shows is accepted only as it was shown.
  var offered = null;
  async function lookAt(n) {
    step("Connecting to the device…");
    var r = await call("POST", "/api/systems/" + n + "/cert/fetch", {});
    await refresh(n);
    if (editing !== n) return;
    if (r.error) { step(r.error, "error"); result(n, false, r.error); return; }
    var a = r.data || {};
    if (!a.shown) { step("The device answers."); result(n, true); return; }
    var today = new Date().toISOString().slice(0, 10);
    L.certLines(a.shown, today).forEach(function (l) { step(l.text, l.warn ? "warn" : ""); });
    if (a.same) { step("It is the certificate accepted before."); result(n, true); return; }
    if (a.accepted && a.accepted.sha384 === a.shown.sha384) {
      step("It is the certificate accepted before, with another version of SSL or TLS than then (" + a.accepted.tls + "). Accept it only if you know why.", "warn");
    } else if (a.accepted) {
      step("This is not the certificate accepted before (SHA-384 " + a.accepted.sha384 + "). Accept it only if you know why the device's certificate changed (a replaced device, a new certificate).", "warn");
    } else {
      step("Accept it only if it is the device's own.");
    }
    result(n, false, a.accepted ? "its certificate is not the accepted one." : "its certificate is not accepted yet.");
    offered = { n: n, body: { sha384: a.shown.sha384, tls: a.shown.tls, place: a.place } };
    acceptBtn.textContent = "Accept this certificate";
    acceptBtn.hidden = false;
  }
  async function acceptShown() {
    var c = offered;
    offered = null;
    acceptBtn.hidden = true;
    var r = await call("POST", "/api/systems/" + c.n + "/cert/accept", c.body);
    if (r.error) { step(r.error, "error"); return; }
    systems = systems.map(function (x) { return x.n === c.n ? r.data : x; });
    step("Accepted.");
    drawCertNow(r.data);
    result(c.n, true);
    draw();
  }
  applyBtn.addEventListener("click", async function () {
    if (!proposal || proposal.n !== editing) return;
    var p = proposal;
    proposal = null;
    applyBtn.hidden = true;
    step("Applying these choices…");
    await connectTo(p.n, p.body);
  });
  // refresh reads the definitions again, and the form's Algorithms boxes from system n's.
  async function refresh(n) {
    var r = await call("GET", "/api/systems");
    if (r.error || !Array.isArray(r.data)) return;
    systems = r.data;
    var v = byN(n);
    if (v && editing === n) { drawAlgos(v.algorithms); drawKeyNow(v); drawCertNow(v); drawConn(); }
    draw();
  }
  function choicesText(list) {
    return list.map(function (x) { return x.list + " " + x.name + (x.legacy ? " (legacy (insecure))" : ""); }).join(", ");
  }
  // connectTo asks the system (body: a proposal applied); the definition is read again
  // whatever the outcome: the route may have saved what it set even when it then failed.
  async function connectTo(n, body) {
    var r = await call("POST", "/api/systems/" + n + "/connect", body);
    await refresh(n);
    if (r.error) { step(r.error, "error"); result(n, false, r.error); return; }
    var a = r.data || {};
    step("The system: " + (a.software || "(no name)"));
    step("It offers: " + offerText(a.offer));
    if (a.proposed) {
      if (a.proposed.length) {
        step("The system now offers nothing the saved choices share for " +
          a.proposed.map(function (x) { return x.list; }).join(", ") + ". Proposed: " + choicesText(a.proposed) +
          ". A device does not normally lose its stronger choices: check the device before applying these.", "warn");
      }
      if (a.key_gone) step(a.key_note || "the system no longer offers the kind of host key accepted for it", "warn");
      step("Applying ends the sessions open on this system.", "warn");
      proposal = { n: n, body: { apply: a.proposed, remove_key: !!a.key_gone, base: a.base } };
      applyBtn.hidden = false;
      result(n, false, "the system no longer offers what was chosen for it.");
      return;
    }
    if (a.set && a.set.length) {
      step("Set from what it offers, and saved: " + choicesText(a.set),
        a.set.some(function (x) { return x.legacy; }) ? "warn" : "");
    }
    if (!a.fingerprint) return;
    // The fingerprint in full only where the administrator decides (none accepted yet, or
    // another key); the accepted key's in the line's tooltip (E-34).
    if (a.accepted && a.same) {
      step("Its host key is the one accepted.").title = a.key_type + " " + a.fingerprint;
      await testLogin(n);
      return;
    }
    step("Its host key: " + a.key_type + " " + a.fingerprint);
    if (a.accepted) {
      step("This is not the key accepted before. Accept it only if you know why the system's key changed (a replaced device, a new key).", "warn");
      result(n, false, "its host key is not the one accepted.");
    } else {
      step("Accept it only if it is the system's own (on the system: the command that shows its SSH key's fingerprint).");
    }
    fetched = { n: n, fingerprint: a.fingerprint };
    acceptBtn.hidden = false;
  }
  acceptBtn.addEventListener("click", async function () {
    if (offered && offered.n === editing) { await acceptShown(); return; }
    if (!fetched || fetched.n !== editing) return;
    var n = fetched.n;
    var r = await call("POST", "/api/systems/" + n + "/hostkey/accept", { fingerprint: fetched.fingerprint });
    acceptBtn.hidden = true;
    if (r.error) { step(r.error, "error"); return; }
    systems = systems.map(function (x) { return x.n === n ? r.data : x; });
    delete tested[n];
    drawKeyNow(r.data);
    drawConn();
    fetched = null;
    draw();
    await testLogin(n);
  });
  async function testLogin(n) {
    step("Testing the login…");
    var r = await call("POST", "/api/systems/" + n + "/test");
    if (r.error) { step(r.error, "error"); result(n, false, r.error); return; }
    var t = r.data;
    result(n, !!(t.in_use || t.ok), t.reason);
    if (t.in_use) step("The system is in use: its connection is open, and people are on it.");
    else if (t.ok && t.how === "none") step("The system let the unit in without checking a password or key.", "warn");
    // The password asked for after the key: the key refused, or accepted and not enough (a
    // device asking for both); the words hold in both cases.
    else if (t.ok && t.key_refused) step("The login works with the password; the system asked for it after the key " + t.key + ".", "warn");
    // A key offered and no password asked for: whether the system checked the key (or took
    // "none") the unit's client does not say reliably, so the words say what is known.
    else if (t.ok && t.how === "key") step("The login works (the unit offered the key " + (t.key || "") + "; the system did not ask for the password).");
    else if (t.ok) step("The login works (with the password).");
    else step("The login failed: " + t.reason, "error");
  }
  document.getElementById("sys-delete").addEventListener("click", async function () {
    if (!editing) return;
    var v = byN(editing);
    if (!confirm("Remove system " + L.portLabel(editing, "system") + (v ? " (" + v.name + ")" : "") + (L.proxied(v) ? "? It is closed at once, and no user keeps it." : "? Its saved password is deleted (its key stays under Keys), its sessions end, and no user keeps it. Its log is set aside in the log storage for an administrator to keep or delete: a system defined later at " + L.portLabel(editing, "system") + " does not show it."))) return;
    var r = await call("DELETE", "/api/systems/" + editing);
    if (r.error) { show("sys-form-error", r.error); return; }
    closeForm();
    load(null);
  });
  document.getElementById("sys-add").addEventListener("click", function () { openForm(null); });
  document.getElementById("key-add").addEventListener("click", openKeyForm);
  document.getElementById("key-cancel").addEventListener("click", closeKeyForm);
  document.getElementById("key-public-close").addEventListener("click", function () { document.getElementById("key-public").hidden = true; });
  [["key-copy-one", "Copy (one line)", "oneLine"], ["key-copy-wrapped", "Copy (wrapped lines)", "wrapped"],
    ["key-copy-ssh2", "Copy (SSH2 block)", "ssh2"]].forEach(function (b) {
    var btn = document.getElementById(b[0]);
    btn.addEventListener("click", function () { copyForm(btn, b[1], b[2]); });
  });
  keyField("key_paste").addEventListener("change", function () {
    var paste = keyField("key_paste").checked;
    document.getElementById("key-paste-box").hidden = !paste;
    keyField("key_type").disabled = paste;
    if (!paste) keyField("key_private").value = "";
  });
  keyForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var made = L.keyBody({ name: keyField("key_name").value.trim(), paste: keyField("key_paste").checked,
      type: keyField("key_type").value, private_key: keyField("key_private").value });
    if (made.error) { show("key-form-error", made.error); return; }
    var r = await call("POST", "/api/system-keys", made.body);
    if (r.error) { show("key-form-error", r.error); return; }
    closeKeyForm();
    if (made.body.type) {
      waiting = made.body.name;
      await loadKeys();
      return;
    }
    await loadKeys();
    if (keyByName(made.body.name)) showPublic(keyByName(made.body.name));
  });
  document.getElementById("sys-cancel").addEventListener("click", closeForm);
  SLCSettings.loaders.systems = load;
})();

// The Recovery (TFTP) tab of Settings (administrators): the recovery TFTP store's setting, the
// device account's password and keys, and the store's files. The unit applies a setting a
// moment after it is saved, so the store is asked about again until it agrees.
(function () {
  var pane = document.getElementById("recovery");
  if (!pane || !SLCSettings) return;
  var L = SLC;
  var form = document.getElementById("rec-form");
  var list = document.getElementById("rec-files");
  var file = document.getElementById("rec-upload-file");
  var go = document.getElementById("rec-upload");
  var cfg = null;  // the setting and the store, as the unit last said
  var tries = 0;   // how often the store has been asked about again
  var timer = null;
  // The form may be saved only once it holds the unit's setting: saved before, it would turn
  // things off, and its empty keys box would clear the stored keys.
  var filled = false, wasKeys = "";
  function ready(on) {
    filled = on;
    form.querySelector("button[type=submit]").disabled = !on;
  }
  ready(false);

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function field(f, name) { return f.elements.namedItem(name); }
  // say puts text (or nothing) into the element of that id; an error's is hidden when empty.
  function say(id, text) {
    var e = document.getElementById(id);
    e.textContent = text || "";
    if (/error$|banner$/.test(id)) e.hidden = !text;
  }
  async function call(method, path, body) {
    var opts = { method: method, credentials: "same-origin", cache: "no-store", headers: {} };
    if (body instanceof FormData) opts.body = body;
    else if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp;
    try { resp = await fetch(path, opts); } catch (e) { return { error: "The unit did not answer.", lost: true }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    var data = null;
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data };
  }

  // show draws what is not typed into: the banner, the store's room, whether a password is set.
  function show(c) {
    cfg = c;
    var s = c.store || {};
    say("rec-banner", L.recoveryBanner(c));
    say("rec-pw-state", c.sftp_password_set ? "(a password is set)" : "(no password is set)");
    if (s.mounted) say("rec-usage", L.formatBytes(s.used) + " used, " + L.formatBytes(s.free) + " free of " + L.formatBytes(s.total));
    else if (!c.enabled) say("rec-usage", "The store is off: turn it on to see its files.");
    else if (tries < 15) say("rec-usage", "The store is being prepared.");
    else say("rec-usage", "The store is not there: is there " + (SLCUI.offered("log-drive") ? "a log drive in the unit?" : "a log card in the unit, or a prepared internal USB drive?"));
    if (!timer && !!s.mounted !== !!c.enabled && tries < 15) {
      timer = setTimeout(function () { timer = null; tries++; refresh(); }, 2000);
    }
  }
  function fillSettings(c) {
    field(form, "rec_enabled").checked = !!c.enabled;
    field(form, "rec_eth0").checked = c.listen.indexOf("eth0") >= 0;
    field(form, "rec_eth1").checked = c.listen.indexOf("eth1") >= 0;
    field(form, "rec_cap").value = String(c.size_cap_mib);
    field(form, "rec_slow").checked = !!c.slow_clients;
    field(form, "rec_upload").checked = !!c.tftp_upload;
    field(form, "rec_sftp").checked = !!c.sftp_enabled;
    account();
  }
  function account() { document.getElementById("rec-account").hidden = !field(form, "rec_sftp").checked; }
  field(form, "rec_sftp").addEventListener("change", account);
  function fillKeys(c) { field(form, "rec_keys").value = wasKeys = c.sftp_keys.join("\n"); }

  function draw(files) {
    list.textContent = "";
    files.forEach(function (f) {
      var tr = el("tr");
      tr.appendChild(el("td", "name", f.name));
      tr.appendChild(el("td", "", L.formatBytes(f.size)));
      tr.appendChild(el("td", "", new Date(f.mod).toLocaleString()));
      var acts = el("td");
      if (L.downloadable(f.name)) {
        var a = el("a", "", "Download");
        a.href = "/api/recovery/files/" + encodeURIComponent(f.name);
        a.setAttribute("download", f.name);
        acts.appendChild(a);
        acts.appendChild(document.createTextNode(" "));
      }
      var del = el("button", "plain small", "Delete");
      del.type = "button";
      del.addEventListener("click", function () { remove(f.name); });
      acts.appendChild(del);
      tr.appendChild(acts);
      list.appendChild(tr);
    });
  }
  async function listFiles() {
    if (!cfg || !cfg.store || !cfg.store.mounted) { draw([]); return; }
    var r = await call("GET", "/api/recovery/files");
    if (r.error) { say("rec-file-error", r.error); return; }
    draw(Array.isArray(r.data) ? r.data : []);
  }
  // state asks for the setting and the store's state and shows them; false if it got none.
  async function state() {
    var r = await call("GET", "/api/recovery");
    if (r.error) { say("rec-error", r.error); return false; }
    if (!r.data || !r.data.listen) return false;
    show(r.data);
    return true;
  }
  // refresh asks for the store's state and files; what is typed in the form is left alone.
  async function refresh() {
    if (await state()) await listFiles();
  }
  // load fills the form as soon as the setting is there, before the files are asked for
  // (which may take a while), and only then lets it be saved.
  async function load() {
    ["rec-error", "rec-file-error", "rec-state", "rec-file-note"].forEach(function (id) { say(id, ""); });
    field(form, "rec_password").value = "";
    ready(false);
    tries = 0;
    if (!(await state())) return;
    fillSettings(cfg);
    fillKeys(cfg);
    ready(true);
    await listFiles();
  }

  // One Save: the settings, then a password typed and keys changed (while scp/sftp is ticked).
  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    if (!filled) return;
    say("rec-error", ""); say("rec-state", "");
    var cap = String(field(form, "rec_cap").value).trim(), sftp = field(form, "rec_sftp").checked;
    if (!/^[0-9]+$/.test(cap)) { say("rec-error", "The size is a whole number of MiB, 16 to 4096."); return; }
    var listen = ["eth0", "eth1"].filter(function (n) { return field(form, "rec_" + n).checked; });
    var word = field(form, "rec_password").value, keys = field(form, "rec_keys").value;
    var steps = [["", { enabled: field(form, "rec_enabled").checked, listen: listen, size_cap_mib: Number(cap),
      slow_clients: field(form, "rec_slow").checked, tftp_upload: field(form, "rec_upload").checked, sftp_enabled: sftp }, fillSettings]];
    if (sftp && word) steps.push(["/sftp-password", { password: word }, function () { field(form, "rec_password").value = ""; }]);
    if (sftp && keys !== wasKeys) steps.push(["/sftp-keys", { keys: keys.split("\n") }, fillKeys]);
    for (var i = 0; i < steps.length; i++) {
      var r = await call("PUT", "/api/recovery" + steps[i][0], steps[i][1]);
      if (r.error) { say("rec-error", (i ? "Not all of it was saved: " : "") + r.error); return; }
      tries = 0;
      show(r.data);
      steps[i][2](r.data);
    }
    say("rec-state", "Saved.");
    await listFiles();
  });

  async function remove(name) {
    if (!confirm("Delete " + name + " from the store?")) return;
    say("rec-file-error", ""); say("rec-file-note", "");
    var r = await call("DELETE", "/api/recovery/files/" + encodeURIComponent(name));
    if (r.error) say("rec-file-error", r.error);
    await refresh();
  }
  file.addEventListener("change", function () {
    go.disabled = !file.files.length;
    say("rec-file-error", ""); say("rec-file-note", "");
  });
  go.addEventListener("click", async function () {
    if (!file.files.length) return;
    var f = file.files[0];
    go.disabled = true;
    say("rec-file-error", ""); say("rec-file-note", "");
    await refresh(); // the room there is now: devices write to the store too
    var s = cfg && cfg.store;
    if (s && s.mounted && f.size > s.free) {
      say("rec-file-error", f.name + " is " + L.formatBytes(f.size) + ": the store has only " + L.formatBytes(s.free) + " free.");
      go.disabled = false;
      return;
    }
    var body = new FormData();
    body.append("file", f, f.name);
    say("rec-file-note", "Uploading " + f.name + "...");
    var r = await call("POST", "/api/recovery/files", body);
    say("rec-file-note", "");
    if (r.error) {
      // A file too big for the store may end with the connection closed and no answer.
      say("rec-file-error", r.lost ? "Upload failed: the store may be full." : r.error);
      go.disabled = false;
    } else {
      file.value = "";
      say("rec-file-note", "Uploaded " + f.name + ".");
    }
    await refresh();
  });
  SLCSettings.loaders.recovery = load;
})();

// Settings, Alerts, SNMP traps (administrators).
(function () {
  var L = SLC;
  var form = document.getElementById("snmp-form");
  if (!form || !SLCSettings) return;
  var el = form.elements;
  var err = document.getElementById("snmp-error");
  function say(t) { err.textContent = t || ""; err.hidden = !t; }
  async function call(method, url, body) {
    var opts = { method: method, credentials: "same-origin", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp, data = null;
    try { resp = await fetch(url, opts); } catch (e) { return { error: "The unit did not answer." }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data || {} };
  }
  function status(s) {
    document.getElementById("snmp-keys").textContent = L.snmpKeysText(s);
    document.getElementById("snmp-engine").textContent = s.engine_id;
    document.getElementById("snmp-state").textContent = L.snmpStateText(s);
  }
  function show(s) {
    el.namedItem("snmp_on").checked = !!s.on;
    el.namedItem("snmp_receivers").value = (s.receivers || []).join(", ");
    SLCUI.refresh(form);
    el.namedItem("snmp_user").value = s.user || "";
    el.namedItem("snmp_auth").value = el.namedItem("snmp_priv").value = "";
    L.snmpEvents.forEach(function (e) { el.namedItem("snmp_" + e).checked = (s.events || []).indexOf(e) >= 0; });
    status(s);
    was = body();
    changed();
  }
  // body is what Save sends; was, what is saved. A test goes with the saved settings: changed
  // ones are saved first.
  var was = null, test = document.getElementById("snmp-test");
  function body() {
    var f = {};
    ["receivers", "user", "auth", "priv"].forEach(function (k) { f[k] = el.namedItem("snmp_" + k).value; });
    ["on"].concat(L.snmpEvents).forEach(function (k) { f[k] = el.namedItem("snmp_" + k).checked; });
    return L.snmpBody(f);
  }
  function dirty() { return !!was && JSON.stringify(body()) !== JSON.stringify(was); }
  function changed() { test.textContent = dirty() ? "Save and send a test trap" : "Send a test trap"; }
  ["input", "change"].forEach(function (ev) { form.addEventListener(ev, changed); });
  async function load() {
    var r = await call("GET", "/api/snmp");
    if (r.error) { say(r.error); return; }
    say("");
    show(r.data);
  }
  async function save() {
    var r = await call("PUT", "/api/snmp", body());
    if (r.error) { say(r.error); return false; }
    say("");
    show(r.data);
    document.getElementById("snmp-state").textContent = "Saved. " + L.snmpStateText(r.data);
    return true;
  }
  form.addEventListener("submit", function (ev) { ev.preventDefault(); return save(); });
  test.addEventListener("click", async function () {
    if (dirty() && !await save()) return;
    var r = await call("POST", "/api/snmp/test");
    if (r.error) { say(r.error); return; }
    say("");
    status(r.data);
    document.getElementById("snmp-state").textContent = "A test trap was sent with the saved settings; SNMP does not tell whether it arrived.";
  });
  SLCSettings.also("alerts", load);
})();

// Settings, Alerts, Snapshots: the alert snapshots (administrators).
(function () {
  var L = SLC;
  var form = document.getElementById("auto-form");
  if (!form || !SLCSettings) return;
  var el = form.elements;
  var err = document.getElementById("auto-error");
  var fields = ["lines", "seconds", "keep"];
  document.querySelector("#setup [data-tab=automation]").textContent = L.snapshotNames.tab;
  document.getElementById("auto-name").textContent = L.snapshotNames.many;
  function say(t) { err.textContent = t || ""; err.hidden = !t; }
  async function call(method, body) {
    var opts = { method: method, credentials: "same-origin", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp, data = null;
    try { resp = await fetch("/api/automation", opts); } catch (e) { return { error: "The unit did not answer." }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data };
  }
  function show(s, saved) {
    el.namedItem("snap_on").checked = s.on;
    fields.forEach(function (k) { el.namedItem("snap_" + k).value = s[k]; });
    document.getElementById("auto-state").textContent = (saved ? "Saved. " : "") + L.snapshotState(s, SLCUI.offered);
    document.getElementById("auto-reach").textContent = L.snapshotReach(s.after);
  }
  async function load() {
    var r = await call("GET");
    say(r.error);
    if (r.data) show(r.data.snapshots);
  }
  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var f = { on: el.namedItem("snap_on").checked };
    fields.forEach(function (k) { f[k] = el.namedItem("snap_" + k).value; });
    var b = L.snapshotBody(f);
    if (b.error) { say(b.error); return; }
    var r = await call("PUT", b);
    say(r.error);
    if (r.data) show(r.data.snapshots, true);
  });
  SLCSettings.also("alerts", load);
})();

// The UPS tab of Settings: a UPS at a NUT server (administrators).
(function () {
  var L = SLC;
  var form = document.getElementById("ups-form");
  if (!form || !SLCSettings) return;
  var filled = false, asking = 0, seen = {};
  var texts = ["server", "port", "name", "link", "user", "password"], boxes = ["on", "feeds", "clear_password"];
  var numbers = ["alert_percent", "alert_minutes", "percent", "minutes", "wait"];
  function id(x) { return document.getElementById(x); }
  function field(n) { return form.elements.namedItem(n); }
  function say(t) { id("ups-error").textContent = t || ""; id("ups-error").hidden = !t; }
  async function call(method, path, body) {
    var opts = { method: method, credentials: "same-origin", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp, data = null;
    try { resp = await fetch("/api/ups" + path, opts); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data };
  }
  // shape shows what counts: a UPS's fields once it is followed, the alerts and the shutdown once
  // one is, the shutdown's numbers once it is on.
  var saved = null; // the setting as the unit last said
  function shape() {
    var any = false;
    [1, 2].forEach(function (n) {
      var on = field("u" + n + "_on").checked, e = saved && saved.entries[n - 1];
      any = any || on;
      id("ups-more-" + n).hidden = !on;
      id("ups-clear-" + n).hidden = field("u" + n + "_link").value !== "clear";
      var differs = !e || field("u" + n + "_password").value !== "" || !!e.clear_password !== (e.link === "clear" && field("u" + n + "_clear_password").checked) ||
        ["server", "port", "name", "link", "user"].some(function (k) { return field("u" + n + "_" + k).value.trim() !== String(e[k]); });
      id("ups-try-" + n).disabled = differs;
      id("ups-try-" + n).title = differs ? "Save first: the test uses the saved setting" : "";
      id("ups-first-" + n).hidden = !differs;
    });
    id("ups-rest").hidden = !any;
    id("ups-when").hidden = !field("shutdown").checked;
  }
  ["input", "change"].forEach(function (ev) { form.addEventListener(ev, function () { if (filled) shape(); }); });
  // A field refused is shown, whatever hides it: by the browser (a number out of range) or here.
  form.addEventListener("invalid", function (ev) { open(ev.target); }, true);
  function open(e) { for (; e && e !== form; e = e.parentNode) if (/^ups-(more|rest|when)/.test(e.id)) e.hidden = false; }
  function refused(t) {
    say(t);
    var m = /for the (alert|shutdown)|before the (shutdown)/.exec(t);
    if (m) open(m[1] === "alert" ? field("alert_percent") : field("percent"));
  }
  // status draws all but the form's fields, which may be being typed in.
  function status(v) {
    saved = v;
    var down = L.upsDown(v.down);
    id("ups-down").hidden = !down;
    id("ups-down-text").textContent = down;
    id("ups-stop").hidden = v.down.phase !== "wait";
    id("ups-allow").hidden = !v.down.stopped;
    var warn = id("ups-warn"), all = L.upsWarnings(v);
    warn.textContent = "";
    all.forEach(function (t) { var li = document.createElement("li"); li.textContent = t; warn.appendChild(li); });
    warn.hidden = !all.length;
    [1, 2].forEach(function (n) {
      var e = v.entries[n - 1];
      id("ups-state-" + n).textContent = e ? L.upsState(e) : "";
      id("ups-pw-" + n).textContent = e && e.password_set ? "(one is set)" : "(none is set)";
      id("ups-forget-" + n).hidden = !(e && (e.password_set || e.password_lost));
    });
    shape();
  }
  function fill(v) {
    [1, 2].forEach(function (n) {
      var e = v.entries[n - 1] || { server: "", port: 3493, name: "", link: "tls", user: "", feeds: true };
      e.on = n <= v.entries.length;
      texts.forEach(function (k) { field("u" + n + "_" + k).value = k === "password" ? "" : String(e[k]); });
      boxes.forEach(function (k) { field("u" + n + "_" + k).checked = !!e[k]; });
    });
    L.upsAlerts.forEach(function (k) { field("al_" + k).checked = !!v.alerts[k]; });
    numbers.forEach(function (k) { field(k).value = String(v[k]); });
    field("shutdown").checked = v.shutdown;
    field("again").checked = v.again;
    after();
    status(v);
    filled = true;
  }
  function after() { id("ups-after").textContent = L.upsAfter(field("again").checked); }
  field("again").addEventListener("change", after);
  // It counts down while the tab is looked at.
  async function refresh(turn) {
    if (turn !== asking || id("ups").hidden || id("setup").hidden) return;
    var r = await call("GET", "");
    if (r.data) status(r.data);
    setTimeout(function () { refresh(turn); }, r.data && r.data.down.phase ? 1000 : 5000);
  }
  async function load() {
    say(""); id("ups-saved").textContent = "";
    [1, 2].forEach(function (n) { id("ups-test-" + n).textContent = ""; id("ups-accept-" + n).hidden = true; });
    filled = false; seen = {};
    var turn = ++asking, r = await call("GET", "");
    if (r.error) { say(r.error); return; }
    fill(r.data);
    setTimeout(function () { refresh(turn); }, 5000);
  }
  async function act(method, path, body, done) {
    say(""); id("ups-saved").textContent = "";
    var r = await call(method, path, body);
    if (r.error) { say(r.error); return null; }
    status(r.data);
    id("ups-saved").textContent = done;
    return r.data;
  }
  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    if (!filled) return; // it would turn things off
    var f = { ups: [], alerts: {}, shutdown: field("shutdown").checked, again: field("again").checked }, words = [];
    [1, 2].forEach(function (n) {
      var u = {};
      texts.forEach(function (k) { u[k] = field("u" + n + "_" + k).value; });
      boxes.forEach(function (k) { u[k] = field("u" + n + "_" + k).checked; });
      f.ups.push(u);
      if (u.on) words.push(u.password);
    });
    L.upsAlerts.forEach(function (k) { f.alerts[k] = field("al_" + k).checked; });
    numbers.forEach(function (k) { f[k] = field(k).value; });
    var b = L.upsBody(f);
    if (b.error) { refused(b.error); return; }
    var v = await act("PUT", "", b, "Saved.");
    for (var i = 0; v && i < words.length; i++) {
      if (words[i]) v = await act("PUT", "/" + (i + 1) + "/password", { password: words[i] }, "Saved, with the password.");
    }
    if (v) fill(v);
  });
  [1, 2].forEach(function (n) {
    id("ups-try-" + n).addEventListener("click", async function () {
      say("");
      id("ups-accept-" + n).hidden = true;
      id("ups-test-" + n).textContent = "Asking the server, as the setting was last saved...";
      var r = await call("POST", "/" + n + "/test");
      id("ups-test-" + n).textContent = r.error || L.upsTested(r.data);
      var c = r.data && r.data.certificate;
      seen[n] = c && !r.data.accepted ? c.fingerprint : "";
      id("ups-accept-" + n).hidden = !seen[n];
    });
    id("ups-accept-" + n).addEventListener("click", async function () {
      var v = await act("POST", "/" + n + "/accept", { fingerprint: seen[n] }, "The certificate is accepted: the link is encrypted.");
      if (!v) return;
      id("ups-accept-" + n).hidden = true;
      id("ups-test-" + n).textContent = "";
      fill(v);
    });
    id("ups-forget-" + n).addEventListener("click", function () { act("PUT", "/" + n + "/password", { password: "" }, "The password is forgotten."); });
  });
  id("ups-stop").addEventListener("click", function () { act("POST", "/shutdown/stop", undefined, "The shutdown is stopped."); });
  id("ups-allow").addEventListener("click", function () { act("POST", "/shutdown/allow", undefined, "It is allowed again."); });
  SLCSettings.loaders.ups = load;
})();
