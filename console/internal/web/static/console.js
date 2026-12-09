// SPDX-License-Identifier: GPL-2.0-only
// The console page: the strip of port tiles, the open ports as tabs and panes (each a live
// terminal on its own WebSocket, kept connected while hidden), and the settings panel.
// What to show is decided in logic.js (SLC); this file only draws and listens. Every text
// that comes from the server is put in with textContent, never as markup.
"use strict";
(function () {
  var L = SLC;
  var isAdmin = document.body.dataset.role === "admin";
  // What the user may do on port n, as the server says: "watch", "use" or "manage".
  function manages(n) { return !!byN[n] && byN[n].access === "manage"; }
  function watchOnly(n) { return !!byN[n] && byN[n].access === "watch"; }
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
    var ok = function (n) { return Number.isInteger(n) && byN[n] !== undefined; };
    view = L.viewOf(s.view);
    s.order.filter(ok).forEach(function (n) { create(n); });
    mru = (s.mru || []).filter(function (n) { return open[n]; });
    order.forEach(function (n) { if (mru.indexOf(n) < 0) mru.push(n); });
    panes = L.fitPanes((s.panes || []).map(function (n) { return open[n] ? n : null; }), mru, L.paneCount(view));
    layout();
  }

  // --- The strip. ---
  function buildStrip() {
    strip.textContent = "";
    tiles = {};
    built = ports.map(function (p) { return p.n; }).join(",");
    if (ports.length === 0) {
      strip.appendChild(el("p", "noports", isAdmin ?
        "This unit has no serial ports: the I/O board did not load. See /run/slc-fpga.status on the unit." :
        "You have not been given any ports yet: ask an administrator."));
      return;
    }
    ports.forEach(function (p) {
      var t = el("div", "tile");
      var b = el("button", "open");
      b.type = "button";
      b.appendChild(el("span", "num", String(p.n)));
      b.appendChild(el("span", "mark"));
      b.appendChild(el("span", "label"));
      b.appendChild(el("span", "dots"));
      b.appendChild(el("span", "tags"));
      b.addEventListener("click", function () { show(p.n); });
      var g = el("button", "gear", "⚙");
      g.type = "button";
      g.title = "Settings of port " + p.n;
      g.setAttribute("aria-label", g.title);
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
  }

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
    var dots = b.querySelector(".dots");
    if (dots.childElementCount !== p.attached.length || dots.title !== L.who(p)) {
      dots.textContent = "";
      p.attached.forEach(function (a) { dots.appendChild(el("span", "dot via-" + (a.via.indexOf("ssh") === 0 ? "ssh" : "web"))); });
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
    o.status.addEventListener("click", function () { if (o.gone) connect(o); });
    var btns = el("span", "pbtns");
    var gear = el("button", "plain small", "⚙");
    gear.type = "button";
    gear.title = "Settings of this port";
    gear.addEventListener("click", function () { openPanel(n); });
    var keys = el("button", "plain small", "Keys ▾");
    keys.type = "button";
    keys.title = "Keys and sequences for the device: a break, paste slowly, control keys, Cisco, SysRq, the installer's windows, F-keys, any sequence";
    SLCKeys.attach(keys, { send: function (s) { sendText(o, s); }, brk: function () { sendBreak(o); },
      paste: function (lines, delay) { pasteSlowly(o, lines, delay); }, done: function () { o.term.focus(); } });
    o.watchBtn = el("button", "plain small", "👁");
    o.watchBtn.type = "button";
    o.watchBtn.title = "Watch only: what you type is not sent (click again to type)";
    o.watchBtn.addEventListener("click", function () { setWatch(o, !o.watch); o.term.focus(); });
    var speed = el("button", "plain small", "Speed?");
    speed.type = "button";
    speed.title = "Find the device's speed: tries the usual speeds, a Return at each";
    speed.hidden = !manages(n);
    speed.addEventListener("click", function () { findSpeed(n, speed); });
    o.speed = speed;
    var view = el("button", "plain small", "View ▾");
    view.type = "button";
    view.title = "Text size and colours";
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

    o.term = new Terminal({ cursorBlink: true, scrollback: 5000,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "DejaVu Sans Mono", monospace', fontSize: 14 });
    o.fit = new FitAddon.FitAddon();
    o.term.loadAddon(o.fit);
    o.term.open(o.host);
    o.tools = SLCTerm.attach({ term: o.term, host: o.host, n: n, fit: o.fit, button: view,
      label: function () { return byN[n] ? byN[n].name : ""; }, done: function () { o.term.focus(); } });
    o.term.attachCustomKeyEventHandler(function (ev) {
      if (ev.type === "keydown" && ev.ctrlKey && ev.shiftKey && (ev.key === "F" || ev.key === "f")) { o.tools.find(); return false; }
      return true;
    });
    o.term.onData(function (d) { sendText(o, d); });
    SLCKeys.onPaste(o.host, o.term, function (lines, delay) { pasteSlowly(o, lines, delay); });
    o.term.onBinary(function (d) {
      if (!o.ws || o.ws.readyState !== WebSocket.OPEN || o.watch) return;
      var b = new Uint8Array(d.length);
      for (var i = 0; i < d.length; i++) b[i] = d.charCodeAt(i) & 255;
      o.ws.send(b);
    });
    open[n] = o;
    order.push(n);
    mru.push(n);
    connect(o);
    drawOpen(o);
    return o;
  }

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
      SLCKeys.head(m, "On port " + o.n + (p.idle_min ? " · sessions end after " + p.idle_min + " min without typing" : ""));
      if (!p.attached.length) m.appendChild(el("div", "dim", "nobody"));
      p.attached.forEach(function (a) {
        var row = el("div", "sessrow");
        row.appendChild(el("span", "", L.sessionText(a)));
        if (manages(o.n)) {
          var b = SLCKeys.button("Disconnect");
          b.addEventListener("click", async function () {
            if (!confirm("Disconnect " + a.user + " (" + a.via + ") from port " + o.n + "?")) return;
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
    if (!confirm("Find port " + n + "'s speed? It tries " + "9600, 115200, 19200, 38400, 57600, 4800 and 2400, " +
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
    if (!confirm(text + "\n\nSave " + r.best + " as port " + n + "'s speed? (now " + p.settings.baud + ")")) return;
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
    o.speed.hidden = !manages(o.n);
    drawAlert(o.alertBtn, p);
    if (watchOnly(o.n) && !o.watch) setWatch(o, true);
    o.watchBtn.disabled = watchOnly(o.n);
    if (watchOnly(o.n)) o.watchBtn.title = "You may only watch this port";
    var m = L.mark(p);
    setText(o.mark, m.glyph);
    o.mark.className = "pmark st-" + m.cls;
    setText(o.label, p.name ? o.n + " · " + p.name : p.label);
    o.label.classList.toggle("unnamed", !p.name);
    drawTags(o.tags, p.tags, chip);
    setText(o.line, p.off ? "turned off" : p.line);
    var others = p.attached.filter(function (a) { return a.user !== document.body.dataset.user || a.via !== "web"; });
    setText(o.who, others.length ? "with " + others.map(function (a) { return a.user + " (" + a.via + ")"; }).join(", ") : "just you");
    setText(o.tmark, m.glyph);
    o.tmark.className = "tmark st-" + m.cls;
    setText(o.tlabel, p.name ? o.n + " " + p.name : p.label);
    o.tlabel.classList.toggle("unnamed", !p.name);
    o.tab.title = L.tileTitle(p);
  }

  function closePort(n) {
    var o = open[n];
    if (!o) return;
    var ws = o.ws;
    o.ws = null;
    if (ws) ws.close();
    o.tools.detach();
    o.term.dispose();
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
    var o = create(n);
    panes = L.placePanes(panes, mru, L.paneCount(view), n);
    touch(n);
    layout();
    o.term.focus();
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
    document.querySelectorAll(".view").forEach(function (b) {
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
      try { open[n].fit.fit(); } catch (e) { }
    });
  }
  window.addEventListener("resize", refit);

  document.querySelectorAll(".view").forEach(function (b) {
    b.addEventListener("click", function () {
      view = L.viewOf(b.dataset.view);
      panes = L.fitPanes(panes, mru, L.paneCount(view));
      layout();
      if (mru[0] && open[mru[0]]) open[mru[0]].term.focus();
    });
  });

  // --- The settings panel. ---
  function field(name) { return form.elements.namedItem(name); }

  var panelCan = false; // the user manages the port in the panel
  function openPanel(n) {
    var p = byN[n];
    if (!p) return;
    editing = n;
    panelCan = manages(n);
    var f = L.formFromPort(p);
    field("name").value = f.name;
    field("name").placeholder = "port " + n;
    field("on").checked = f.on;
    field("ssh").checked = f.ssh;
    field("log").checked = f.log;
    field("alerts").value = f.alerts;
    SLCUI.refresh(form);
    if (form.querySelector("[data-tabs]").showTab) form.querySelector("[data-tabs]").showTab("port");
    field("idle").value = f.idle;
    field("device").value = f.device;
    suggest();
    ["baud", "data_bits", "parity", "stop_bits", "flow", "ssh_port"].forEach(function (k) { field(k).value = f[k]; });
    Array.prototype.forEach.call(form.elements, function (e) {
      if (e.id !== "panel-cancel" && !e.closest(".tabbar")) e.disabled = !panelCan;
    });
    field("ssh_port").disabled = !panelCan || !f.ssh;
    document.getElementById("panel-save").hidden = !panelCan;
    document.getElementById("panel-note").hidden = panelCan;
    document.getElementById("panel-cancel").textContent = panelCan ? "Cancel" : "Close";
    setText(document.getElementById("panel-title"), "Port " + n + " · " + p.label);
    panelError("");
    panelState(p);
    openTags(p);
    panel.hidden = false;
    (panelCan ? field("name") : document.getElementById("panel-cancel")).focus();
    ports.forEach(drawTile);
  }

  function panelState(p) {
    setText(document.getElementById("panel-state"), L.mark(p).text + " · attached: " + L.who(p) +
      " · last data " + L.ago(p.idle_s));
    drawPanelTags(p);
  }

  // --- The port's tags in the panel (only on the page while the unit is enrolled). ---
  var tagsPane = document.getElementById("panel-tags");
  // drawPanelTags shows the tags the port carries now, as each poll says.
  function drawPanelTags(p) {
    if (!tagsPane) return;
    var on = document.getElementById("tags-on");
    if (!p.tags) { // the unit has left mothership since the page was loaded
      on.textContent = "The unit is no longer enrolled with a mothership.";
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
    if (open[n] && panes.indexOf(n) >= 0) open[n].term.focus();
  }

  document.getElementById("panel-cancel").addEventListener("click", closePanel);

  // Device types, and the alert texts each suggests (GET /api/devices).
  var deviceTypes = [];
  (async function () {
    var resp = await fetch("/api/devices", { credentials: "same-origin" }).catch(function () { return null; });
    if (!resp || !resp.ok) return;
    deviceTypes = await resp.json();
    var sel = field("device");
    deviceTypes.forEach(function (d) {
      var o = document.createElement("option");
      o.value = d.key;
      o.textContent = d.label;
      sel.appendChild(o);
    });
    if (editing && byN[editing]) sel.value = byN[editing].device || "";
    suggest();
  })();
  function addToAlerts(texts) {
    var r = L.addAlerts(field("alerts").value, texts);
    if (r.error) { panelError(r.error); return; }
    panelError("");
    field("alerts").value = r.text;
    SLCUI.refresh(form);
  }
  // suggest shows the device type's texts: the recommended ones in one click, the others
  // (boot loader prompts, "it restarted" lines, texts less sure) one by one.
  function suggest() {
    var box = document.getElementById("suggest");
    var more = document.getElementById("suggest-more");
    var d = deviceTypes.filter(function (x) { return x.key === field("device").value; })[0];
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
  document.getElementById("suggest-add").addEventListener("click", function () {
    var d = deviceTypes.filter(function (x) { return x.key === field("device").value; })[0];
    if (d) addToAlerts(d.default);
  });
  field("device").addEventListener("change", suggest);
  field("ssh").addEventListener("change", function () { field("ssh_port").disabled = !panelCan || !field("ssh").checked; });
  panel.addEventListener("keydown", function (ev) { if (ev.key === "Escape") closePanel(); });

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    if (!panelCan || !editing) return;
    var f = { name: field("name").value.trim(), on: field("on").checked, baud: field("baud").value,
      data_bits: field("data_bits").value, parity: field("parity").value, stop_bits: field("stop_bits").value,
      flow: field("flow").value, ssh: field("ssh").checked, ssh_port: field("ssh_port").value, log: field("log").checked,
      alerts: field("alerts").value, idle: field("idle").value, device: field("device").value };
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
  var logsPort = 0;
  async function getText(path) {
    var resp;
    try { resp = await fetch(path, { credentials: "same-origin", cache: "no-store" }); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.href = "/login"; return { error: "logged out" }; }
    if (!resp.ok) { var d = {}; try { d = await resp.json(); } catch (e) { } return { error: d.error || ("Refused (" + resp.status + ").") }; }
    return { text: await resp.text() };
  }
  async function openLog(n) {
    closePanel();
    var users = document.getElementById("users"); if (users) users.hidden = true;
    var setup = document.getElementById("setup"); if (setup) setup.hidden = true;
    logsPort = n;
    var p = byN[n];
    setText(document.getElementById("logs-title"), "Log · port " + n + (p && p.name ? " · " + p.name : ""));
    var note = document.getElementById("logs-note");
    var sel = document.getElementById("logs-day");
    var pre = document.getElementById("logs-text");
    sel.textContent = ""; pre.textContent = ""; note.hidden = true;
    logsPanel.hidden = false;
    var r = await getText("/api/ports/" + n + "/logs");
    if (r.error) { note.hidden = false; setText(note, r.error); return; }
    var d = JSON.parse(r.text);
    if (!d.storage) { note.hidden = false; setText(note, "This unit has no log storage yet: the logs will be kept on the PC card once it is in use."); }
    else if (!d.enabled) { note.hidden = false; setText(note, "This port is not logged now (its settings). Earlier days are below."); }
    d.days.forEach(function (day) {
      var o = el("option", "", day.day + " (" + L.sizeText(day.bytes) + ")");
      o.value = day.day;
      sel.appendChild(o);
    });
    if (d.days.length) showDay();
    else if (d.storage) { note.hidden = false; setText(note, (note.textContent ? note.textContent + " " : "") + "Nothing logged yet."); }
  }
  async function showDay() {
    var sel = document.getElementById("logs-day");
    var q = document.getElementById("logs-q").value.trim();
    var pre = document.getElementById("logs-text");
    if (!sel.value) return;
    var r = await getText("/api/ports/" + logsPort + "/logs/" + encodeURIComponent(sel.value) + (q ? "?q=" + encodeURIComponent(q) : ""));
    pre.textContent = r.error ? r.error : (r.text || (q ? "Nothing matches." : ""));
    pre.scrollTop = pre.scrollHeight;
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
      SLCKeys.head(m, "Port " + n + " · " + p.label);
      m.appendChild(el("div", "alerttext", L.alertText(p.alert)));
      m.appendChild(el("div", "dim", "the last at " + new Date(p.alert.at).toLocaleString()));
      var row = el("div", "sessrow");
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
    alertsHead.title = with_.map(function (p) { return "port " + p.n + ": " + L.alertText(p.alert); }).join("\n");
  }
  if (alertsHead) alertsHead.addEventListener("click", function (ev) {
    ev.stopPropagation();
    var first = ports.filter(function (p) { return p.alert && p.alert.count; })[0];
    if (first) alertPopup(first.n, alertsHead);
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
  async function pollOnce() {
    var resp;
    try { resp = await fetch("/api/ports", { credentials: "same-origin", cache: "no-store" }); } catch (e) { return; }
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
    if (!started || ports.map(function (p) { return p.n; }).join(",") !== built) buildStrip();
    if (!started) {
      started = true;
      restore();
    }
    draw();
  }
  poll();
  setInterval(poll, 2000);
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
  function count() { return document.querySelectorAll("#strip .tile").length || 16; }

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
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data };
  }

  async function load() {
    var r = await call("GET", "/api/users");
    if (r.error) { show("users-error", r.error); return; }
    show("users-error", "");
    users = r.data;
    draw();
  }

  function draw() {
    list.textContent = "";
    users.forEach(function (u) {
      var tr = el("tr", editing === u.name ? "sel" : "");
      var name = el("td", "name", u.name);
      if (u.must_change) {
        var b = el("span", "badge", "must change password");
        name.appendChild(b);
      }
      tr.appendChild(name);
      tr.appendChild(el("td", "", u.role === "admin" ? "administrator" : "user"));
      var access = u.role === "admin" ? "all" : L.portsText(u.ports);
      if (u.role !== "admin" && u.watch.length) access += " · watch " + L.portsText(u.watch);
      if (u.role !== "admin" && u.manage.length) access += " · manage " + L.portsText(u.manage);
      tr.appendChild(el("td", "", access));
      tr.appendChild(el("td", "", String(u.keys.length)));
      var td = el("td");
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
    if (!adding && editing === me) { delete made.body.role; delete made.body.password; }
    var r = adding ? await call("POST", "/api/users", made.body) : await call("PUT", "/api/users/" + encodeURIComponent(editing), made.body);
    if (r.error) { show("user-error", r.error); return; }
    closeForm();
    load();
  });

  document.getElementById("user-delete").addEventListener("click", async function () {
    if (!editing) return;
    if (!confirm("Remove the user " + editing + "? Their sessions end now.")) return;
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
    var r = await call("PUT", "/api/ssh", { passwords: pwBox.checked });
    if (r.error) { show("users-error", r.error); loadSSH(); }
  });

  // The outside password check: TACACS+ or RADIUS for the web login and SSH.
  var aaaForm = document.getElementById("aaa-form");
  function af(n) { return aaaForm.elements.namedItem(n); }
  function aaaBody() {
    var b = { mode: af("mode").value, servers: af("servers").value.split(",").map(function (x) { return x.trim(); })
      .filter(function (x) { return x !== ""; }), secret: af("secret").value, timeout_s: Number(af("timeout").value) || 3,
      transport: af("transport").value, server_name: af("server_name").value.trim() };
    if (b.mode === "radius" && b.transport === "") b.ma_optional = af("ma_optional").checked;
    if (b.transport === "tls") b.secret = "";
    return b;
  }
  // aaaShape shows what the chosen server type and transport need, and their usual ports.
  function aaaShape() {
    var m = af("mode").value, t = af("transport").value;
    var tls = t === "tls";
    document.getElementById("aaa-tls").hidden = !tls || m === "off";
    document.getElementById("aaa-ma").hidden = !(m === "radius" && !tls);
    af("secret").disabled = tls || m === "off";
    var hint = {
      "radius": "RADIUS: port 1812 (UDP). Microsoft NPS, Cisco ISE, ClearPass.",
      "radiustls": "RadSec: port 2083 (TCP), TLS 1.2 or later (on 1.2 the server must offer ECDHE with AES-GCM and the Extended Master Secret: FIPS mode), the shared secret is not used. Aruba ClearPass 6.7.4 and later; FreeRADIUS. (Cisco ISE and Microsoft NPS do not have it.)",
      "tacacs": "TACACS+: port 49 (TCP). Cisco ISE, ClearPass. Its answers are not protected: a management network you trust end to end.",
      "tacacstls": "TACACS+ over TLS 1.3 (RFC 9887): port 300, or 6049 on Cisco ISE (3.4 patch 2 and later). The shared secret is not used." }[m + (tls ? "tls" : "")];
    document.getElementById("aaa-hint").textContent = hint || "";
  }
  af("mode").addEventListener("change", aaaShape);
  af("transport").addEventListener("change", aaaShape);
  function aaaTLSState(t) {
    document.getElementById("aaa-tls-state").textContent =
      "CA: " + (t.cas.length ? t.cas.join("; ") : "none") + ". The unit's certificate: " +
      (t.cert ? t.cert + " (" + t.names.join(", ") + "), until " + t.expires : "none") +
      (t.pending ? "; a new key's request waits for its certificate" : "") + ".";
  }
  document.getElementById("aaa-request").addEventListener("click", async function () {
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
  document.getElementById("aaa-cert-save").addEventListener("click", async function () {
    var body = { cert: af("cert").value };
    if (af("key").value.trim()) body.key = af("key").value;
    var r = await call("PUT", "/api/aaa/cert", body);
    af("key").value = "";
    document.getElementById("aaa-cert-state").textContent = r.error ? r.error :
      "Saved." + (r.data.warnings.length ? " Note: " + r.data.warnings.join("; ") + "." : "");
    if (!r.error) { af("cert").value = ""; aaaTLSState(r.data.tls); document.getElementById("aaa-csr").hidden = true; }
  });
  document.getElementById("aaa-ca-save").addEventListener("click", async function () {
    var r = await call("PUT", "/api/aaa/ca", { ca: af("ca").value });
    document.getElementById("aaa-cert-state").textContent = r.error ? r.error : "CA saved.";
    if (!r.error) { af("ca").value = ""; aaaTLSState(r.data); }
  });
  async function loadAAA() {
    var r = await call("GET", "/api/aaa");
    if (r.error) return;
    af("mode").value = r.data.mode;
    af("servers").value = r.data.servers.join(", ");
    SLCUI.refresh(aaaForm);
    af("secret").value = "";
    af("secret").placeholder = r.data.secret_set ? "set: leave empty to keep it" : "";
    document.getElementById("aaa-secret-state").textContent = r.data.secret_set ? "(set)" : "";
    af("timeout").value = String(r.data.timeout_s || 3);
    af("transport").value = r.data.transport || "";
    af("server_name").value = r.data.server_name || "";
    af("ma_optional").checked = !!r.data.ma_optional;
    aaaTLSState(r.data.tls);
    aaaShape();
  }
  aaaForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var st = document.getElementById("aaa-state");
    var b = aaaBody();
    if (b.ma_optional && !confirm("Believe RADIUS answers without a Message-Authenticator? Anyone on the network path could then forge a yes (Blast-RADIUS). Only for a server that cannot sign them.")) return;
    var r = await call("PUT", "/api/aaa", b);
    st.textContent = r.error ? r.error : "Saved: logins from now on.";
    if (!r.error) loadAAA();
  });
  document.getElementById("aaa-test").addEventListener("click", async function () {
    var st = document.getElementById("aaa-test-state");
    st.textContent = "Asking...";
    var r = await call("POST", "/api/aaa/test", { user: af("test_user").value, password: af("test_password").value, config: aaaBody() });
    af("test_password").value = "";
    if (r.error) { st.textContent = r.error; return; }
    st.textContent = !r.data.reached ? "No server answered: " + r.data.message :
      (r.data.ok ? "Accepted by " : "Refused by ") + r.data.server + (r.data.message ? ": " + r.data.message : "");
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
    loadAAA();
  });
  function closePanel() { panel.hidden = true; }
  document.getElementById("users-close").addEventListener("click", closePanel);
  panel.addEventListener("keydown", function (ev) { if (ev.key === "Escape") closePanel(); });
})();

// The Settings panel (administrators): tabs Network, Crypto and Backup, each with its own
// code below. A tab's code registers its loader in SLCSettings.loaders; opening the panel
// (or choosing a tab for the first time since it was opened) calls the loader of the tab.
var SLCSettings = (function () {
  var panel = document.getElementById("setup");
  if (!panel) return null;
  var tabs = panel.querySelector("[data-tabs]");
  var loaders = {};
  var loaded = {};
  function enter(name) {
    if (loaded[name]) return;
    loaded[name] = true;
    if (loaders[name]) loaders[name]();
  }
  function open(name) {
    ["panel", "users", "logs", "activity"].forEach(function (id) { var e = document.getElementById(id); if (e) e.hidden = true; });
    loaded = {};
    panel.hidden = false;
    tabs.showTab(name);
    enter(name);
  }
  function close() { panel.hidden = true; }
  // Only this panel's own tab buttons: the inner tabs (General, eth0, TLS...) are not its.
  Array.prototype.filter.call(tabs.querySelectorAll("[data-tab]"), function (b) { return b.closest("[data-tabs]") === tabs; })
    .forEach(function (b) { b.addEventListener("click", function () { enter(b.dataset.tab); }); });
  document.getElementById("settings-open").addEventListener("click", function () { open("network"); });
  document.getElementById("setup-close").addEventListener("click", close);
  panel.addEventListener("keydown", function (ev) { if (ev.key === "Escape") close(); });
  return { open: open, close: close, loaders: loaders };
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
    if (!resp.ok) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data };
  }
  function syncModes() {
    ["eth0", "eth1"].forEach(function (s) {
      form.querySelector('.fixed[data-for="' + s + '"]').hidden = field(s + "_mode").value !== "static";
      form.querySelector('.fixed6[data-for="' + s + '"]').hidden = field(s + "_v6").value !== "static";
    });
  }
  ["eth0_mode", "eth1_mode", "eth0_v6", "eth1_v6"].forEach(function (n) { field(n).addEventListener("change", syncModes); });

  async function load() {
    var r = await call("GET", "/api/network");
    if (r.error) { show("net-error", r.error); return null; }
    return r.data;
  }

  // netTabFor shows the tab an error is about (eth0, eth1, DNS, NTP; else General).
  function netTabFor(text) {
    var t = form.querySelector("[data-tabs]");
    if (!t || !t.showTab) return;
    var m = /\b(eth0|eth1)\b/.exec(text) || (/DNS|name server/i.test(text) ? [0, "dns"] : /NTP|time server/i.test(text) ? [0, "ntp"] : null);
    t.showTab(m ? m[1] : "general");
  }

  // The Mothership tab: its pane is filled from /api/mothership; the network form's buttons
  // (Apply with rollback) are not shown there. Not enrolled, it has the join form; enrolled,
  // Leave and the "over the Internet" box, which is saved at once. The unit's policy for
  // mothership is there either way, from /api/mothership/policy, with its own Save.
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
    policyNote();
  }
  async function loadPolicy() {
    var r = await call("GET", "/api/mothership/policy");
    if (r.error) { show("mship-error", r.error); return; }
    policyShow(r.data);
  }
  document.getElementById("mship-pol-save").addEventListener("click", async function () {
    show("mship-error", ""); show("mship-note", "");
    var r = await call("PUT", "/api/mothership/policy", L.mshipPolicyRead(function (id) { return document.getElementById(id).value; }));
    if (r.error) { show("mship-error", r.error); return; }
    policyShow(r.data);
    show("mship-note", "Policy saved. While the unit is enrolled, mothership is told within 10 seconds on the open link; the link and the terminals through it go on.");
  });
  async function showMothership() {
    var state = document.getElementById("mship-state"), dl = document.getElementById("mship-detail"),
      ul = document.getElementById("mship-links");
    dl.textContent = ""; ul.textContent = ""; dl.hidden = true;
    var r = await call("GET", "/api/mothership");
    internet = !r.error && !!r.data.internet;
    policyNote();
    if (r.error) { state.textContent = r.error; joinBox.hidden = joinedBox.hidden = true; return; }
    var d = r.data;
    state.textContent = L.mshipState(d);
    joinBox.hidden = !!(d.configured || d.enrolled);
    joinedBox.hidden = !joinBox.hidden;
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
    var made = L.mshipJoin(function (id) { var e = document.getElementById(id); return e.type === "checkbox" ? e.checked : e.value; });
    if (made.error) { show("mship-error", made.error); return; }
    if (await mshipDo("/api/mothership/join", made.body)) document.getElementById("mship-code").value = "";
  }
  document.getElementById("mship-join-go").addEventListener("click", mshipJoin);
  document.getElementById("mship-leave").addEventListener("click", function () {
    if (!confirm("Leave mothership? This unit forgets its address, its CA, and this unit's key and certificate; the link ends. Joining again needs a new join code from mothership.")) return;
    mshipDo("/api/mothership/leave");
  });
  document.getElementById("mship-internet-on").addEventListener("change", function (ev) {
    mshipDo("/api/mothership/internet", { on: ev.target.checked });
  });

  function mshipTab() {
    var on = form.querySelector(".tabbar .on");
    return !!on && on.dataset.tab === "mothership";
  }
  function netActions() {
    var mship = mshipTab();
    document.getElementById("net-actions").hidden = mship;
    if (mship) { show("mship-error", ""); show("mship-note", ""); showMothership(); loadPolicy(); }
  }
  form.querySelectorAll(".tabbar [data-tab]").forEach(function (b) { b.addEventListener("click", netActions); });

  var trialMin = 2; // minutes a change waits to be confirmed, as of the last time the tab loaded
  async function loadNet() {
    show("net-error", ""); show("net-note", "");
    var d = await load();
    if (!d) return;
    // A change waits for its confirmation for the time in the confirmed settings (none: 2 minutes).
    trialMin = (d.good && d.good.rollback_minutes) || 2;
    // An undone change is not what runs: the form shows the good settings (or the defaults).
    var running = d.undone ? (d.good || { hostname: "con-ng", eth0: { mode: "dhcp" }, eth1: { mode: "off" }, dns: [], ntp: [] }) : d.wanted;
    if (d.undone) show("net-note", "The last change was not confirmed in time and was undone. These are the settings in use.");
    var f = L.netForm(running);
    Object.keys(f).forEach(function (k) { field(k).value = f[k]; });
    SLCUI.refresh(form);
    if (form.querySelector("[data-tabs]").showTab) form.querySelector("[data-tabs]").showTab("general");
    netActions();
    ["eth0", "eth1"].forEach(function (s) {
      var a = d.addresses[s] || [];
      document.getElementById("net-now-" + s).textContent = a.length ? "now " + a.join(", ") : "now no address";
    });
    syncModes();
    field("hostname").focus();
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    // Enter in the join form joins; the network settings are never sent from that tab.
    if (mshipTab()) { if (!joinBox.hidden) mshipJoin(); return; }
    var made = L.netBody(L.netRead(function (k) { return field(k).value; }));
    if (made.error) { show("net-error", made.error); netTabFor(made.error); return; }
    show("net-error", "");
    var r = await call("PUT", "/api/network", made.body);
    if (r.error) { show("net-error", r.error); netTabFor(r.error); return; }
    var next = L.whereNext(made.body, location.hostname);
    show("net-note", next ?
      "Applying. Within " + trialMin + " minutes open https://" + next + "/ , log in, and press Confirm in the yellow bar; otherwise the unit goes back to its old settings." :
      "Applying. Press Confirm in the yellow bar within " + trialMin + " minutes to keep it; otherwise the unit goes back to its old settings.");
    if (next) {
      var a = document.createElement("a");
      a.href = location.protocol + "//" + next + "/"; // the unit itself, at its new address
      a.textContent = " Open https://" + next + "/";
      document.getElementById("net-note").appendChild(a);
    }
    setTimeout(poll, 3000);
  });

  async function poll() {
    var r = await call("GET", "/api/network");
    if (r.error || !r.data.trial) { banner.hidden = true; trialID = ""; return; }
    trialID = r.data.trial.id;
    banner.hidden = false;
    document.getElementById("trial-text").textContent = "A network change is applied: it is rolled back in " +
      L.clock(r.data.trial.seconds_left) + " unless confirmed.";
  }
  document.getElementById("trial-confirm").addEventListener("click", async function () {
    if (!trialID) return;
    var r = await call("POST", "/api/network/confirm", { id: trialID });
    if (r.error) { document.getElementById("trial-text").textContent = r.error; return; }
    document.getElementById("trial-text").textContent = "Confirmed.";
    setTimeout(poll, 3000);
  });
  SLCSettings.loaders.network = loadNet;
  document.getElementById("trial-show").addEventListener("click", function () { SLCSettings.open("network"); });
  document.getElementById("net-cancel").addEventListener("click", SLCSettings.close);
  poll();
  setInterval(poll, 5000);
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
  async function poll() {
    var data = null;
    try {
      var resp = await fetch("/api/status", { credentials: "same-origin" });
      if (resp.ok) data = await resp.json();
    } catch (e) { }
    if (!data) { el.textContent = ""; return; }
    var parts = ["bank " + data.bank];
    if (data.uptime) parts.push("up " + data.uptime);
    if (typeof data.temp_c === "number") parts.push(Math.round(data.temp_c) + " °C");
    if (typeof data.mem_used_pct === "number") parts.push("mem " + data.mem_used_pct + "%");
    if (data.logcard) parts.push("log card " + data.logcard.free_pct + "% free");
    el.textContent = parts.join(" · ");
  }
  poll();
  setInterval(poll, 30000);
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
  file.addEventListener("change", function () { go.disabled = !file.files.length; say(err, ""); say(note, ""); });
  go.addEventListener("click", async function () {
    if (!file.files.length) return;
    if (!confirm("Replace the users, port and network settings, login notice and certificate with the ones in " + file.files[0].name + "?")) return;
    go.disabled = true;
    say(err, ""); say(note, "Restoring...");
    var resp, data = null;
    try {
      resp = await fetch("/api/settings/restore", { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/gzip" }, body: file.files[0] });
      try { data = await resp.json(); } catch (e) { }
    } catch (e) { say(note, ""); say(err, "The unit did not answer."); go.disabled = false; return; }
    if (!resp.ok) { say(note, ""); say(err, (data && data.error) || ("Refused (" + resp.status + ").")); go.disabled = false; return; }
    say(note, "Restored. The service starts again; this page reloads in 10 seconds. Confirm a network change if one is shown.");
    setTimeout(function () { location.reload(); }, 10000);
  });
})();

// The Crypto tab of Settings (administrators): TLS versions and groups for the web UI; key
// exchanges, ciphers and MACs for SSH. The unit refuses a choice that would cut off this
// very browser.
(function () {
  var panel = document.getElementById("crypto");
  if (!panel) return;
  var L = SLC;
  var err = document.getElementById("crypto-error");
  var note = document.getElementById("crypto-note");
  var lists = ["tls_groups", "ssh_kex", "ssh_ciphers", "ssh_macs"];
  var titles = { tls_groups: "Key exchange groups", ssh_kex: "Key exchange", ssh_ciphers: "Ciphers", ssh_macs: "MACs" };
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
    document.getElementById("crypto-suites").textContent = data.tls13_suites.join(", ");
    document.getElementById("crypto-this").textContent = (data.this.version || "?") + ", " + (data.this.group || "?");
  }
  async function load() {
    say(err, ""); say(note, "");
    var resp = await fetch("/api/crypto", { credentials: "same-origin", cache: "no-store" }).catch(function () { return null; });
    if (!resp || !resp.ok) { say(err, "The unit did not answer."); return; }
    data = await resp.json();
    build();
    fill(data.config);
  }
  document.getElementById("crypto-tls12").addEventListener("change", warn);
  document.getElementById("crypto-pq").addEventListener("click", function () {
    var c = current();
    ["tls_groups", "ssh_kex"].forEach(function (k) {
      c[k] = data.catalog[k].filter(function (x) { return x.pq; }).map(function (x) { return x.name; });
    });
    fill(c);
  });
  document.getElementById("crypto-default").addEventListener("click", function () {
    var c = { tls12: false };
    lists.forEach(function (k) { c[k] = data.catalog[k].filter(function (x) { return x["default"]; }).map(function (x) { return x.name; }); });
    fill(c);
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
