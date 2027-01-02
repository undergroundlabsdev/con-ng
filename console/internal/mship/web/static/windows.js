// SPDX-License-Identifier: GPL-2.0-only
// mothership's terminal windows on the front page (templates/home.html), after the unit's
// console page (console.js): several open at once, as tabs and panes in the views 1, 2, 2v
// and 4 (webterm's SLC.placePanes, SLC.fitPanes), each a live terminal on its own WebSocket
// (/ws/d/ID/p/N: binary messages are bytes both ways, the text "break" asks for a break),
// kept connected while hidden.
//
// A window's header: the port's state, its label "Device – Port name (N)", its tag chips,
// who is on it, the socket's state or why it ended (a click connects again), ☆/★ (the
// person's bookmark), ⚙ (its settings; that and the label open in a tab of their own) and ✕. Its footer: Break, Watch, the slow paste's progress, View (with
// webterm's find box, copy and download) and Keys. A window starts watching: it sends
// nothing, and shows no Break or Keys, until the port's answer says "use" or "manage";
// any other answer, or none, watches. Access raised while it is open (watch to use)
// connects it again, so that the unit's terminal takes the new level. A defined system's
// window (port 101-116, M.isSystem) has no Break, none in Keys, and no ☆.
//
// A USB console's window (port "usb-ID") whose adapter is pulled out stays, and asks for the same
// adapter after 2 s, then every 10 s: first the header, and only when that says it is there the
// socket, with ?again=1 (no use of the login: it still runs out). It never goes on with another
// adapter. What is typed meanwhile is thrown away.
//
// A window opens on "ms:open" (home.js: the tree, the strip; it calls preventDefault) and
// on ?open=ID:N (a port's link /d/ID/p/N redirects there); the open windows are kept in
// sessionStorage under ms.windows, with the person's id (data-user of #wins), and come back on
// a reload of the same tab, for the same person only; Log out clears them. A new tab
// starts with none: a person has one terminal per port, and a tab that opened them all
// again would end every terminal of the first. Each window asks GET /api/d/ID/p/N
// for its header when it opens, then every 5 s while it is on screen. A bookmark set or
// cleared is the event "ms:bookmark" (home.js draws the tree and the strip again); a 401
// ends the session (Home.loggedOut: /login, once), and "ms:gone" closes the sockets. Text
// goes in with textContent, never as HTML; a colour only after M.colorOK.
"use strict";
var Windows = (function () {
  var POLL = 5000;
  var L = SLC;
  var wins = document.getElementById("wins");
  var tabsEl = document.getElementById("tabs");
  var panesEl = document.getElementById("panes");
  var hint = document.getElementById("hint");
  var viewBtns = wins.querySelectorAll("button.view");

  var open = {};      // key ("ID:N") -> its window
  var order = [];     // the windows in the order opened (the tabs)
  var mru = [];       // the windows, most recently used first
  var view = "1";     // the view's name; L.paneCount(view) panes
  var panes = [null]; // what each pane shows: a key, or null
  var gone = false;   // the session ended
  var leaving = false; // Log out was submitted: nothing is kept
  var me = wins.dataset.user || ""; // who the page is drawn for: the kept windows are theirs
  var bytes = new TextEncoder();

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function setText(e, text) { if (e.textContent !== text) e.textContent = text; }
  function button(cls, text, title) {
    var b = el("button", cls, text);
    b.type = "button";
    if (title) {
      b.title = title;
      b.setAttribute("aria-label", title);
    }
    return b;
  }
  function enc(s) { return encodeURIComponent(s); }
  // chip is a tag: its name on its colour, in the ink that reads on it.
  function chip(t) {
    var c = el("span", "tagchip", t.name);
    if (M.colorOK(t.color)) c.style.background = t.color;
    if (M.colorOK(t.ink)) c.style.color = t.ink;
    return c;
  }

  // --- What the tab keeps (sessionStorage): the open windows and the view. ---
  function tabStore() {
    try { return sessionStorage; } catch (e) { return null; } // refused by the browser's settings
  }
  function save() {
    if (leaving) return;
    try {
      tabStore().setItem(M.WINDOWS_KEY, JSON.stringify({ user: me, view: view, mru: mru, panes: panes,
        wins: order.map(function (k) { return { device: open[k].device, port: open[k].port, label: open[k].label }; }) }));
    } catch (e) { } // refused by the browser's settings: the windows last as long as the page
  }
  function restore() {
    var s;
    try { s = M.windowsKept(tabStore().getItem(M.WINDOWS_KEY)); } catch (e) { s = M.windowsKept(null); }
    if (!me || s.user !== me) s = M.windowsKept(null); // another person's (or no one's): not restored
    view = L.viewOf(s.view);
    s.wins.forEach(function (w) { create(w.device, w.port, w.label); });
    mru = s.mru.filter(function (k) { return open[k]; });
    order.forEach(function (k) { if (mru.indexOf(k) < 0) mru.push(k); });
    panes = L.fitPanes(s.panes.map(function (k) { return open[k] ? k : null; }), mru, L.paneCount(view));
  }

  // --- A window: its pane (header, terminal, footer) and its tab. ---
  function create(device, port, label) {
    var key = M.winKey(device, port);
    if (open[key]) return open[key];
    var o = { key: key, device: device, port: port, label: label || (M.isUSB(port) ? "USB console" : M.isSystem(port) ? M.portNumberLabel(port) : "port " + port), answer: null, marked: false,
      watch: true, pick: false, mayType: false, gone: false, ws: null, wsAccess: null, pasting: null,
      system: M.isSystem(port), away: false, awayTimer: null };
    o.pane = el("section", "pane win");
    o.pane.hidden = true;
    o.pane.dataset.key = key;

    var head = el("div", "ptitle");
    o.mark = el("span", "pmark st-off", "○");
    o.labelEl = el("a", "plabel", o.label);
    o.labelEl.href = "/d/" + enc(device);
    // In a tab of their own: leaving this page would end every open terminal.
    o.labelEl.target = "_blank";
    o.labelEl.rel = "noopener";
    o.labelEl.title = "The unit's page";
    o.tags = el("span", "ptags");
    o.line = el("span", "pline");
    o.who = el("span", "pwho");
    o.note = el("span", "pnote");
    o.note.hidden = true;
    o.note.setAttribute("role", "alert");
    o.status = button("status", "connecting…");
    o.status.title = "Connect again";
    o.status.addEventListener("click", function () { if (o.gone) connect(o); });
    var btns = el("span", "pbtns");
    o.star = button("star plain small", "☆");
    o.star.hidden = o.system; // a system has no bookmark
    o.star.addEventListener("click", function () { toggleMark(o); });
    var x = button("wclose plain small", "✕", "Close this terminal");
    x.addEventListener("click", function () { close(key); });
    if (!o.system) { // a system's settings are on the unit
      var gear = el("a", "gear plain small", "⚙");
      gear.href = "/d/" + enc(device) + "/p/" + port + "/settings";
      gear.target = "_blank";
      gear.rel = "noopener";
      gear.title = "Settings of this port";
      gear.setAttribute("aria-label", gear.title);
      btns.appendChild(gear);
    }
    btns.appendChild(o.star);
    btns.appendChild(x);
    [o.mark, o.labelEl, o.tags, o.line, o.who, o.note, o.status, btns].forEach(function (c) { head.appendChild(c); });

    o.host = el("div", "pterm");
    var foot = el("div", "ptitle pfoot");
    o.brk = button("brk plain small", "Send break");
    o.brk.hidden = true; // until the answer says "use" or "manage"
    o.brk.addEventListener("click", function () { sendBreak(o); o.term.focus(); });
    o.watchBtn = button("watch plain small", "👁 Watching");
    o.watchBtn.disabled = true; // until the answer says "use" or "manage"
    o.watchBtn.title = "Watching until the port's answer says you may type";
    o.watchBtn.addEventListener("click", function () {
      o.pick = !o.watch; // the person's own choice, kept when access takes typing away and gives it back
      setWatch(o, o.pick);
      o.term.focus();
    });
    o.prog = button("pprog plain small", "", "Stop the paste");
    o.prog.hidden = true;
    o.prog.addEventListener("click", function () { if (o.pasting) o.pasting.stop(); });
    o.viewBtn = button("viewbtn plain small", "View ▾", "Text size, line ends and colours");
    o.keys = button("keys plain small", "Keys ▾",
      "Keys and sequences for the device: SysRq, the installer's windows, F-keys, control keys, any sequence");
    o.keys.hidden = true;
    [o.brk, o.watchBtn, o.prog, o.viewBtn, o.keys].forEach(function (b) { foot.appendChild(b); });
    o.pane.appendChild(head);
    o.pane.appendChild(o.host);
    o.pane.appendChild(foot);
    panesEl.appendChild(o.pane);
    o.pane.addEventListener("focusin", function () { touch(key); });
    o.pane.addEventListener("mousedown", function () { touch(key); });
    setWatch(o, true);
    setMarked(o, false);

    o.tab = button("tab");
    o.tab.setAttribute("role", "tab");
    o.tab.dataset.key = key;
    o.tmark = el("span", "tmark st-off", "○");
    o.tlabel = el("span", "tlabel", o.label);
    var tx = el("span", "tclose", "×");
    tx.title = "Close";
    tx.addEventListener("click", function (ev) { ev.stopPropagation(); close(key); });
    [o.tmark, o.tlabel, tx].forEach(function (c) { o.tab.appendChild(c); });
    o.tab.addEventListener("click", function () { show(key); });
    tabsEl.appendChild(o.tab);

    o.term = new Terminal({ cursorBlink: true, scrollback: 5000,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "DejaVu Sans Mono", monospace', fontSize: 14 });
    o.fit = new FitAddon.FitAddon();
    o.term.loadAddon(o.fit);
    o.term.open(o.host);
    // The text size and colours are kept per (unit, port): n is the window's key.
    o.tools = SLCTerm.attach({ term: o.term, host: o.host, n: key, fit: o.fit, button: o.viewBtn,
      label: function () { return o.label; }, done: function () { o.term.focus(); } });
    o.term.attachCustomKeyEventHandler(function (ev) {
      if (ev.type === "keydown" && ev.ctrlKey && ev.shiftKey && (ev.key === "F" || ev.key === "f")) { o.tools.find(); return false; }
      return true;
    });
    o.term.onData(function (d) { sendText(o, d); });
    o.term.onBinary(function (d) {
      if (!live(o) || !o.mayType || o.watch) return;
      var b = new Uint8Array(d.length);
      for (var i = 0; i < d.length; i++) b[i] = d.charCodeAt(i) & 255;
      o.ws.send(b);
    });
    SLCKeys.onPaste(o.host, function (lines, delay) { pasteSlowly(o, lines, delay); });
    SLCKeys.attach(o.keys, { send: function (s) { sendText(o, s); }, brk: o.system ? null : function () { sendBreak(o); },
      done: function () { o.term.focus(); } });

    open[key] = o;
    order.push(key);
    mru.push(key);
    connect(o);
    ask(o);
    return o;
  }

  function status(o, text, cls) {
    setText(o.status, text);
    o.status.className = "status" + (cls ? " " + cls : "");
  }
  function note(o, text) {
    setText(o.note, text || "");
    o.note.hidden = !text;
  }

  // --- The socket: sending, watching, pasting. ---
  // connect opens the window's socket; the unit's terminal takes the level the person has
  // now (wsAccess: as the answers say, null until one does).
  function connect(o, text) {
    if (gone) return;
    o.gone = false;
    o.wsAccess = o.answer ? o.answer.access : null;
    status(o, text || "connecting…");
    var ws = new WebSocket("wss://" + location.host + "/ws/d/" + enc(o.device) + "/p/" + o.port + (o.away ? "?again=1" : ""));
    ws.binaryType = "arraybuffer";
    o.ws = ws;
    ws.onopen = function () { if (o.ws !== ws) return; back(o); status(o, "live", "live"); };
    ws.onmessage = function (ev) { if (o.ws === ws && ev.data instanceof ArrayBuffer) o.term.write(new Uint8Array(ev.data)); };
    ws.onclose = function (ev) {
      if (o.ws !== ws) return; // closed here (✕, the session's end), or replaced
      o.gone = true;
      if (o.pasting) o.pasting.stop(); // the rest must not go to a later session, with a hole
      if (M.isUSB(o.port) && (M.isAway(ev.reason) || (o.away && !ev.reason))) {
        wentAway(o);
        return;
      }
      back(o);
      // Refused before it opened, the browser is given no reason: the port's answer has one.
      var why = ev.reason || (o.answer && !o.answer.access && o.answer.state) || "disconnected";
      status(o, why + " · reconnect", "gone");
      o.term.write("\r\n\x1b[7m disconnected: " + why + " \x1b[0m\r\n");
      if (ev.reason === "logged out") loggedOut();
    };
  }
  // wentAway keeps the window of a USB console that is not there, and has it asked for again.
  function wentAway(o) {
    var first = !o.away;
    o.away = true;
    status(o, "unplugged; goes on when the same adapter is back", "gone");
    if (first) o.term.write("\r\n\x1b[7m unplugged: goes on when the same adapter is back; what you type until then is thrown away \x1b[0m\r\n");
    clearTimeout(o.awayTimer);
    o.awayTimer = setTimeout(function () { askAgain(o); }, first ? 2000 : 10000);
  }
  function askAgain(o) {
    if (gone || open[o.key] !== o || !o.away) return;
    o.awayTimer = setTimeout(function () { askAgain(o); }, 10000);
    ask(o); // draw connects when it is there
  }
  function back(o) {
    o.away = false;
    clearTimeout(o.awayTimer);
  }
  function live(o) { return !!o.ws && o.ws.readyState === WebSocket.OPEN; }
  function sendText(o, s) { if (live(o) && o.mayType && !o.watch) o.ws.send(bytes.encode(s)); }
  function sendBreak(o) { if (live(o) && o.mayType && !o.watch && !o.system) o.ws.send("break"); }
  function setWatch(o, on) {
    o.watch = on;
    if (on && o.pasting) o.pasting.stop();
    o.watchBtn.classList.toggle("on", on);
    o.pane.classList.toggle("watching", on);
    setText(o.watchBtn, on ? "👁 Watching" : "👁 Watch");
    if (!o.watchBtn.disabled) {
      o.watchBtn.title = on ? "Watching only: what you type is not sent. Click to type again" :
        "Watch only: what you type is not sent (click again to type)";
    }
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

  // --- The header, as GET /api/d/ID/p/N answers. ---
  function loggedOut() {
    if (typeof Home !== "undefined" && Home.loggedOut) {
      Home.loggedOut(); // /login once; its "ms:gone" closes the sockets
      return;
    }
    end();
    location.assign("/login");
  }
  function ask(o) {
    if (gone || o.asking) return;
    o.asking = true;
    fetch("/api/d/" + enc(o.device) + "/p/" + o.port, { cache: "no-store", credentials: "same-origin" }).then(function (r) {
      if (r.status === 401) {
        loggedOut();
        return null;
      }
      if (r.ok) return r.json();
      return r.json().then(function (j) { return { error: (j && j.error) || "" }; }, function () { return { error: "" }; })
        .then(function (e) { return { error: e.error || "mothership answered HTTP " + r.status + "." }; });
    }).then(function (a) {
      o.asking = false;
      if (!a || open[o.key] !== o) return;
      if (a.error) {
        allow(o, "");
        note(o, a.error);
        return;
      }
      draw(o, a);
    }, function () {
      o.asking = false; // asked again at the next poll
      if (open[o.key] === o) allow(o, "");
    });
  }

  function draw(o, a) {
    o.answer = a;
    note(o, "");
    if (a.label && a.label !== o.label) {
      o.label = a.label;
      setText(o.labelEl, a.label);
      setText(o.tlabel, a.label);
      save();
    }
    var mk = M.portMark(a);
    [o.mark, o.tmark].forEach(function (m, i) {
      setText(m, mk.glyph);
      m.className = (i ? "tmark" : "pmark") + " st-" + mk.cls;
      m.title = a.state || mk.text;
    });
    setText(o.line, a.state || "");
    var tagKey = JSON.stringify(a.tags || []);
    if (o.tags.dataset.key !== tagKey) {
      o.tags.dataset.key = tagKey;
      o.tags.textContent = "";
      (a.tags || []).forEach(function (t) { o.tags.appendChild(chip(t)); });
    }
    // Who is on, when someone else is (the person is one of them), as the removed page had it.
    var on = (a.attached || []).map(function (w) { return w.user + " (" + w.via + ")"; });
    setText(o.who, on.length > 1 ? "on: " + on.join(", ") : "");
    if (!o.marking) setMarked(o, !!a.bookmarked);
    allow(o, a.access);
    if (o.away && o.gone && a.access) connect(o);
    if (o.ws && !o.gone) {
      if (o.wsAccess === null) {
        o.wsAccess = a.access; // the first answer since the socket opened: its level
      } else if (o.mayType && o.wsAccess === "watch") {
        var old = o.ws; // the unit's terminal is at watch: a new one at the new level
        o.ws = null;
        old.close();
        connect(o, "reconnecting to type…");
      }
    }
  }

  // allow sets what the window may send, as the port's access says: "use" and "manage"
  // type; anything else ("watch", none, no answer) watches, with Watch held down.
  function allow(o, access) {
    var use = access === "use" || access === "manage";
    o.brk.hidden = !use || o.system;
    o.keys.hidden = !use;
    if (use) {
      if (!o.mayType) { // watching was the access's doing: back to the person's own choice
        o.mayType = true;
        o.watchBtn.disabled = false;
        setWatch(o, o.pick);
      }
      return;
    }
    o.mayType = false;
    o.watchBtn.disabled = true;
    o.watchBtn.title = access === "watch" ? "You may only watch this port" : "Watching: this port cannot be typed on now";
    setWatch(o, true);
  }

  // --- The bookmark: ☆/★ in the header. ---
  function setMarked(o, on) {
    o.marked = on;
    setText(o.star, on ? "★" : "☆");
    o.star.title = on ? "Remove the bookmark" : "Bookmark this port";
    o.star.setAttribute("aria-label", o.star.title);
    o.star.setAttribute("aria-pressed", on ? "true" : "false");
  }
  function toggleMark(o) {
    if (o.marking || gone) return;
    o.marking = true;
    var on = !o.marked;
    note(o, "");
    function refused(text) {
      o.marking = false;
      note(o, text);
    }
    fetch("/api/bookmarks", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device: o.device, port: o.port, on: on }) }).then(function (r) {
      if (r.status === 401) {
        o.marking = false;
        loggedOut();
        return;
      }
      var plain = "The bookmark was not saved: mothership answered HTTP " + r.status + ".";
      if (!r.ok) return r.json().then(function (j) { refused((j && j.error) || plain); }, function () { refused(plain); });
      o.marking = false;
      document.dispatchEvent(new CustomEvent("ms:bookmark", { detail: { device: o.device, port: o.port, on: on } }));
    }, function () {
      refused("mothership did not answer: the bookmark was not saved.");
    });
  }
  document.addEventListener("ms:bookmark", function (ev) {
    var d = ev.detail || {}, o = open[M.winKey(d.device, d.port)];
    if (o) setMarked(o, !!d.on);
  });

  // --- Opening, showing, closing. ---
  // openWin opens the port's window, or brings it forward if it is open.
  function openWin(device, port, label) {
    var k = M.parseWinKey(M.winKey(device, port));
    if (!k || gone) return;
    show(create(k.device, k.port, label).key);
  }

  // show brings a window on screen and gives it the keyboard.
  function show(key) {
    var o = open[key];
    if (!o) return;
    var was = panes.indexOf(key) >= 0;
    panes = L.placePanes(panes, mru, L.paneCount(view), key);
    touch(key);
    layout();
    o.term.focus();
    if (!was && o.answer) ask(o); // on screen again: its header as it is now
  }

  function close(key) {
    var o = open[key];
    if (!o) return;
    var ws = o.ws;
    o.ws = null;
    if (ws) ws.close();
    back(o);
    if (o.pasting) o.pasting.stop();
    o.tools.detach();
    o.term.dispose();
    o.pane.remove();
    o.tab.remove();
    delete open[key];
    order = order.filter(function (k) { return k !== key; });
    mru = mru.filter(function (k) { return k !== key; });
    panes = L.fitPanes(panes.map(function (k) { return k === key ? null : k; }), mru, L.paneCount(view));
    layout();
  }

  function touch(key) {
    if (mru[0] === key) return;
    mru = [key].concat(mru.filter(function (k) { return k !== key; }));
    markFocus();
    save();
  }

  function markFocus() {
    order.forEach(function (k) {
      var o = open[k], shown = panes.indexOf(k) >= 0;
      o.tab.classList.toggle("shown", shown);
      o.tab.classList.toggle("focus", mru[0] === k);
      o.tab.setAttribute("aria-selected", shown ? "true" : "false");
      o.pane.classList.toggle("focus", mru[0] === k && L.paneCount(view) > 1);
    });
  }

  function layout() {
    panesEl.className = "panes view-" + view;
    hint.hidden = order.length > 0;
    wins.classList.toggle("empty", order.length === 0);
    order.forEach(function (k) {
      var at = panes.indexOf(k);
      open[k].pane.hidden = at < 0;
      open[k].pane.style.order = String(at);
    });
    viewBtns.forEach(function (b) {
      b.classList.toggle("on", b.dataset.view === view);
      b.setAttribute("aria-pressed", b.dataset.view === view ? "true" : "false");
    });
    markFocus();
    requestAnimationFrame(refit);
    save();
  }

  function refit() {
    panes.forEach(function (k) {
      if (k === null || !open[k]) return;
      try { open[k].fit.fit(); } catch (e) { }
    });
  }
  window.addEventListener("resize", refit);

  viewBtns.forEach(function (b) {
    b.addEventListener("click", function () {
      view = L.viewOf(b.dataset.view);
      panes = L.fitPanes(panes, mru, L.paneCount(view));
      layout();
      panes.forEach(function (k) { if (k && open[k]) ask(open[k]); });
      if (mru[0] && open[mru[0]]) open[mru[0]].term.focus();
    });
  });

  // --- The session's end: the sockets close, nothing more is asked. The windows are kept
  // (ms.windows): they come back after the login. ---
  var timer = null;
  function end() {
    if (gone) return;
    gone = true;
    clearInterval(timer);
    order.forEach(function (k) {
      var o = open[k], ws = o.ws;
      o.ws = null;
      if (ws) ws.close();
      o.gone = false; // no reconnecting
      back(o);
      status(o, "logged out", "gone");
    });
  }
  document.addEventListener("ms:gone", end);

  // Log out: the windows are not kept for whoever logs in next on this tab.
  document.addEventListener("submit", function (ev) {
    var f = ev.target;
    if (!f || !f.getAttribute || f.getAttribute("action") !== "/logout") return;
    leaving = true;
    try { tabStore().removeItem(M.WINDOWS_KEY); } catch (e) { }
  });

  // Esc stops a slow paste, as the removed terminal page had it (the progress button too).
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Escape") return;
    order.forEach(function (k) { if (open[k].pasting) open[k].pasting.stop(); });
  }, true);

  // The tree and the strip open ports here.
  document.addEventListener("ms:open", function (ev) {
    var d = ev.detail || {};
    if (gone || !M.parseWinKey(M.winKey(d.device, d.port))) return;
    ev.preventDefault();
    openWin(d.device, d.port, d.label);
  });

  // ?open=ID:N (a port's link) opens its window, then leaves the address.
  function openFromAddress() {
    var m = /[?&]open=([^&]*)/.exec(location.search || ""), k = null;
    if (!m) return;
    try { k = M.parseWinKey(decodeURIComponent(m[1])); } catch (e) { k = null; }
    try { history.replaceState(null, "", "/"); } catch (e) { }
    if (k) openWin(k.device, k.port, "");
  }

  restore();
  layout();
  openFromAddress();
  // Only the windows on screen are asked about.
  timer = setInterval(function () {
    panes.forEach(function (k) { if (k && open[k]) ask(open[k]); });
  }, POLL);

  return { open: openWin, close: close, has: function (key) { return !!open[key]; } };
})();
