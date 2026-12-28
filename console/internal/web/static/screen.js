// SPDX-License-Identifier: GPL-2.0-only
// The page of one system's screen (/screen/N): it loads the viewer in its locked frame, asks for
// the login, passes the bytes between the unit and the frame, and has the bar round it. What
// comes from the frame may be a hostile device's: only SLC.screenSays' words and plain bytes are
// taken. (docs/superpowers/specs/2026-12-25-screens-design.md, sections 2 to 5)
"use strict";
var SLCScreen = (function () {
  function minutes(s) { return s < 60 ? s + " s" : Math.round(s / 60) + " min"; }
  // busyText is why there is no place, in words.
  function busyText(b) {
    var t = { yours: "You have two screens open already, the most for one person.", screens: "All places for screens on this unit are taken.",
      rdp: "One RDP screen at a time can be open on this unit.", web: "All places are taken by systems' web pages. Try again when one of them is closed." }[b.busy] || "All places are taken.";
    return t + (b.others ? " " + b.others + " more: systems that you do not see." : "");
  }
  // openText is one open screen of the list.
  function openText(o) {
    return o.name + ": " + o.who + ", open for " + minutes(o.since_s) + ", " + (o.idle_s < 60 ? "in use" : "no key for " + minutes(o.idle_s)) + (o.view ? ", only looks" : "");
  }
  // flow says whether what the frame sends is still what a viewer sends: messages and bytes in
  // one second, and those that the unit has not taken yet (a device that reads nothing holds it up).
  // A frame that a device has taken over must fill neither the unit nor the browser.
  function flow() {
    var since = 0, n = 0, bytes = 0;
    return function (now, size, waiting) {
      if (now - since >= 1000) { since = now; n = 0; bytes = 0; }
      n++;
      bytes += size;
      return size <= 65536 && n <= 1000 && bytes <= 1048576 && !(waiting > 1048576);
    };
  }
  // keeper keeps the viewer's program in the browser's store for this site: the newest only. Its
  // address has its fingerprint (32 digits), and what does not fit that is not used. No store, or
  // one that fails: it is as if nothing had been kept.
  function keeper(store, subtle) {
    var NAME = "con-ng-viewer";
    async function fits(url, b) {
      var h = new Uint8Array(await subtle.digest("SHA-256", b)), hex = "";
      for (var i = 0; i < 16; i++) hex += (h[i] + 256).toString(16).slice(1);
      return url.split("/").indexOf(hex) >= 0;
    }
    return {
      get: async function (url, size) {
        try {
          var c = await store.open(NAME), r = await c.match(url), b = r && await r.arrayBuffer();
          if (!b) return null;
          if (b.byteLength === size && await fits(url, b)) return b;
          await c.delete(url);
        } catch (e) { /* none, then */ }
        return null;
      },
      put: async function (url, b) {
        try {
          if (!await fits(url, b)) return;
          await store.delete(NAME);
          await (await store.open(NAME)).put(url, new Response(b));
        } catch (e) { /* it is fetched again the next time */ }
      }
    };
  }
  // --- Paste: a text as copied, typed as keys, one letter at a time. ---
  var PACE = 16; // ms from letter to letter: as often as a moved mouse says where it is
  // letter is what is typed for the text from at on, and how much of the text that is: a line's end
  // (of any system) is "\n", for Enter. "": there is no key for it (control characters, half a letter).
  function letter(text, at) {
    var c = text.charCodeAt(at), ch = String.fromCodePoint(text.codePointAt(at));
    if (c === 13) return { n: text[at + 1] === "\n" ? 2 : 1, ch: "\n" };
    if (ch.length === 1 && c >= 0xd800 && c <= 0xdfff) return { n: 1, ch: "" };
    if ((c < 32 || c > 126 && c < 160) && "\n\t\b\x1b".indexOf(ch) < 0) return { n: 1, ch: "" };
    return { n: ch.length, ch: ch };
  }
  // paster types text by to: type(letter), full() (the unit has not taken yet what was sent),
  // wait(f, ms) and unwait(what wait gave), shown(part of it, 0 to 1), and last
  // ended({why, typed, missed}), once: "done" or what stop was given.
  function paster(text, to) {
    var at = 0, typed = 0, missed = 0, timer = null, over = false;
    function end(why) {
      if (over) return;
      over = true;
      to.unwait(timer);
      text = "";
      to.ended({ why: why, typed: typed, missed: missed });
    }
    function step() {
      if (over) return;
      if (!to.full()) {
        for (var l = null; at < text.length; missed++) {
          l = letter(text, at);
          at += l.n;
          if (l.ch) break;
        }
        if (l && l.ch) { typed++; to.type(l.ch); }
        if (over) return;
        to.shown(at / text.length);
        if (at >= text.length) { end("done"); return; }
      }
      timer = to.wait(step, PACE);
    }
    timer = to.wait(step, PACE);
    return { stop: end };
  }
  function characters(n) { return n + (n === 1 ? " character" : " characters"); }
  // pasteText is what the person is told after it, "" if there is nothing to say.
  function pasteText(r) {
    if (r.why === "notext") return "This server takes no text typed as keys: the paste was stopped, and nothing of it has arrived.";
    var t = r.why === "stopped" ? "The paste was stopped after " + characters(r.typed) + ". What was typed until then is there." :
      r.why === "closed" ? "The paste was cut off after " + characters(r.typed) + "." : "";
    if (r.missed) t += (t ? " " : "") + characters(r.missed) + " could not be sent: there is no key for " + (r.missed === 1 ? "it." : "them.");
    return t;
  }
  return { busyText: busyText, openText: openText, flow: flow, keeper: keeper, paster: paster, pasteText: pasteText };
})();
if (typeof module === "object") module.exports = SLCScreen;
else document.addEventListener("DOMContentLoaded", function () {
  var S = SLCScreen, get = function (id) { return document.getElementById(id); };
  var stage = get("stage"), picture = get("picture"), card = get("card"), d = stage.dataset;
  var n = Number(d.n), manages = d.access === "manage", admin = !!d.admin, name = d.name;
  var sec = d.sec, view = d.access === "watch", now = null; // the opening that counts: older ones are over

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function button(text, f, cls) {
    var b = el("button", cls || "", text);
    b.type = "button";
    b.addEventListener("click", f);
    return b;
  }
  function status(text, cls) { get("status").textContent = text; get("status").className = "status " + (cls || ""); }
  function drawMarks() {
    get("marks").textContent = "";
    [SLC.screenMark(sec), view ? "view only" : ""].filter(Boolean).forEach(function (m) { get("marks").appendChild(el("span", "badge", m)); });
  }
  // show puts a card over the stage: its title, and what is in it.
  function show(title, parts) {
    card.textContent = "";
    card.appendChild(el("h2", "", title));
    parts.forEach(function (p) { if (p) card.appendChild(typeof p === "string" ? el("p", "", p) : p); });
    card.hidden = false;
    var first = card.querySelector("input:not([value]), input, button");
    if (first) first.focus();
  }
  function row(buttons) { var r = el("p", "actions"); buttons.forEach(function (b) { if (b) r.appendChild(b); }); return r; }

  async function call(path, body) {
    try {
      var r = await fetch(path, { method: "POST", credentials: "same-origin", cache: "no-store", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
      if (r.status === 401) { location.href = "/login"; return { status: 401, data: {} }; }
      var data = r.status === 204 ? {} : await r.json().catch(function () { return {}; });
      return { status: r.status, ok: r.ok, data: data || {} };
    } catch (e) {
      return { status: 0, data: { error: "The unit does not answer." } };
    }
  }
  var api = "/api/ports/" + n + "/screen";

  // --- One opening: a new frame each time, with one port. ---
  function start(body) {
    if (now) over(now);
    picture.textContent = "";
    stage.classList.remove("gone");
    card.hidden = true;
    var o = now = { port: null, ws: null, ready: false, flow: S.flow() };
    status("loading the viewer…");
    var f = o.frame = el("iframe");
    f.title = "The screen of " + name;
    f.setAttribute("sandbox", "allow-scripts");
    var program = fetchViewer(o);
    f.addEventListener("load", async function () {
      if (o.port || o.asked_port || o !== now) return; // a frame that loads itself again gets no second port
      o.asked_port = true;
      var wasm = await program;
      if (o !== now || o.over) return;
      if (wasm === false) { finish(o, NOT_LOADED); return; }
      var ch = new MessageChannel();
      o.port = ch.port1;
      o.port.onmessage = function (e) { fromFrame(o, e.data, body); };
      f.contentWindow.postMessage({ t: "port", wasm: wasm, options: { view: view } }, "*", wasm ? [ch.port2, wasm] : [ch.port2]);
      // What was loaded answers at once, unless it is the browser's own page about a failure.
      o.first = setTimeout(function () { if (!o.here) finish(o, NOT_LOADED); }, 3000);
    });
    f.src = d.frame;
    picture.appendChild(f);
    o.wait = function () { // anew with each piece that comes
      clearTimeout(o.slow);
      clearTimeout(o.timer);
      o.slow = setTimeout(function () { // on a slow way it may still come: only an offer
        if (o === now && !o.over && !o.ready) show("The viewer is still being loaded", ["That takes long. If the network has changed, connect again.",
          row([button("Connect again", function () { start(body); }), closeLink()])]);
      }, 15000);
      o.timer = setTimeout(function () { if (!o.ready) finish(o, NOT_LOADED); }, 90000);
    };
    o.wait();
  }
  // fetchViewer gets the viewer's program, which the frame cannot fetch: an ArrayBuffer, null if
  // there is none for this kind of screen, false if it did not come. It is kept here, as browsers
  // keep no file of a site whose certificate they do not trust, and the unit sends it slowly.
  async function fetchViewer(o) {
    if (!d.viewer) return null;
    var keep = S.keeper(window.caches, window.crypto && window.crypto.subtle), had = await keep.get(d.viewer, Number(d.viewerSize));
    if (had) return had;
    try {
      var r = await fetch(d.viewer, { credentials: "omit" }), all = Number(d.viewerSize), at = 0, said = -1;
      if (!r.ok) return false;
      var out = new Uint8Array(all), from = r.body.getReader();
      for (;;) {
        var p = await from.read();
        if (p.done) break;
        if (o !== now || o.over) { from.cancel(); return false; }
        out.set(p.value, at); // (longer than said: it throws)
        at += p.value.length;
        if (o.wait) o.wait();
        var part = Math.floor(at * 100 / all);
        if (part !== said) status("loading the RDP viewer (once): " + (said = part) + " %");
      }
      if (at !== all) return false;
      keep.put(d.viewer, out.buffer.slice(0)); // (the frame is given the other one)
      return out.buffer;
    } catch (e) {
      return false;
    }
  }
  var NOT_LOADED = "The viewer did not load. The network may have changed: connect again.";
  function noTimers(o) { clearTimeout(o.first); clearTimeout(o.slow); clearTimeout(o.timer); }
  function fromFrame(o, m, body) {
    if (o !== now || o.over) return;
    if (m && m.t === "data") {
      var size = m.d instanceof ArrayBuffer ? m.d.byteLength : -1;
      if (size < 0 || !o.flow(performance.now(), size, o.ws ? o.ws.bufferedAmount : 0)) { finish(o, "The viewer sent more than a viewer does: the screen was ended."); return; }
      if (o.ws && o.ws.readyState === 1) o.ws.send(m.d);
      return;
    }
    if (m && m.t === "close") { finish(o, "The viewer has closed the screen."); return; }
    if (!o.flow(performance.now(), 0)) { finish(o, "The viewer sent more than a viewer does: the screen was ended."); return; }
    var s = SLC.screenSays(m);
    if (!s) return;
    o.here = true;
    if (s.word === "ready" && !o.ready) { o.ready = true; noTimers(o); open(o, body || {}); }
    if (s.word === "size") { status(s.w + " × " + s.h, "live"); get("paste").hidden = get("keyboard").hidden = view || !o.ws; }
    if (s.word === "stop") stopPaste("stopped");
    if (s.word === "notext") stopPaste("notext");
    if (s.word === "power") get("power").hidden = !manages || view;
    if (s.word === "over") finish(o, SLC.rdpOver(s.reason));
    if (s.word === "redirected") finish(o, "This server sends you to another one. Define that one as a system in con-ng.");
    if (s.word === "heavy") finish(o, "The screen was ended: what the device sent kept the viewer busy for too long, or took too much memory.");
    if (s.word === "exit") finish(o, "The device has closed the screen.");
    if (s.word === "cipher") finish(o, "The iLO wants its old encryption, which con-ng does not use: the screen was ended.");
    if (s.word === "failed") finish(o, !o.ready ? NOT_LOADED :
      "The picture could not be drawn: the device sent something that the viewer does not understand.");
  }
  function press(word) { if (now && now.port && !now.over) now.port.postMessage({ t: "do", word: word }); }
  function focus() { if (now && now.frame) { now.frame.focus(); press("focus"); } }

  // open asks the unit for the screen; body has the login if one was typed. The viewer is there
  // already: the device does not wait for it.
  async function open(o, body) {
    status("connecting…");
    card.hidden = true;
    if (o.end) body.end = o.end; // the screen to be ended for this one, also after the login was asked for
    var r = await call(api, body);
    if (body.password !== undefined) body.password = "";
    if (o !== now || o.over) { if (r.ok) call(api + "/end", { screen: r.data.screen }); return; }
    if (r.ok) { connect(o, r.data); return; }
    status("not connected", "gone");
    if (r.data.login === "needed") askLogin(o, r.data);
    else if (r.data.busy) { o.end = ""; askPlace(o, r.data); }
    else if (r.data.code === "login") askLogin(o, { user: o.asked ? o.asked.user : SLC.screenUser(sec), as: body.user, domain: body.domain, sec: sec, for: r.data.for }, r.data.error);
    else if (r.data.code === "first") first(o);
    else if (r.data.code === "cert" || r.data.code === "weaker") changed(o, r.data);
    else ended(o, "Not opened", r.data.error || "The unit gave no reason.");
  }
  function connect(o, got) {
    view = !!got.view;
    drawMarks();
    var ws = o.ws = new WebSocket("wss://" + location.host + "/ws/screen/" + n + "?screen=" + encodeURIComponent(got.screen));
    ws.binaryType = "arraybuffer";
    o.id = got.screen;
    ws.onopen = function () {
      if (o !== now || o.over) { ws.close(); return; }
      o.port.postMessage({ t: "open" });
      ["full", "fit", "leave"].forEach(function (b) { get(b).hidden = false; });
      get("full").hidden = !document.fullscreenEnabled;
      get("cad").hidden = view;
      focus();
    };
    ws.onmessage = function (e) {
      if (o !== now || o.over) return;
      if (typeof e.data !== "string") { o.port.postMessage({ t: "data", d: e.data }, [e.data]); return; }
      var w = JSON.parse(e.data);
      if (w.others) get("others").textContent = w.others.length ? "also here: " + w.others.join(", ") : "";
      if (w.idle_s !== undefined) still(w.idle_s);
      if (w.end !== undefined) o.why = w.end;
    };
    ws.onclose = function () {
      // The viewer may still be at the last bytes, with the server's own reason in them.
      setTimeout(function () { finish(o, o.why ? "Ended: " + o.why.replace(/\.$/, "") + "." : "The connection to the unit was lost."); }, d.kind === "rdp" ? 700 : 0);
    };
  }
  function over(o) {
    o.over = true;
    noTimers(o);
    var cut = stopPaste("closed"); // said on the card that comes now
    if (cut) note("");
    asked++;
    if (box) box.value = "";
    if (o.ws) o.ws.close();
    board.forget();
    showKeys(false);
    ["cad", "paste", "keyboard", "power", "fit", "full", "leave", "still"].forEach(function (b) { get(b).hidden = true; });
    get("others").textContent = "";
    return cut;
  }
  // finish ends an opening: its last picture stays, greyed.
  function finish(o, why) {
    if (o !== now || o.over) return;
    ended(o, "The screen is closed", why);
  }
  function ended(o, title, why) {
    var cut = over(o);
    if (document.fullscreenElement) document.exitFullscreen().catch(function () {});
    stage.classList.add("gone");
    status("closed", "gone");
    show(title, [why, cut, row([button("Connect again", function () { start(); }), closeLink()])]);
  }
  function closeLink() { var a = el("a", "button plain", "To the console page"); a.href = "/"; return a; }

  // --- The cards ---
  function askLogin(o, need, refused) {
    o.asked = need;
    if (need.sec !== sec) { sec = need.sec; drawMarks(); } // accepted anew since the page was loaded
    var form = el("form"), user = null, domain = null, rdp = d.kind === "rdp";
    form.autocomplete = "off";
    if (need.user) {
      user = el("input");
      user.name = "device-user";
      user.autocomplete = "off";
      user.maxLength = 256;
      user.value = need.as || "";
      var l = el("label", "", "User name at the device");
      l.appendChild(user);
      form.appendChild(l);
    }
    if (rdp) {
      domain = el("input");
      domain.name = "device-domain";
      domain.autocomplete = "off";
      domain.maxLength = 256;
      domain.value = need.domain || "";
      var ld = el("label", "", "Domain (empty: the machine's own user)");
      ld.appendChild(domain);
      form.appendChild(ld);
    }
    var pw = el("input");
    pw.type = "password";
    pw.name = "device-password";
    pw.autocomplete = "off";
    pw.maxLength = 1024;
    var lp = el("label", "", need.user ? "Password" : "VNC password");
    lp.appendChild(pw);
    form.appendChild(lp);
    var go = el("button", "", "Connect");
    form.appendChild(row([go, closeLink()]));
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var body = { password: pw.value, for: need.for };
      if (user) body.user = user.value;
      if (domain) body.domain = domain.value;
      pw.value = "";
      open(o, body);
    });
    show("Log in to " + name, [refused ? el("p", "error", refused) : null,
      need.changed ? el("p", "caution", "This system was changed while you typed, and your login was not sent. It is now: " + SLC.screenWay(sec)[0] + ".") : null,
      need.unread ? "There is a saved password, but this unit cannot read it: it has to be saved again in the system's settings. Type it for now:" : null,
      sec === "tls-plain" ? el("p", "caution", SLC.screenWay(sec)[1]) : null,
      !need.user ? "A VNC password has at most 8 characters. Use one that is used nowhere else." : null, form,
      el("p", "dim", "The login goes to the device and is not kept. con-ng records who opened this screen and when, not what is on it. con-ng never asks for its own password inside a screen.")]);
    if (user && user.value) pw.focus();
  }
  // A typed login is not kept while the question stands: it is asked for again.
  function askPlace(o, b) {
    var list = el("ul", "places");
    (b.open || []).forEach(function (x) {
      var li = el("li", "", S.openText(x) + " "), mine = x.who === d.user;
      if (mine || admin) li.appendChild(button(mine ? "End" : "End this one and open mine", function () {
        if (!mine && !confirm(x.who + (x.idle_s < 60 ? " works here now" : " has worked here until " + Math.round(x.idle_s / 60) + " min ago") + ". End it?")) return;
        o.end = x.id;
        open(o, {});
      }, "small"));
      list.appendChild(li);
    });
    show("No place is free", [S.busyText(b), b.open && b.open.length ? list : null, row([button("Try again", function () { open(o, {}); }), closeLink()])]);
  }
  // The device is not as accepted: no connection, for nobody, and no question here. In the words
  // of an SSH system whose host key changed.
  function changed(o, why) {
    over(o);
    stage.classList.add("gone");
    show(why.code === "cert" ? "The device's certificate has changed" : "The device no longer offers the accepted login", [
      "The unit refuses to connect, and no password was sent.", el("p", "dim", why.error),
      "An administrator can look at the device and accept what it shows now, in Settings, Systems: only if you know why it changed (a device replaced or reinstalled). Else something else may answer at its address.",
      again()]);
  }
  function first(o) {
    over(o);
    status("not connected", "gone");
    show("Not set up yet", ["Nothing is accepted for this device yet: an administrator makes the first connection in Settings, Systems.", again()]);
  }
  function again() { return row([button("Try again", function () { location.reload(); }), closeLink()]); }

  // --- The bar ---
  function still(s) {
    get("still").hidden = !s;
    get("still-text").textContent = "Still there? Without a key or the mouse this screen ends in about " + minutesOf(s) + ".";
  }
  function minutesOf(s) { return s >= 90 ? Math.round(s / 60) + " minutes" : s + " seconds"; }
  get("stay").addEventListener("click", function () {
    if (now && now.ws && now.ws.readyState === 1) now.ws.send('{"stay":true}');
    get("still").hidden = true;
    focus();
  });
  get("cad").addEventListener("click", function () { board.release(); press("cad"); focus(); });
  // The virtual keyboard: not while a text is typed, whose letters its modifiers would change.
  function showKeys(on) {
    get("keys").hidden = !on;
    get("keyboard").setAttribute("aria-expanded", on ? "true" : "false");
  }
  var board = SLCKeyboard.draw(get("keys"), function (code, down, mods) {
    if (now && now.port && !now.over) now.port.postMessage({ t: "do", word: "key", value: { code: code, down: down, mods: mods } });
  }, function () { return !!now && !now.over && !view && !pasting; });
  get("keyboard").addEventListener("click", function () {
    var on = get("keys").hidden;
    if (!on) board.release();
    showKeys(on);
    focus();
  });
  // Paste: one way, on the person's press only, and as key presses, so no clipboard of the device's is
  // needed. The text is kept nowhere but in the paster, and only while it types.
  var pasting = null, asked = 0, box = null;
  function note(text) { get("note-text").textContent = text; get("note").hidden = !text; }
  get("note-close").addEventListener("click", function () { note(""); focus(); });
  // stopPaste ends it, if there is one, and gives what there is to say of it.
  function stopPaste(why) {
    if (!pasting) return "";
    pasting.stop(why);
    return get("note-text").textContent;
  }
  function typeIn(o, text) {
    var b = get("paste");
    note("");
    board.release();
    o.port.postMessage({ t: "hold", on: true });
    b.textContent = "Stop pasting";
    pasting = S.paster(text, {
      type: function (ch) { o.port.postMessage({ t: "do", word: "text", value: ch }); },
      full: function () { return !o.ws || o.ws.readyState !== 1 || o.ws.bufferedAmount > 4096; },
      wait: function (f, ms) { return setTimeout(f, ms); },
      unwait: function (t) { clearTimeout(t); },
      shown: function (part) { b.textContent = "Stop pasting (" + Math.floor(part * 100) + " %)"; },
      ended: function (r) {
        pasting = null;
        o.port.postMessage({ t: "hold", on: false });
        b.textContent = "Paste";
        note(S.pasteText(r));
      }
    });
    focus();
  }
  // Where the browser does not give the text, the person puts it into a box.
  function askText(o) {
    box = el("textarea");
    box.rows = 5;
    box.spellcheck = false; // some browsers send what they check to somebody else
    box.autocomplete = "off";
    box.setAttribute("autocapitalize", "off");
    var l = el("label", "", "The text"), mine = box;
    l.appendChild(mine);
    function done(go) {
      var text = mine.value;
      mine.value = "";
      card.hidden = true;
      if (o !== now || o.over) return;
      if (go && text) typeIn(o, text); else focus();
    }
    show("Paste", ["The browser did not give con-ng the text that you copied. Paste it here, then press the button: it is typed into the screen as it is.", l,
      row([button("Type it", function () { done(true); }), button("Cancel", function () { done(false); }, "plain")])]);
    mine.focus();
  }
  get("paste").addEventListener("click", async function () {
    if (pasting) { stopPaste("stopped"); focus(); return; }
    var o = now, mine = ++asked, text = null;
    note("");
    try { text = await navigator.clipboard.readText(); } catch (e) { /* not there, or refused */ }
    if (o !== now || !o || o.over || view || pasting || mine !== asked) return;
    if (text === null) askText(o);
    else if (text) typeIn(o, text);
    else note("There is no text on your clipboard.");
  });
  document.addEventListener("keydown", function (e) { if (pasting && e.key === "Escape") stopPaste("stopped"); });
  get("fit").addEventListener("click", function () {
    var real = get("fit").textContent === "1:1";
    get("fit").textContent = real ? "Fit" : "1:1";
    press(real ? "real" : "fit");
    focus();
  });
  get("full").addEventListener("click", function () { // the bar and the picture together
    (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen()).then(focus, function () {});
  });
  get("leave").addEventListener("click", function () { if (now) finish(now, "You disconnected."); });
  get("power").addEventListener("click", function () {
    var o = now;
    show("Power of " + name, ["This presses the machine's power buttons. Whatever runs on it is lost if it does not end by itself.",
      row([["shutdown", "Shut down"], ["restart", "Restart"], ["reset", "Reset at once"]].map(function (x) {
        return button(x[1], function () { if (o === now && confirm(x[1] + ": " + name + "?")) press(x[0]); card.hidden = true; focus(); });
      }).concat([button("Cancel", function () { card.hidden = true; focus(); }, "plain")]))]);
  });
  window.addEventListener("pagehide", function () { if (now) over(now); });

  drawMarks();
  if (!d.can) { status("not here", "gone"); show("No screens here", ["This unit's software has no viewer for this kind of screen, or the unit has too little memory for it.", row([closeLink()])]); }
  else if (!sec) first({});
  else start();
});
