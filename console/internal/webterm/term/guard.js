// SPDX-License-Identifier: GPL-2.0-only
// The login's second secret, the key, in the browser (internal/guard says why there is one).
// The first script of every page of both web UIs and of mothership's. It keeps the key in
// localStorage, which no page on another port of this name can read, and proves it:
//   fetch      the header X-Con-Ng-Key, to our own origin only;
//   WebSocket  the subprotocols "con-ng", "key.KEY", to our own origin only;
//   forms and downloads   a ticket in the address, good once;
//   pages      asked for without a proof they are the loader page, where this script gets a
//              ticket and comes back with it.
// The pages' own scripts call fetch and WebSocket as they always did; one that navigates
// to an address under /api/ itself uses ConNG.ticketed(method, address).
//
// Attributes of its own script element: data-store, the key's name ("con-ng.key");
// data-guard="load", this is the loader page; data-guard="take", the page after a login, with
// data-key and data-next.
"use strict";
(function () {
  var me = document.currentScript, d = me ? me.dataset : {};
  var STORE = d.store || "con-ng.key", TRIES = STORE + ".tries", NEWEST = STORE + ".new";
  var TICKET = /[?&]ticket=[0-9a-f]{64}$/;
  var NOSTORE = "This browser does not let con-ng keep anything. Allow site data (cookies) for this address.";
  // A device's page on another port of this name can set and change cookies here, never read these.
  var MANY = "A device's page at this address may have set too many cookies. Open this address in a private window: that works at once. " +
    "Or remove its cookies: click the sign left of the address, then cookies and site data.";
  var NOTKEPT = "The password was right, but this browser did not keep the login. A device's page at this address may have changed it. " +
    "Close the pages of devices, or use a private window, then log in again.";
  var plainFetch = window.fetch, PlainSocket = window.WebSocket;
  var byTicket = TICKET.test(location.search);
  var onLogin = location.pathname === "/login" && !d.guard;
  var sending = false; // the login form is on its way

  function key() {
    try { return localStorage.getItem(STORE) || ""; } catch (e) { return ""; }
  }
  // Forgets the key k, not one that another tab has stored since.
  function forget(k) {
    try { if (key() === k) localStorage.removeItem(STORE); } catch (e) { }
  }
  // Whether a login was made here in the last 30 s: if it is refused now, it was not kept.
  function justNow() {
    try { var t = Date.now() - Number(sessionStorage.getItem(NEWEST) || 0); return t >= 0 && t < 30000; } catch (e) { return false; }
  }
  function noteLogin(on) {
    try { if (on) sessionStorage.setItem(NEWEST, String(Date.now())); else sessionStorage.removeItem(NEWEST); } catch (e) { }
  }
  function here() { return location.pathname + location.search.replace(TICKET, ""); }
  function wait(ms) { return new Promise(function (done) { setTimeout(done, ms); }); }
  // Whether another tab has logged in since k was read. Its cookie is this tab's at once, its key
  // a moment later: a refusal in between is not the end of the login.
  async function changed(k) {
    if (key() === k) await wait(500);
    return key() !== "" && key() !== k;
  }

  // --- What scripts send. ---

  window.fetch = async function (input, init) {
    var req = typeof Request === "function" && input instanceof Request ? input : null, u;
    try { u = new URL(req ? req.url : String(input), location.href); } catch (e) { return plainFetch.call(window, input, init); }
    if (u.origin !== location.origin) return plainFetch.call(window, input, init);
    function send(k) {
      var h = new Headers(init && init.headers ? init.headers : req ? req.headers : undefined);
      if (k) h.set("X-Con-Ng-Key", k);
      // same-origin: were an answer ever to send it on to another port, the key does not go along
      return plainFetch.call(window, input, Object.assign({}, init, { headers: h, mode: "same-origin" }));
    }
    var k = key(), resp = await send(k);
    var method = String(init && init.method || req && req.method || "GET").toUpperCase();
    if (resp.status === 401 && method === "GET" && await changed(k)) resp = await send(key());
    return resp;
  };

  function Socket(url, protocols) {
    var u = null, k = key();
    try { u = new URL(url, location.href); } catch (e) { }
    if (k && u && location.protocol === "https:" && u.protocol === "wss:" && u.host === location.host)
      return new PlainSocket(url, ["con-ng", "key." + k].concat(protocols || []));
    return protocols === undefined ? new PlainSocket(url) : new PlainSocket(url, protocols);
  }
  if (PlainSocket) {
    Socket.prototype = PlainSocket.prototype;
    ["CONNECTING", "OPEN", "CLOSING", "CLOSED"].forEach(function (s) { Socket[s] = PlainSocket[s]; });
    window.WebSocket = Socket;
  }

  // --- Tickets. ---

  // clean writes the path as the Opengear's web server hands it on, one slash for several: the
  // ticket is for that address. (Its other changes do not matter: escapes are compared undone.)
  function clean(target) {
    var i = (target + "?").indexOf("?");
    return target.slice(0, i).replace(/\/{2,}/g, "/") + target.slice(i);
  }
  // ask gets a ticket: { url } the address with it, { refused } the login has ended (had: there
  // was a key), { bad } no such address, { old } the unit has no tickets (an older version),
  // { away } no answer now (many: too many cookies).
  async function ask(method, target) {
    target = clean(target);
    for (var again = 0; ; again++) {
      var k = key(), resp;
      if (!k) return { refused: true };
      try {
        resp = await plainFetch.call(window, "/api/ticket", { method: "POST", credentials: "same-origin", cache: "no-store",
          headers: { "Content-Type": "application/json", "X-Con-Ng-Key": k }, body: JSON.stringify({ method: method, target: target }) });
        if (resp.status === 200 && !resp.redirected) {
          var t = (await resp.json()).ticket;
          return { url: location.origin + target + (target.indexOf("?") < 0 ? "?" : "&") + "ticket=" + t };
        }
      } catch (e) { return { away: true }; }
      if (resp.status === 401) {
        if (again < 3 && await changed(k)) continue;
        forget(k);
        return { refused: true, had: true };
      }
      if (resp.status === 400) return { bad: true };
      return resp.redirected || resp.status === 404 ? { old: true } : { away: true, many: resp.status === 431 };
    }
  }
  window.ConNG = {
    ticketed: async function (method, target) {
      var a = await ask(method, target);
      if (!a.url) throw new Error(a.refused ? "logged out" : "no ticket");
      return a.url;
    },
  };

  // --- Loading a page. ---

  function say(text, href) {
    var p = document.getElementById("guard");
    if (!p) return;
    p.textContent = text + " ";
    p.style.animation = "none"; // seen at once
    if (href) {
      var a = document.createElement("a");
      a.href = href;
      a.textContent = "Log in";
      p.appendChild(a);
    }
  }
  // Whether target has come back to the loader page three times within 10 s, ticket and all.
  function tooOften(target) {
    var now = Date.now(), t = null;
    try {
      t = JSON.parse(sessionStorage.getItem(TRIES) || "null");
      var at = (t && t.target === target ? t.at : []).filter(function (x) { return now - x < 10000 && x <= now; });
      if (at.length >= 3) return true;
      sessionStorage.setItem(TRIES, JSON.stringify({ target: target, at: at.concat(now) }));
    } catch (e) { }
    return false;
  }
  async function open(target, hash) {
    for (var n = 1, hint = false; ; n++) {
      // (over HTTP/2 a browser may not say that the cookies were too many, or say nothing for long)
      var slow = setTimeout(function () { hint = true; say("No answer yet. If this stays: " + MANY); }, 10000);
      var a = await ask("GET", target);
      clearTimeout(slow);
      if (a.refused && a.had && justNow()) { noteLogin(false); say(NOTKEPT, "/login"); return; }
      if (a.refused) { location.replace(location.origin + "/login"); return; }
      if (a.bad) { say("This address cannot be opened.", "/login"); return; }
      if (!a.away) break;
      say("No answer. Trying again every few seconds." + (hint || a.many || n > 1 ? " If this stays: " + MANY : ""));
      await wait(3000);
    }
    if (tooOften(target)) { say("This page could not be loaded. Log in again.", "/login"); return; }
    if (a.old) { location.reload(); return; }
    location.replace(a.url + hash);
    if (target.indexOf("/api/") === 0) { // a download: this page stays
      await wait(5000);
      say("The download has begun. This page can be closed.");
    }
  }

  // A file is not fetched because some page has sent the browser here (a device's could, and a
  // backup would lie in the downloads): only on a click, and not on the second of a double click
  // that was meant for that page.
  function offer(target) {
    say("A file from this address: " + target + ". Take it only if you asked for it yourself.");
    var p = document.getElementById("guard"), b = document.createElement("button");
    if (!p) return;
    b.type = "button";
    b.textContent = "Download";
    b.disabled = true;
    b.onclick = function () { b.disabled = true; open(target, ""); };
    p.appendChild(b);
    setTimeout(function () { b.disabled = false; }, 1000);
  }

  if (d.guard === "take") {
    var k = d.key, next = d.next || "/";
    me.removeAttribute("data-key");
    if (!/^\/(?!\/)[^\\\s]*$/.test(next)) next = "/";
    try { localStorage.setItem(STORE, k); } catch (e) { }
    noteLogin(true);
    if (key() === k) open(next, "");
    else say(NOSTORE, "/login");
    return;
  }
  if (d.guard === "load") {
    if (clean(here()).indexOf("/api/") === 0) offer(here());
    else open(here(), location.hash);
    return;
  }

  // --- An ordinary page. ---

  if (byTicket) history.replaceState(history.state, "", location.origin + here() + location.hash);
  try { sessionStorage.removeItem(TRIES); } catch (e) { }

  function kept() { // whether this browser keeps things here
    try {
      localStorage.setItem(STORE + ".test", "1");
      var ok = localStorage.getItem(STORE + ".test") === "1";
      localStorage.removeItem(STORE + ".test");
      return ok && navigator.cookieEnabled !== false;
    } catch (e) { return false; }
  }
  function note(text) { // above the login form, once
    var f = document.querySelector("form"), p = document.getElementById("guardnote");
    if (p || !f) return;
    p = document.createElement("p");
    p.id = "guardnote";
    p.className = "error";
    p.setAttribute("role", "alert");
    p.textContent = text;
    f.insertBefore(p, f.firstChild);
  }
  if (onLogin) document.addEventListener("DOMContentLoaded", async function () {
    if (!kept()) { note(NOSTORE); return; }
    // Logged in already: on, unless the server has just shown the form to this very login (one
    // that waits for its second step).
    if (byTicket || !key() || document.querySelector(".error")) return;
    var was = justNow(), a = await ask("GET", "/login");
    if (a.url && !sending) location.replace(a.url);
    if (a.refused && was) { noteLogin(false); note(NOTKEPT); }
  });

  var busy = new WeakSet(); // forms on their way: a second click sends nothing
  window.addEventListener("submit", async function (ev) {
    var f = ev.target, by = ev.submitter;
    if (ev.defaultPrevented) return; // a form the page's script sends itself
    function attr(name) {
      return by && by.hasAttribute("form" + name) ? by.getAttribute("form" + name) : f.getAttribute(name);
    }
    if ((attr("method") || "get").toLowerCase() !== "post") return;
    var u = new URL(attr("action") || here(), location.href);
    if (u.origin !== location.origin) return;
    if (u.pathname === "/login") { // needs no proof
      if (kept()) sending = true;
      else { ev.preventDefault(); note(NOSTORE); }
      return;
    }
    ev.preventDefault();
    if (busy.has(f)) return;
    busy.add(f);
    var a = await ask("POST", u.pathname + u.search);
    if (!a.url) {
      busy.delete(f);
      if (a.refused) location.assign("/login");
      else alert("No answer: nothing was sent. Try again. If this stays: " + MANY);
      return;
    }
    if (u.pathname === "/logout") { forget(key()); noteLogin(false); }
    var was = f.getAttribute("action"), pressed = null;
    if (by && by.name) {
      pressed = document.createElement("input");
      pressed.type = "hidden";
      pressed.name = by.name;
      pressed.value = by.value;
      f.appendChild(pressed);
    }
    f.setAttribute("action", a.url);
    f.setAttribute("method", "post");
    HTMLFormElement.prototype.submit.call(f); // no second submit event
    if (was === null) f.removeAttribute("action"); else f.setAttribute("action", was);
    if (pressed) pressed.remove();
    await wait(2000);
    busy.delete(f);
  });

  var passing = false;
  window.addEventListener("click", async function (ev) {
    if (passing || ev.defaultPrevented || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
    var l = ev.target && ev.target.closest ? ev.target.closest("a[href]") : null;
    if (!l || l.target && l.target !== "_self") return;
    var u = new URL(l.getAttribute("href"), location.href);
    if (u.origin !== location.origin || u.pathname.indexOf("/api/") !== 0) return;
    ev.preventDefault();
    var a = await ask("GET", u.pathname + u.search);
    if (a.refused) { location.assign("/login"); return; }
    if (!a.url) { alert("No answer. Try again. If this stays: " + MANY); return; }
    var go = document.createElement("a");
    go.href = a.url;
    if (l.hasAttribute("download")) go.setAttribute("download", l.getAttribute("download"));
    document.body.appendChild(go);
    passing = true;
    try { go.click(); } finally { passing = false; }
    go.remove();
  });

  // Logged out in another tab; or this page brought back by Back after a logout.
  window.addEventListener("storage", function (ev) {
    if (!onLogin && (ev.key === STORE || ev.key === null) && !key()) location.assign("/login");
  });
  window.addEventListener("pageshow", function (ev) {
    if (!onLogin && ev.persisted && !key()) location.replace("/login");
  });
})();
