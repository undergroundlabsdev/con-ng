// SPDX-License-Identifier: GPL-2.0-only
// Every mothership page with the top bar (templates/layout.html): asks GET
// /api/alerts/summary at once and every 30 s, shows the number of open alerts the person
// may see on the Alerts button (red above 0), and, when the person turned it on in this
// browser (the Alerts page's "Notify me in this browser", which asks the browser's
// permission), shows a notification when a newer alert comes. The choice and the id
// notified last are kept in localStorage per mothership user (M.alertKeys); the first look
// after turning on only remembers the newest (M.alertStep). The notification's tag
// "mothership-alert" makes the browser show one, whichever tab notified. A 401 (the
// session ended) stops the asking; the page itself goes to /login when the person acts.
// Texts are put in as text (textContent and the notification's body), never as HTML.
"use strict";
(function () {
  var POLL = 30000;
  var btn = document.getElementById("alertsbtn");
  if (!btn || typeof M === "undefined") return;
  var count = btn.querySelector(".count");
  var keys = M.alertKeys(btn.getAttribute("data-user") || "");
  var notifyBtn = document.getElementById("notifybtn");
  var notifyNote = document.getElementById("notifynote");
  var timer = null;

  function store() {
    try { return localStorage; } catch (e) { return null; } // refused by the browser's settings
  }
  function get(k) {
    var s = store();
    try { return s ? s.getItem(k) || "" : ""; } catch (e) { return ""; }
  }
  function set(k, v) {
    var s = store();
    try { if (s) { if (v === "") s.removeItem(k); else s.setItem(k, v); } } catch (e) { }
  }
  function canNotify() { return typeof Notification !== "undefined"; }
  function isOn() { return get(keys.on) === "1" && canNotify() && Notification.permission === "granted"; }

  function showCount(n) {
    count.textContent = String(n);
    if (n > 0) btn.classList.add("bad"); else btn.classList.remove("bad");
  }

  function notify(note) {
    try {
      new Notification(note.title, { body: note.body, tag: note.tag });
    } catch (e) { } // a browser that shows them only from its service worker: none
  }

  function ask() {
    var on = isOn();
    var last = get(keys.last);
    var url = "/api/alerts/summary" + (on && Number(last) > 0 ? "?after=" + encodeURIComponent(last) : "");
    fetch(url, { cache: "no-store", credentials: "same-origin" }).then(function (r) {
      if (r.status === 401) { clearInterval(timer); return null; }
      return r.ok ? r.json() : null;
    }).then(function (s) {
      if (!s) return;
      if (typeof s.count === "number") showCount(s.count);
      var step = M.alertStep(on, last, s);
      if (step.last !== last) set(keys.last, step.last);
      if (step.note) notify(step.note);
    }, function () { }); // mothership out of reach: the next look tries again
  }

  // --- The Alerts page's button. ---
  function drawNotify(text) {
    if (!notifyBtn) return;
    notifyBtn.hidden = false;
    notifyBtn.textContent = isOn() ? "Stop notifying in this browser" : "Notify me in this browser";
    if (notifyNote) notifyNote.textContent = text || "";
  }
  if (notifyBtn) {
    notifyBtn.addEventListener("click", function () {
      if (isOn()) {
        set(keys.on, "");
        drawNotify("Notifications are off in this browser.");
        return;
      }
      if (!canNotify()) {
        drawNotify("This browser shows no notifications.");
        return;
      }
      Promise.resolve(Notification.requestPermission()).then(function (p) {
        if (p !== "granted") {
          drawNotify("The browser did not allow notifications: allow them for this site in its settings.");
          return;
        }
        set(keys.on, "1");
        set(keys.last, ""); // the next look remembers the newest without notifying
        drawNotify("Notifications are on in this browser.");
        ask();
      });
    });
    drawNotify(get(keys.on) === "1" && canNotify() && Notification.permission !== "granted" ?
      "The browser no longer allows notifications: turn them on again." : "");
  }

  ask();
  timer = setInterval(ask, POLL);
})();
