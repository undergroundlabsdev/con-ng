// SPDX-License-Identifier: GPL-2.0-only
// The page of a pop-out link: it opens the system's port for this login and goes on to the
// device's page there, or says why it cannot. By itself it does so only after a click in con-ng's
// own page a moment ago; otherwise it asks, for any page can send a browser here. What it goes to is made from this page's own name and
// the number the unit gives; the device has no word in it.
"use strict";
(function () {
  var L = SLC;
  var main = document.getElementById("opening"), n = main.dataset.n;
  var text = document.getElementById("opening-text"), asks = document.getElementById("opening-asks");
  var allow = document.getElementById("opening-allow"), again = document.getElementById("opening-again");

  async function call(rest, body) {
    var opts = { method: "POST", credentials: "same-origin", cache: "no-store", headers: {} };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    var resp, data = null;
    try { resp = await fetch("/api/ports/" + n + "/open" + rest, opts); } catch (e) { return { error: "The unit did not answer." }; }
    if (resp.status === 401) { location.replace("/login"); return { error: "Log in again." }; }
    try { data = await resp.json(); } catch (e) { }
    if (!resp.ok || !data) return { error: (data && data.error) || ("Refused (" + resp.status + ").") };
    return { data: data };
  }
  function failed(why) {
    text.textContent = why;
    asks.hidden = allow.hidden = true;
    again.textContent = "Try again";
    again.hidden = false;
    again.onclick = go;
  }
  function on(st) {
    asks.hidden = allow.hidden = again.hidden = true;
    text.textContent = "Going on to the system's page…";
    location.replace(L.openAt(location.hostname, st.port, true));
  }
  async function go() {
    again.hidden = true;
    text.textContent = "Opening the system's page…";
    var r = await call("");
    if (r.error) { failed(r.error); return; }
    var st = r.data;
    if (!st.open || !st.web || !(st.port > 0)) { failed(st.failure || "It could not be opened."); return; }
    // A browser may come to the device's port from another address than to this page (IPv4 and
    // IPv6): it was refused, and here it is again.
    if (!st.refused.length) { on(st); return; }
    var address = st.refused[0].address;
    text.textContent = "The system is open.";
    asks.textContent = "A connection from " + address + " was refused just now. Is it yours? Everybody at this address can then reach the device while it is open.";
    asks.hidden = allow.hidden = again.hidden = false;
    again.textContent = "No, go on";
    again.onclick = function () { on(st); };
    allow.onclick = async function () {
      allow.hidden = true;
      var a = await call("/allow", { address: address });
      if (a.error) failed(a.error); else on(a.data);
    };
  }
  // Not active at once: the second of a double click may have been meant for the page before.
  function offer() {
    text.textContent = "This opens " + main.dataset.label + " for your address. Go on only if you asked for it yourself.";
    again.textContent = "Open " + main.dataset.label;
    again.onclick = go;
    again.disabled = true;
    again.hidden = false;
    setTimeout(function () { again.disabled = false; }, 1000);
  }
  if (L.takeOpening(localStorage, n, Date.now())) go(); else offer();
})();
