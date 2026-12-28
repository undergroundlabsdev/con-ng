// SPDX-License-Identifier: GPL-2.0-only
// The page around the locked frame, for the test: it gives the port as con-ng's page does, and
// keeps every message that the frame sends.
"use strict";
var got = [], said = [], loads = 0, port = null;
localStorage.setItem("con-ng.key", "SECRET");
document.addEventListener("DOMContentLoaded", function () {
  var f = document.getElementById("frame");
  f.addEventListener("load", function () {
    if (loads++) return;
    var ch = new MessageChannel();
    port = ch.port1;
    port.onmessage = function (e) {
      got.push(e.data instanceof Object && e.data.d ? { t: e.data.t, d: Array.from(new Uint8Array(e.data.d)) } : e.data);
      var s = SLC.screenSays(e.data);
      if (s) said.push(s);
    };
    f.contentWindow.postMessage({ t: "port", options: { outside: f.dataset.outside, inside: location.origin, stun: "10.66.0.1:34780", attempt: new URLSearchParams(location.search).get("try") } }, "*", [ch.port2]);
    port.postMessage({ t: "open" });
  });
});
