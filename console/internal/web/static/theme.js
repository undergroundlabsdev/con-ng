// SPDX-License-Identifier: GPL-2.0-only
// The page's colours: Auto (the system's light or dark), Light, Dark, as this browser keeps
// them. Loaded first (not deferred), so that a dark page never shows light first. The
// header's theme button (#theme) goes round them.
"use strict";
(function () {
  var key = "slc.theme";
  function apply(t) {
    if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
    else delete document.documentElement.dataset.theme;
  }
  var now = localStorage.getItem(key) || "auto";
  apply(now);
  var names = { auto: "Auto", light: "Light", dark: "Dark" };
  document.addEventListener("DOMContentLoaded", function () {
    var b = document.getElementById("theme");
    if (!b) return;
    function show() {
      b.textContent = "◐ " + names[now];
      b.title = "Colours: " + names[now] + (now === "auto" ? " (the system's light or dark)" : "") + ". Click for the next.";
    }
    show();
    b.addEventListener("click", function () {
      now = SLC.themeNext(now);
      localStorage.setItem(key, now);
      apply(now);
      show();
    });
  });
})();
