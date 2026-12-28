// SPDX-License-Identifier: GPL-2.0-only
// The console page's first request for its ports, made as soon as the page starts: the
// page's other scripts (logic.js, console.js) arrive after it, and console.js's first poll
// takes this answer rather than asking again. Loaded async in the page's head; if
// console.js runs first, it asks for itself. Nothing else is here.
"use strict";
var SLCFirstPorts = fetch("/api/ports", { credentials: "same-origin", cache: "no-store" });
SLCFirstPorts.catch(function () { }); // console.js asks again
