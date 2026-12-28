// SPDX-License-Identifier: GPL-2.0-only
// mothership's page logic, without the DOM (tested with node: jstest/mlogic.test.js). ES5,
// like the unit's logic.js: the pages load it before home.js.
"use strict";
var M = (function () {
  var M = {};

  // portLabel is a port's label, as the server makes it (web/bookmarks.go portLabel):
  // "Device – Port name (N)", with "port N" for a port without a name. The pages use the
  // server's label; this one only where there is none yet (a window opened before the
  // unit's first answer).
  M.portLabel = function (unit, name, n) {
    var l = M.portNumberLabel(n);
    return unit + " – " + (name ? name : l === String(n) ? "port " + n : l) + " (" + l + ")";
  };

  // portNumberLabel is what a person sees a port called by, as the unit's page has it
  // (logic.js portLabel, the same table): a serial port's number ("3"); a defined system's
  // letter, 101 to 116 being "NET-A" to "NET-P". kind is the port's kind ("serial" or
  // "system"); without one a system's number is taken for a system. Anything not a number is
  // given back as it is. The wire and the URLs keep the number.
  M.portNumberLabel = function (n, kind) {
    var x = Number(n);
    if (kind !== "serial" && String(x) === String(n) && x >= 101 && x <= 116) return "NET-" + String.fromCharCode(65 + x - 101);
    if (kind !== "serial" && String(x) === String(n) && x >= 201 && x <= 216) return "USB-" + (x - 200);
    return String(n);
  };

  // colorOK says whether c is #rrggbb: only such a colour goes into a style.
  M.colorOK = function (c) {
    return typeof c === "string" && /^#[0-9a-fA-F]{6}$/.test(c);
  };

  // filterNote is the line under the filter box for its answer (GET /api/tree?q=): that
  // nothing matched, that more matched than were given, and the server's note.
  M.filterNote = function (a) {
    if (!a) return "";
    var parts = [];
    if (!a.matches || a.matches.length === 0) parts.push("Nothing matches.");
    if (a.more) parts.push("More ports match than are shown: narrow the filter.");
    if (a.note) parts.push(a.note + ".");
    return parts.join(" ");
  };

  // pathText is a branch's path as one line: Root › Datacenters › Primary.
  M.pathText = function (path) {
    return (path || []).map(function (c) { return c.name; }).join(" › ");
  };

  // portMark is the dot before a port in the tree: an alert, a port that can be opened
  // (its unit answered and gives the person access), or one that cannot.
  M.portMark = function (p) {
    if (p.alert) return { cls: "bad", glyph: "●", text: "alert" };
    if (p.access) return { cls: "up", glyph: "●", text: "online" };
    return { cls: "off", glyph: "○", text: "offline" };
  };

  // treeState is which branches of the tree are open, kept in store (sessionStorage) under
  // ms.tree.open as a list of ids; with nothing kept, Root (root) is open. A store that
  // cannot be read or written leaves the state in the page alone.
  M.TREE_KEY = "ms.tree.open";
  M.treeState = function (store, root) {
    var open = {};
    var kept = null;
    try { kept = store ? JSON.parse(store.getItem(M.TREE_KEY)) : null; } catch (e) { kept = null; }
    if (Array.isArray(kept)) {
      kept.forEach(function (id) { if (typeof id === "string" && id) open[id] = true; });
    } else if (root) {
      open[root] = true;
    }
    function save() {
      try { if (store) store.setItem(M.TREE_KEY, JSON.stringify(Object.keys(open))); } catch (e) { }
    }
    var st = {
      isOpen: function (id) { return open[id] === true; },
      set: function (id, on) {
        if (!id || st.isOpen(id) === !!on) return;
        if (on) open[id] = true; else delete open[id];
        save();
      }
    };
    return st;
  };

  // A defined system (a network device the unit reaches by SSH) is port 101 to 116: it has
  // no break, no tags and no bookmark.
  M.isSystem = function (n) { return typeof n === "number" && n >= 101 && n <= 116; };

  // A USB console (201 to 216) is named by its permanent id, "usb-ID", never by its number, which
  // another adapter may get. portRef is what the pages name a port by: its number, or that.
  // refOf reads one from an attribute.
  M.portRef = function (n, usb) { return usb ? "usb-" + usb : n; };
  M.refOf = function (s) { return /^[0-9]+$/.test(s) ? Number(s) : String(s); };
  M.isUSB = function (port) { return typeof port === "string" && port.indexOf("usb-") === 0; };
  // isAway says whether a terminal ended because its USB console is not there (web/usb.go).
  M.isAway = function (why) { return why === "unplugged" || why === "this USB console is not there"; };

  // A terminal window is named by its port: "ID:N" (winKey). parseWinKey reads one (from
  // ?open= or ms.windows): a device id of letters, digits, _ and -, a port 1 to 48 or a
  // system 101 to 116 as written by winKey, or a USB console by its id; null for anything else.
  M.MAX_PORT = 48;
  M.winKey = function (device, port) { return device + ":" + port; };
  M.parseWinKey = function (s) {
    var u = typeof s === "string" ? /^([A-Za-z0-9_-]{1,64}):(usb-[0-9a-f]{32})$/.exec(s) : null;
    if (u) return { device: u[1], port: u[2], key: s };
    var m = typeof s === "string" ? /^([A-Za-z0-9_-]{1,64}):([1-9][0-9]{0,2})$/.exec(s) : null;
    if (!m || (Number(m[2]) > M.MAX_PORT && !M.isSystem(Number(m[2])))) return null;
    return { device: m[1], port: Number(m[2]), key: s };
  };

  // windowsKept reads the open windows as windows.js keeps them in localStorage under
  // ms.windows: the view's name, the windows in the order opened ({device, port, key,
  // label}), the most recently used first (mru) and what each pane shows (panes); what is
  // not a window, or is one twice, is dropped. Anything unreadable is no windows.
  M.WINDOWS_KEY = "ms.windows";
  M.windowsKept = function (text) {
    var out = { user: "", view: "1", wins: [], mru: [], panes: [] }, s = null, seen = {};
    try { s = JSON.parse(text); } catch (e) { s = null; }
    if (!s || typeof s !== "object" || !Array.isArray(s.wins)) return out;
    if (typeof s.user === "string") out.user = s.user;
    if (typeof s.view === "string" || typeof s.view === "number") out.view = String(s.view);
    s.wins.forEach(function (w) {
      var k = w && typeof w === "object" ? M.parseWinKey(M.winKey(w.device, w.port)) : null;
      if (!k || seen[k.key]) return;
      seen[k.key] = true;
      k.label = typeof w.label === "string" ? w.label.slice(0, 300) : "";
      out.wins.push(k);
    });
    if (Array.isArray(s.mru)) out.mru = s.mru.filter(function (k, i) { return seen[k] === true && s.mru.indexOf(k) === i; });
    if (Array.isArray(s.panes)) out.panes = s.panes.slice(0, 4).map(function (k) { return seen[k] === true ? k : null; });
    return out;
  };

  // The browser notification of alerts (alerts.js). alertKeys are the localStorage keys of
  // a person's choice (on: "1") and of the id notified last: per mothership user, so that
  // two people sharing a browser keep their own.
  M.alertKeys = function (user) {
    return { on: "ms.alerts.on." + user, last: "ms.alerts.last." + user };
  };

  // alertStep is what one answer of GET /api/alerts/summary gives, with notifications on
  // or off and last the id notified last ("" for none yet): the id to keep, and the
  // notification to show (null for none). Off, nothing changes. The first look after
  // turning on only remembers the newest; after that a newest above the last is notified
  // once, with "and N more" when several came since.
  M.alertStep = function (on, last, s) {
    var keep = { last: last, note: null };
    var n = s && s.newest;
    if (!on || !n || typeof n.id !== "number" || !(n.id > 0)) return keep;
    var prev = Number(last);
    if (last === "" || !(prev > 0)) return { last: String(n.id), note: null };
    if (n.id <= prev) return keep;
    var body = String(n.label || "") + ": " + String(n.text || "");
    if (s.more > 0) body += " and " + s.more + " more";
    return { last: String(n.id), note: { title: "mothership alert", body: body, tag: "mothership-alert" } };
  };

  return M;
})();
if (typeof module !== "undefined") module.exports = M;
