// SPDX-License-Identifier: GPL-2.0-only
// The console page's logic, apart from the page itself: what a port's tile shows, which
// ports are on screen, and the settings form. No DOM here, so Node can test it
// (jstest/logic.test.js). In the browser it is the global SLC.
"use strict";
var SLC = (function () {
  // A device is taken to be there if it has sent something this recently (seconds).
  var SEEN_S = 900;

  // mark is a port's status sign, shape and colour together; the first that holds:
  // off, failed, a device there (DSR on or data lately), nothing seen.
  function mark(p) {
    if (p.off) return { glyph: "⁄", cls: "off", text: "turned off" };
    if (p.state.indexOf("error") === 0) return { glyph: "✕", cls: "bad", text: p.state };
    if (p.state === "open" && (p.dsr || (p.idle_s >= 0 && p.idle_s <= SEEN_S))) {
      return { glyph: "●", cls: "up", text: "device there" };
    }
    return { glyph: "○", cls: "idle", text: p.state === "open" ? "nothing seen" : p.state };
  }

  function ago(s) {
    if (s < 0) return "never";
    if (s < 60) return s + " s ago";
    if (s < 3600) return Math.floor(s / 60) + " min ago";
    if (s < 86400) return Math.floor(s / 3600) + " h ago";
    return Math.floor(s / 86400) + " d ago";
  }

  function who(p) {
    return p.attached.length ? p.attached.map(function (a) { return a.user + " (" + a.via + ")"; }).join(", ") : "nobody";
  }

  // tileTitle is the hover text of a port's tile; its tags while the unit is enrolled with
  // a mothership (p.tags is there only then).
  function tileTitle(p) {
    var m = mark(p);
    return "Port " + p.n + " · " + p.label + "\n" + m.text + (p.off ? "" : " · " + p.line) +
      "\n" + (p.ssh_off ? "SSH off" : "SSH on " + p.ssh_port) +
      "\nAttached: " + who(p) + "\nLast data from the device: " + ago(p.idle_s) +
      (p.tags && p.tags.length ? "\nTags: " + tagNames(p.tags) : "");
  }

  // tagNames is a list of tags as words: "dmz, firewall".
  function tagNames(tags) { return tags.map(function (t) { return t.name; }).join(", "); }

  // tagPick is every tag (as GET /api/tags gives them), each with on: the port carries it.
  function tagPick(all, on) {
    var ids = (on || []).map(function (t) { return t.id; });
    return all.map(function (t) { return { id: t.id, name: t.name, color: t.color, ink: t.ink, comment: t.comment, on: ids.indexOf(t.id) >= 0 }; });
  }

  // tagIndex is the tag table (GET /api/tags's tags) by id.
  function tagIndex(list) {
    var t = {};
    (list || []).forEach(function (x) { t[x.id] = x; });
    return t;
  }

  // tagsOf is a port's tags (its ids, as /api/ports gives them) from the table, in the
  // port's order; an id the table lacks yet is left out. No ids (the unit not enrolled):
  // undefined, so that nothing of tags shows.
  function tagsOf(ids, table) {
    if (!ids) return undefined;
    return ids.map(function (id) { return table[id]; }).filter(function (t) { return !!t; });
  }

  // tagsKey is what a drawing of tags depends on: it is redrawn only when this changes.
  function tagsKey(tags) {
    return (tags || []).map(function (t) { return [t.id, t.name, t.color, t.ink, t.comment].join("\u0000"); }).join("\u0001");
  }

  // active says whether data passed since the previous poll.
  function active(prev, p) {
    return !!prev && (prev.bytes_in !== p.bytes_in || prev.bytes_out !== p.bytes_out);
  }

  function pad(panes, k) {
    var out = panes.slice(0, k);
    while (out.length < k) out.push(null);
    return out;
  }

  // placePanes brings port into view among k panes: where it is if it is on screen, else
  // in an empty pane, else in place of the pane least recently used (mru: most recent first).
  // The other panes keep their places.
  function placePanes(panes, mru, k, port) {
    var out = pad(panes, k);
    if (out.indexOf(port) >= 0) return out;
    var empty = out.indexOf(null);
    if (empty >= 0) {
      out[empty] = port;
      return out;
    }
    var at = 0, worst = -1;
    out.forEach(function (q, i) {
      var r = mru.indexOf(q);
      if (r < 0) r = Infinity;
      if (r > worst) { worst = r; at = i; }
    });
    out[at] = port;
    return out;
  }

  // fitPanes gives k panes for a new view: the most recently used of those on screen, in
  // their order; with room left, the most recent other tabs.
  function fitPanes(panes, mru, k) {
    var shown = panes.filter(function (q) { return q !== null; });
    if (shown.length > k) {
      var keep = shown.slice().sort(function (a, b) { return mru.indexOf(a) - mru.indexOf(b); }).slice(0, k);
      shown = shown.filter(function (q) { return keep.indexOf(q) >= 0; });
    }
    mru.forEach(function (q) {
      if (shown.length < k && shown.indexOf(q) < 0) shown.push(q);
    });
    return pad(shown, k);
  }

  // The server's rule for names.
  function validName(s) { return /^[A-Za-z0-9._-]{0,32}$/.test(s); }

  // formFromPort and configFromForm go between a port and the settings form's fields
  // (strings, as form fields hold them).
  function formFromPort(p) {
    var s = p.settings;
    return { name: p.name, on: !p.off, baud: String(s.baud), data_bits: String(s.data_bits), parity: s.parity,
      stop_bits: String(s.stop_bits), flow: s.rtscts ? "rtscts" : "none", ssh: !p.ssh_off, ssh_port: String(p.ssh_port),
      log: !p.log_off, alerts: (p.alerts || []).join(", "), idle: String(p.idle_min || 0), device: p.device || "" };
  }
  // configFromForm makes port n's settings from the form. The TCP port 3000 + n is sent as
  // 0, "the default", so that it follows the port's number.
  function configFromForm(f, n) {
    var sshPort = Number(f.ssh_port);
    return { name: f.name, off: !f.on, line: { baud: Number(f.baud), data_bits: Number(f.data_bits), parity: f.parity,
      stop_bits: Number(f.stop_bits), rtscts: f.flow === "rtscts" }, ssh_off: !f.ssh,
      ssh_port: sshPort === 3000 + n ? 0 : sshPort, log_off: !f.log,
      alerts: (f.alerts || "").split(",").map(function (x) { return x.trim(); }).filter(function (x) { return x !== ""; }),
      idle_min: Number(f.idle || 0), device: f.device || "" };
  }

  // The most texts a port watches for (the server's rule).
  var MAX_ALERTS = 16;
  function alertList(text) {
    return (text || "").split(",").map(function (x) { return x.trim(); }).filter(function (x) { return x !== ""; });
  }
  // addAlerts adds texts to the alert field's text, each once (case ignored): {text} or {error}.
  function addAlerts(text, add) {
    var list = alertList(text);
    var low = list.map(function (x) { return x.toLowerCase(); });
    add.forEach(function (a) {
      if (low.indexOf(a.toLowerCase()) < 0) { list.push(a); low.push(a.toLowerCase()); }
    });
    if (list.length > MAX_ALERTS) return { error: "At most " + MAX_ALERTS + " texts: remove some first." };
    return { text: list.join(", ") };
  }
  // alertText says what a port's pending alerts are, for its mark.
  function alertText(a) {
    if (!a || !a.count) return "";
    return a.count === 1 ? "1 alert: " + a.last : a.count + " alerts, the last: " + a.last;
  }

  // pasteLines splits pasted text into what is sent at a time: each line with a Return (as
  // typed), the last without one if the text did not end with one.
  function pasteLines(text) {
    if (!text) return [];
    var parts = text.split(/\r\n|\r|\n/);
    var last = parts.pop();
    var out = parts.map(function (l) { return l + "\r"; });
    if (last !== "") out.push(last);
    return out;
  }

  // sessionText is one session on a port, for the sessions list.
  function sessionText(a) {
    return a.user + " (" + a.via + "), idle " + ago(a.idle_s).replace(/ ago$/, "");
  }

  // speedText says what Find speed found.
  function speedText(r) {
    if (!r.best) return "No speed gave readable text: is the device on, and does it answer a Return?";
    var p = r.probes.filter(function (x) { return x.baud === r.best; })[0];
    return r.best + " reads as text (" + Math.round(p.readable * 100) + "%).";
  }

  // --- Users. ---
  var MIN_PASSWORD = 8;

  // The server's rule for user names.
  function validUser(s) { return /^[a-z_][a-z0-9_-]{0,31}$/.test(s); }

  // portsText says which ports a user has: "all", "none", or runs such as "1-3, 5".
  function portsText(ports) {
    if (ports === null || ports === undefined) return "all";
    if (ports.length === 0) return "none";
    var out = [], i = 0;
    while (i < ports.length) {
      var j = i;
      while (j + 1 < ports.length && ports[j + 1] === ports[j] + 1) j++;
      out.push(i === j ? String(ports[i]) : ports[i] + "-" + ports[j]);
      i = j + 1;
    }
    return out.join(", ");
  }

  // parsePorts reads "1-3, 5" into [1, 2, 3, 5]: {ports} or {error}.
  function parsePorts(text, count) {
    var set = {};
    var parts = text.split(",").map(function (x) { return x.trim(); }).filter(function (x) { return x !== ""; });
    for (var k = 0; k < parts.length; k++) {
      var m = /^(\d+)(?:-(\d+))?$/.exec(parts[k]);
      if (!m) return { error: "\"" + parts[k] + "\" is not a port or a run of ports (such as 1-4)" };
      var a = Number(m[1]), b = m[2] === undefined ? a : Number(m[2]);
      if (a < 1 || b > count || a > b) return { error: "\"" + parts[k] + "\": the ports are 1 to " + count };
      for (var n = a; n <= b; n++) set[n] = true;
    }
    return { ports: Object.keys(set).map(Number).sort(function (x, y) { return x - y; }) };
  }

  // keysFromText takes one SSH key a line, leaving out blank lines and comments.
  function keysFromText(text) {
    return text.split("\n").map(function (l) { return l.trim(); }).filter(function (l) { return l !== "" && l[0] !== "#"; });
  }

  // userBody makes the API request from the user form: {body} or {error}.
  function userBody(f, adding, count) {
    var body = {};
    if (adding) {
      if (!validUser(f.name)) return { error: "A user name is lower-case letters, digits, _ and -, starting with a letter or _." };
      body.name = f.name;
    }
    if (adding || f.password !== "") {
      if (f.password.length < MIN_PASSWORD) return { error: "The password is too short (at least " + MIN_PASSWORD + " characters)." };
      if (f.password !== f.again) return { error: "The two passwords are not the same." };
      body.password = f.password;
    }
    body.role = f.role;
    if (f.role === "admin" || f.all) {
      body.ports = null;
    } else {
      var p = parsePorts(f.ports, count);
      if (p.error) return { error: p.error };
      body.ports = p.ports;
    }
    // Ports only watched, and ports managed: an administrator manages all, so none.
    var lists = { watch: f.watch, manage: f.manage };
    for (var k in lists) {
      if (f.role === "admin" || !(lists[k] || "").trim()) { body[k] = []; continue; }
      var q = parsePorts(lists[k], count);
      if (q.error) return { error: (k === "watch" ? "Watch only: " : "Manage: ") + q.error };
      body[k] = q.ports;
    }
    body.keys = keysFromText(f.keys);
    return { body: body };
  }

  // --- Network. ---
  function netForm(c) {
    var f = { hostname: c.hostname, dns: (c.dns || []).join(", "), ntp: (c.ntp || []).join(", "), syslog: c.syslog || "", rollback_minutes: String(c.rollback_minutes || 2) };
    ["eth0", "eth1"].forEach(function (k) {
      f[k + "_mode"] = c[k].mode;
      f[k + "_address"] = c[k].address || "";
      f[k + "_gateway"] = c[k].gateway || "";
      f[k + "_v6"] = c[k].v6 || "";
      f[k + "_v6_address"] = c[k].v6_address || "";
      f[k + "_v6_gateway"] = c[k].v6_gateway || "";
    });
    return f;
  }

  // netRead collects the network form from its fields: get(name) is a field's value. It
  // reads every field netForm fills, so that none is left out of what is sent.
  function netRead(get) {
    var f = {};
    Object.keys(netForm({ eth0: {}, eth1: {} })).forEach(function (k) { f[k] = get(k); });
    return f;
  }

  // netBody makes the API request from the network form: {body} or {error}. The server
  // checks everything again; this catches what can be told at once.
  function netBody(f) {
    var body = { hostname: f.hostname.trim() };
    if (body.hostname === "") return { error: "The unit needs a host name." };
    var on = 0;
    var socks = ["eth0", "eth1"];
    for (var k = 0; k < socks.length; k++) {
      var s = socks[k], mode = f[s + "_mode"], v6 = f[s + "_v6"] || "";
      if (mode === "static") {
        var addr = f[s + "_address"].trim();
        if (!/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(addr)) return { error: s + ": the address with its prefix, such as 192.0.2.10/24." };
        body[s] = { mode: "static", address: addr };
        var gw = f[s + "_gateway"].trim();
        if (gw !== "") body[s].gateway = gw;
      } else {
        body[s] = { mode: mode };
      }
      if (v6 !== "") body[s].v6 = v6;
      if (v6 === "static") {
        var a6 = f[s + "_v6_address"].trim();
        if (!/^[0-9a-fA-F:]+\/\d+$/.test(a6)) return { error: s + ": the IPv6 address with its prefix, such as 2001:db8::10/64." };
        body[s].v6_address = a6;
        var g6 = f[s + "_v6_gateway"].trim();
        if (g6 !== "") body[s].v6_gateway = g6;
      }
      var v6on = v6 === "" ? mode !== "off" : v6 !== "off";
      if (mode !== "off" || v6on) on++;
    }
    if (on === 0) return { error: "At least one socket must stay on." };
    var list = function (t) { return t.split(",").map(function (x) { return x.trim(); }).filter(function (x) { return x !== ""; }); };
    body.dns = list(f.dns);
    body.ntp = list(f.ntp);
    body.syslog = (f.syslog || "").trim();
    var mins = Number(f.rollback_minutes || 2);
    if ([2, 4, 6, 8, 10].indexOf(mins) < 0) return { error: "The rollback time is 2, 4, 6, 8 or 10 minutes." };
    body.rollback_minutes = mins;
    return { body: body };
  }

  // whereNext is the address to open after a change, if eth0 gets another fixed one.
  function whereNext(c, host) {
    if (c.eth0.mode !== "static") return "";
    var a = c.eth0.address.split("/")[0];
    return a === host ? "" : a;
  }

  function sizeText(b) {
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return Math.round(b / 1024) + " KB";
    return (b / 1024 / 1024).toFixed(1) + " MB";
  }

  // hostText is the unit's name for the page's header: nothing when it is the default.
  // (A card from before the rename keeps its name, as any name the owner gave: shown.)
  function hostText(h) { return (h || "").toLowerCase() === "con-ng" ? "" : h; }

  function clock(s) {
    var m = Math.floor(s / 60), r = s % 60;
    return m + ":" + (r < 10 ? "0" : "") + r;
  }

  // The views, by name: one port; two side by side; two, top and bottom; four.
  var VIEWS = { "1": 1, "2": 2, "2v": 2, "4": 4 };
  // paneCount is how many ports a view shows.
  function paneCount(view) { return VIEWS[view] || 1; }
  // viewOf reads the view the browser kept: its name, or the number an older page kept.
  function viewOf(v) { return VIEWS[String(v)] ? String(v) : "1"; }

  // Keys for a device that has gone sideways (the terminal's Keys menu). Over a serial line
  // a Linux box's own virtual terminals (Alt-F1...) cannot be reached: those keys work on
  // its own keyboard. What does: Magic SysRq (a break, then a letter), the installer's
  // windows (Anaconda in text mode runs in tmux: Ctrl-B then 1-5), and the keys of BIOS,
  // GRUB and text UIs, sent as xterm sends them.

  // fkey: F1-F12, with "shift", "alt" or "ctrl" or none, as xterm sends it; null for others.
  function fkey(n, mod) {
    var m = { "": 0, shift: 2, alt: 3, ctrl: 5 }[mod || ""];
    if (m === undefined || n < 1 || n > 12) return null;
    if (n <= 4) {
      var c = "PQRS".charAt(n - 1);
      return m ? "\x1b[1;" + m + c : "\x1bO" + c;
    }
    var code = { 5: 15, 6: 17, 7: 18, 8: 19, 9: 20, 10: 21, 11: 23, 12: 24 }[n];
    return "\x1b[" + code + (m ? ";" + m : "") + "~";
  }

  // parseSend: a typed sequence: \e (Esc), \xHH, \r, \n, \t, \\, \^, ^X (a control
  // character: ^@ to ^_, ^? for DEL), anything else as it is. {bytes} or {error}.
  function parseSend(text) {
    if (!text) return { error: "nothing to send" };
    var out = "";
    for (var i = 0; i < text.length; i++) {
      var ch = text.charAt(i);
      if (ch === "\\") {
        var nx = text.charAt(++i);
        var simple = { e: "\x1b", r: "\r", n: "\n", t: "\t", "\\": "\\", "^": "^" }[nx];
        if (simple !== undefined) { out += simple; continue; }
        if (nx === "x") {
          var hex = text.substr(i + 1, 2);
          if (!/^[0-9a-fA-F]{2}$/.test(hex)) return { error: "\\x needs two hex digits" };
          out += String.fromCharCode(parseInt(hex, 16));
          i += 2;
          continue;
        }
        return { error: "unknown escape \\" + nx };
      }
      if (ch === "^") {
        var k = text.charAt(++i);
        if (k === "?") { out += "\x7f"; continue; }
        var up = k.toUpperCase().charCodeAt(0);
        if (up >= 64 && up <= 95) { out += String.fromCharCode(up - 64); continue; }
        return { error: "^" + k + " is not a control key" };
      }
      out += ch;
    }
    return { bytes: out };
  }

  // keyMenu: the Keys menu's groups, the most used first. An item sends seq, or (sysrq) a
  // break and then its letter, or (brk) a break; confirm: asked first; note: a tooltip.
  function keyMenu() {
    var held = "the browser keeps this one: Ctrl-W closes the tab, Ctrl-R reloads, Ctrl-N and Ctrl-T open windows";
    var ctl = [["Ctrl-C", 3], ["Ctrl-D", 4], ["Ctrl-Z", 26], ["Ctrl-\\", 28], ["Ctrl-]", 29], ["Esc", 27], ["Tab", 9],
      ["Ctrl-A", 1], ["Ctrl-E", 5], ["Ctrl-U", 21], ["Ctrl-K", 11], ["Ctrl-W", 23, held], ["Ctrl-R", 18, held],
      ["Ctrl-N", 14, held], ["Ctrl-P", 16], ["Ctrl-T", 20, held], ["Ctrl-L", 12], ["Ctrl-X", 24], ["Ctrl-B", 2],
      ["Ctrl-S", 19], ["Ctrl-Q", 17]];
    var groups = [{ title: "Break", items: [{ label: "Send a break to the device", brk: true }] },
      { title: "Control keys (also those the browser keeps for itself)", items: ctl.map(function (r) {
        return { label: r[0], seq: String.fromCharCode(r[1]), grid: true, note: r[2] || "" };
      }) }];
    groups.push({ title: "Cisco", items: [
      { label: "Ctrl-Shift-6: abort (ping, traceroute, a name lookup)", seq: "\x1e" },
      { label: "Ctrl-Shift-6 x: suspend a telnet or SSH session", seq: "\x1ex" },
      { label: "Ctrl-Z: leave configuration mode", seq: "\x1a" },
      { label: "Break: into ROMMON (password recovery, at start)", brk: true }] });
    var sysrq = [["h", "help (lists them on the console)"], ["w", "blocked tasks"], ["t", "all tasks"],
      ["m", "memory"], ["l", "backtrace of all CPUs"], ["f", "run the OOM killer"], ["s", "sync the disks"],
      ["u", "remount read-only"], ["e", "terminate all processes", 1], ["i", "kill all processes", 1],
      ["b", "reboot now", 1], ["o", "power off", 1], ["c", "crash (dump)", 1]];
    groups.push({ title: "Magic SysRq (Linux: a break, then the letter)", items: sysrq.map(function (r) {
      return { label: "SysRq " + r[0] + ": " + r[1], sysrq: r[0], confirm: !!r[2] };
    }) });
    var ana = [["1", "installer"], ["2", "shell"], ["3", "install log"], ["4", "storage log"], ["5", "program log"]];
    groups.push({ title: "Installer windows (Anaconda text mode: Ctrl-B then)", items: ana.map(function (r) {
      return { label: r[0] + " " + r[1], seq: "\x02" + r[0] };
    }).concat([{ label: "next window", seq: "\x02n" }, { label: "previous window", seq: "\x02p" }]) });
    [["", ""], ["shift", "Shift-"], ["alt", "Alt-"], ["ctrl", "Ctrl-"]].forEach(function (m) {
      var items = [];
      for (var n = 1; n <= 12; n++) items.push({ label: m[1] + "F" + n, seq: fkey(n, m[0]), grid: true });
      groups.push({ title: (m[1] ? m[1].slice(0, -1) + " + " : "") + "function keys", items: items });
    });
    return groups;
  }

  // cryptoWarnings says who a choice of cryptography would shut out (me: this browser's own
  // connection, {version, group}).
  function cryptoWarnings(c, me) {
    var w = [];
    [["tls_groups", "TLS groups"], ["ssh_kex", "SSH key exchanges"], ["ssh_ciphers", "SSH ciphers"], ["ssh_macs", "SSH MACs"]]
      .forEach(function (k) { if (!c[k[0]] || !c[k[0]].length) w.push(k[1] + ": at least one is needed."); });
    var g = c.tls_groups || [], kex = c.ssh_kex || [];
    var classic = g.some(function (x) { return x.indexOf("MLKEM") < 0; });
    if (c.tls12 && g.length && !classic) w.push("Web UI: TLS 1.2 has no post-quantum groups: with these alone, TLS 1.2 clients cannot connect anyway.");
    if (g.length && !classic) w.push("Web UI: browsers and tools without post-quantum key exchange (older ones, curl with an older OpenSSL) cannot connect.");
    if (g.length && g.indexOf("X25519MLKEM768") < 0 && !classic) w.push("Web UI: browsers offer X25519MLKEM768 only among the post-quantum groups; without it or a classic group, no browser connects.");
    if (me && me.group && g.length && g.indexOf(me.group) < 0) w.push("Web UI: this browser's own connection (" + me.group + ") is not among them: the unit will refuse the change.");
    if (me && me.version === "TLS 1.2" && !c.tls12) w.push("Web UI: this browser came on TLS 1.2: the unit will refuse the change.");
    if (kex.length && kex.indexOf("curve25519-sha256") < 0) {
      if (kex.indexOf("sntrup761x25519-sha512@openssh.com") >= 0) w.push("SSH: clients older than OpenSSH 9.0 (2022), and others without a post-quantum key exchange, cannot connect.");
      else w.push("SSH: clients older than OpenSSH 9.9 (2024), and others without ML-KEM, cannot connect.");
    }
    return w;
  }

  // findLine finds text in the terminal's lines, case ignored: the first match after row
  // (dir 1) or before it (dir -1), going round the ends; null if none.
  function findLine(lines, text, row, dir) {
    if (!text || !lines.length) return null;
    var q = text.toLowerCase(), n = lines.length;
    for (var k = 1; k <= n; k++) {
      var r = ((row + dir * k) % n + n) % n;
      var c = String(lines[r]).toLowerCase().indexOf(q);
      if (c >= 0) return { row: r, col: c };
    }
    return null;
  }

  // fontStep is the terminal's text size one step bigger (1) or smaller (-1), 9 to 28;
  // 0 gives the default, 14.
  function fontStep(size, d) {
    if (d === 0) return 14;
    var s = (Number(size) || 14) + d;
    return Math.max(9, Math.min(28, s));
  }

  // scrollbackName is the file a port's scrollback is downloaded as.
  function scrollbackName(n, label, d) {
    var p = function (x) { return (x < 10 ? "0" : "") + x; };
    var name = String(label || "").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
    return "port" + n + (name ? "-" + name : "") + "-" + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) +
      "-" + p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds()) + ".txt";
  }

  // mshipState is the Mothership tab's first line, from /api/mothership (con-uplink's
  // status): enrolled or not (or enrolled while con-uplink has not said so yet), and "via
  // Internet" while the unit's setting says it reaches mothership over the Internet.
  function mshipState(d) {
    if (!d.configured && d.enrolled) return "Enrolled; the link to mothership is not running yet (it starts within seconds of a join).";
    if (!d.configured) return "Not enrolled: this unit is not joined to a mothership.";
    return "Enrolled as " + d.name + (d.internet ? ", via Internet: this unit reaches mothership over the Internet." : ".");
  }

  // mshipLink is one link's line on the Mothership tab: the mothership, the address the
  // unit calls it at (once, when it is not already its name), and the link's state; when
  // gives a time in words.
  function mshipLink(l, internet, when) {
    var at = l.address && l.address !== l.mothership ? " (" + l.address + ")" : "";
    return l.mothership + at + ": " + (l.connected ? "connected" + (internet ? " via Internet" : "") + " since " + when(l.since) :
      "not connected" + (l.error ? " (" + l.error + ")" : ""));
  }

  // mshipDB and mshipTags are the Mothership tab's lines for the unit's database and the
  // tag database held (con-uplink's status), each with the first 12 hex digits of its
  // content hash, as mothership's device page shows them, to compare.
  function mshipDB(d) {
    if (!d.db_version && !d.db_generation) return "none yet";
    return "version " + d.db_version + ", generation " + d.db_generation + (d.db_hash ? ", hash " + d.db_hash.slice(0, 12) : "");
  }
  function mshipTags(d) {
    if (!d.tags_hash) return "none yet";
    return "version " + d.tags_version + ", hash " + d.tags_hash.slice(0, 12);
  }

  // mshipJoin makes the request of the Mothership tab's join form: {body} or {error}. get(id)
  // is a field's value (the box's: true or false). The values are trimmed; con-uplink
  // checks them.
  function mshipJoin(get) {
    var body = { address: get("mship-address").trim(), name: get("mship-name").trim(), code: get("mship-code").trim(),
      fingerprint: get("mship-fingerprint").trim(), internet: !!get("mship-internet") };
    if (!body.address || !body.name || !body.code || !body.fingerprint)
      return { error: "Mothership's address, this unit's name there, the join code and the CA's fingerprint are all needed (mothership shows them when the unit is added)." };
    return { body: body };
  }

  // The unit's policy for mothership (design 5.1) on the Mothership tab: one select per key
  // (mship-pol-KEY), "" for a value left to the default.
  var mshipPolicyKeys = ["ports", "shell", "updates", "restore", "admin"];
  var mshipPolicyWords = { ports: "ports", shell: "shell", updates: "updates", restore: "settings restore", admin: "administration" };

  // mshipPolicyForm gives the selects' values for the values set (a key missing: unset).
  function mshipPolicyForm(set) {
    var f = {};
    mshipPolicyKeys.forEach(function (k) { f["mship-pol-" + k] = (set && set[k]) || ""; });
    return f;
  }

  // mshipPolicyRead makes the request from the selects: get(id) is a select's value.
  function mshipPolicyRead(get) {
    var p = {};
    mshipPolicyKeys.forEach(function (k) { p[k] = get("mship-pol-" + k) || ""; });
    return p;
  }

  // mshipPolicyNote says what is in force, from /api/mothership/policy: the defaults depend
  // on whether the unit reaches mothership over the Internet (internet); a damaged file is
  // said first.
  function mshipPolicyNote(d, internet) {
    var e = (internet ? d.effective_internet : d.effective) || {};
    var text = (internet ? "In force (this unit reaches mothership over the Internet): " : "In force: ") +
      mshipPolicyKeys.map(function (k) { return mshipPolicyWords[k] + " " + e[k]; }).join(", ") + ".";
    if (d.error) text = "The policy's file cannot be read (" + d.error + "): nothing is allowed until it is saved again. " + text;
    return text;
  }

  // themeNext is the page's colours after a click: Auto (the system's), Light, Dark.
  function themeNext(t) { return { auto: "light", light: "dark", dark: "auto" }[t] || "light"; }

  // termThemes are the terminals' colour schemes (xterm.js themes), in the styles macOS
  // Terminal and Konsole made common. Each has the 16 ANSI colours, so that a device's own
  // colours stay readable on it.
  function palette(fg, bg, cursor, sel, ansi) {
    var names = ["black", "red", "green", "yellow", "blue", "magenta", "cyan", "white", "brightBlack", "brightRed",
      "brightGreen", "brightYellow", "brightBlue", "brightMagenta", "brightCyan", "brightWhite"];
    var t = { foreground: fg, background: bg, cursor: cursor, selectionBackground: sel };
    names.forEach(function (n, i) { t[n] = ansi[i]; });
    return t;
  }
  var darkAnsi = ["#000000", "#cd3131", "#0dbc79", "#e5e510", "#2472c8", "#bc3fbc", "#11a8cd", "#e5e5e5",
    "#666666", "#f14c4c", "#23d18b", "#f5f543", "#3b8eea", "#d670d6", "#29b8db", "#ffffff"];
  var lightAnsi = ["#000000", "#c91b00", "#00a600", "#a68b00", "#0225c7", "#ca30c7", "#008c9e", "#bfbfbf",
    "#686868", "#ff6e67", "#3fae3f", "#b39b00", "#5c6bff", "#e35ae0", "#00a6b2", "#ffffff"];
  var solar = ["#073642", "#dc322f", "#859900", "#b58900", "#268bd2", "#d33682", "#2aa198", "#eee8d5",
    "#002b36", "#cb4b16", "#586e75", "#657b83", "#839496", "#6c71c4", "#93a1a1", "#fdf6e3"];
  var termThemes = [
    { key: "default", label: "Default (light grey on near black)", theme: palette("#d7dce5", "#10141b", "#d7dce5", "#3a4a66", darkAnsi) },
    { key: "green", label: "Green on black", theme: palette("#33ff33", "#000000", "#33ff33", "#1f5f1f", darkAnsi) },
    { key: "amber", label: "Amber on black", theme: palette("#ffb000", "#000000", "#ffb000", "#5f4300", darkAnsi) },
    { key: "white", label: "White on black", theme: palette("#ffffff", "#000000", "#ffffff", "#4d4d4d", darkAnsi) },
    { key: "paper", label: "Black on white", theme: palette("#000000", "#ffffff", "#000000", "#b4d5fe", lightAnsi) },
    { key: "solarized-dark", label: "Solarized dark", theme: palette("#839496", "#002b36", "#93a1a1", "#073642", solar) },
    { key: "solarized-light", label: "Solarized light", theme: palette("#657b83", "#fdf6e3", "#586e75", "#eee8d5", solar) },
    { key: "ocean", label: "Ocean (white on blue)", theme: palette("#ffffff", "#224fbc", "#ffffff", "#2e6bd8", darkAnsi) },
    { key: "novel", label: "Novel (brown on cream)", theme: palette("#3b2322", "#dfdbc3", "#3a2321", "#c4bea2", lightAnsi) }
  ];
  function termTheme(key) {
    for (var i = 0; i < termThemes.length; i++) if (termThemes[i].key === key) return termThemes[i];
    return termThemes[0];
  }

  return { mshipState: mshipState, mshipLink: mshipLink, mshipDB: mshipDB, mshipTags: mshipTags, mshipJoin: mshipJoin, mshipPolicyForm: mshipPolicyForm, mshipPolicyRead: mshipPolicyRead, mshipPolicyNote: mshipPolicyNote,
    termThemes: termThemes, termTheme: termTheme, findLine: findLine, fontStep: fontStep, scrollbackName: scrollbackName, themeNext: themeNext,
    cryptoWarnings: cryptoWarnings, addAlerts: addAlerts, alertText: alertText, pasteLines: pasteLines, sessionText: sessionText, speedText: speedText, fkey: fkey, parseSend: parseSend, keyMenu: keyMenu, paneCount: paneCount, viewOf: viewOf, hostText: hostText, sizeText: sizeText, netForm: netForm, netRead: netRead, netBody: netBody, whereNext: whereNext, clock: clock, validUser: validUser, portsText: portsText, parsePorts: parsePorts, keysFromText: keysFromText,
    userBody: userBody, mark: mark, ago: ago, who: who, tileTitle: tileTitle, tagNames: tagNames, tagPick: tagPick, tagsKey: tagsKey, tagIndex: tagIndex, tagsOf: tagsOf, active: active, placePanes: placePanes,
    fitPanes: fitPanes, validName: validName, formFromPort: formFromPort, configFromForm: configFromForm };
})();
if (typeof module === "object") module.exports = SLC;
