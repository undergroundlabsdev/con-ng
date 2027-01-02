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
    if (p.screen) { // its state is not known until somebody opens it
      var some = p.screen.open.length > 0;
      return { glyph: some ? "●" : "○", cls: some ? "up" : "idle", text: !p.screen.sec ? "nothing accepted yet" : some ? "open" : "not open" };
    }
    if (p.console) return { glyph: "⁄", cls: "off", text: p.state }; // the unit's own console
    if (p.off) return { glyph: "⁄", cls: "off", text: "turned off" };
    // A system held after a refused login (p.refused, when): nothing is tried until an
    // administrator's test works, or its credentials or address change.
    if (p.refused) return { glyph: "✕", cls: "bad", text: "login refused at " + when(p.refused) };
    if (proxied(p)) return p.opened ? { glyph: "●", cls: "up", text: "open for you" } : { glyph: "○", cls: "idle", text: "not open" };
    if (p.state.indexOf("error") === 0) return { glyph: "✕", cls: "bad", text: p.state };
    if (p.state === "unplugged") return { glyph: "○", cls: "away", text: "unplugged" };
    if (p.state === "open" && (p.dsr || (p.idle_s >= 0 && p.idle_s <= SEEN_S))) {
      return { glyph: "●", cls: "up", text: "device there" };
    }
    return { glyph: "○", cls: "idle", text: p.state === "open" ? "nothing seen" : p.state };
  }

  // when is an RFC 3339 time as the browser writes a date and time (as it came if it is
  // not one).
  function when(at) {
    var d = new Date(at);
    return isNaN(d.getTime()) ? String(at) : d.toLocaleString();
  }
  // whenUTC is when with the unit's own clock beside it: its logs and its activity record are in UTC.
  function whenUTC(at) {
    var d = new Date(at);
    return isNaN(d.getTime()) ? String(at) : d.toLocaleString() + " (" + d.toISOString().slice(0, 16).replace("T", " ") + " UTC)";
  }

  // refusedNote is the tooltip of a system held after a refused login (at: RFC 3339).
  function refusedNote(at) {
    return "The login was refused at " + when(at) + ": nothing is tried until an administrator tests the connection in Settings › Systems, or the system's password, key, address or user name changes.";
  }

  function ago(s) {
    if (s < 0) return "never";
    if (s < 60) return s + " s ago";
    if (s < 3600) return Math.floor(s / 60) + " min ago";
    if (s < 86400) return Math.floor(s / 3600) + " h ago";
    return Math.floor(s / 86400) + " d ago";
  }

  function who(p) {
    if (p.screen) return p.screen.open.map(function (o) { return o.who + (o.view ? " (only looks)" : ""); }).join(", ") || "nobody";
    return p.attached.length ? p.attached.map(function (a) { return a.user + " (" + a.via + ")"; }).join(", ") : "nobody";
  }

  // portLabel is what a person sees a port called by: a serial port's number ("3"); a
  // defined system's letter, 101 to 116 being "NET-A" to "NET-P"; a USB console's, 201 to 216
  // being "USB-1" to "USB-16". kind is the port's kind as GET /api/ports gives it ("serial",
  // "usb" or "system"); without one (a page whose service sends no kind, or a port the page
  // no longer has) the number alone tells. URLs,
  // the JSON and the files keep the number.
  // n may be the number as a string (the port page's data-port); anything not a number is
  // given back as it is.
  function portLabel(n, kind) {
    var x = Number(n);
    if (kind !== "serial" && String(x) === String(n) && x >= 101 && x <= 116) return "NET-" + String.fromCharCode(65 + x - 101);
    if (kind !== "serial" && String(x) === String(n) && x >= 201 && x <= 216) return "USB-" + (x - 200);
    return String(n);
  }

  // called is port n in a sentence: "port 3", "NET-A", "USB-1".
  function called(n, kind) {
    var s = portLabel(n, kind);
    return s === String(n) ? "port " + n : s;
  }

  // compactLabel is all a port's tile shows in the compact strip: its number ("48"), a defined
  // system's ID ("NET-A"), a USB console's ("USB-1"); without a number, its label, or "?". The rest is in its title.
  function compactLabel(p) {
    if (!p) return "?";
    if (p.n === undefined || p.n === null || p.n === "" || !isFinite(Number(p.n))) return p.label ? String(p.label) : "?";
    return portLabel(p.n, p.kind);
  }

  // stripMode is the strip's view as the browser kept it: "compact", or "full" (the default,
  // for anything else).
  function stripMode(saved) { return saved === "compact" ? "compact" : "full"; }

  // termFiles is what the console page loads when the first port's terminal opens (not with
  // the page): xterm.js's style and scripts and the terminals' tools, each with the static
  // files' version (the page's data-assets), in the order they must run.
  function termFiles(version) {
    var v = "?v=" + encodeURIComponent(version || "");
    return { css: ["/static/term/vendor/xterm.css" + v],
      js: ["/static/term/vendor/xterm.js" + v, "/static/term/vendor/addon-fit.js" + v, "/static/term/termtools.js" + v] };
  }

  // tileTitle is the hover text of a port's tile; its tags while the unit is enrolled with
  // a mothership (p.tags is there only then).
  function tileTitle(p) {
    if (p.screen) {
      var proof = screenMark(p.screen.sec);
      return called(p.n, p.kind).replace(/^p/, "P") + " · " + p.label + "\n" + lineOf(p) + (proof ? ", " + proof : "") + (p.screen.view_only ? ", view only" : "") +
        "\n" + mark(p).text + (p.screen.cert_ends ? "\n" + certEnds(p.screen.cert_ends) : "") + "\nOpen: " + who(p);
    }
    var m = mark(p), line = lineOf(p);
    if (proxied(p)) {
      return called(p.n, p.kind) + " · " + p.label + "\n" + line + "\n" + m.text + "\n" +
        (p.access === "watch" ? "You may see it, and not open it" : p.present === "link" ? "A click opens its page in a new browser tab" : "A click opens its port on this unit, " + p.ssh_port + ", for you") +
        (p.tags && p.tags.length ? "\nTags: " + tagNames(p.tags) : "");
    }
    return called(p.n, p.kind).replace(/^p/, "P") + " · " + p.label + "\n" + m.text + (p.off || !line ? "" : " · " + line) + (p.usb ? "\n" + usbHow(p.usb) : "") +
      "\n" + (p.ssh_off ? "SSH off" : "SSH on " + p.ssh_port) +
      "\nAttached: " + who(p) + "\nLast data from the device: " + ago(p.idle_s) +
      (p.tags && p.tags.length ? "\nTags: " + tagNames(p.tags) : "");
  }

  // lineOf is what a port is on: a serial port's line settings ("9600 8N1"), a defined
  // system's host ("" if not said).
  function lineOf(p) {
    if (p.kind !== "system") return p.line;
    var way = proxied(p);
    if (way) return (p.host ? p.host + " · " : "") + way.name + (way.mark ? ", " + way.mark : "");
    if (p.screen) return (p.host ? p.host + " · " : "") + wayName(p);
    return byTelnet(p) ? (p.host ? p.host + " · " : "") + "Telnet, not encrypted" : p.host || "";
  }

  // SCREEN_WAYS are VNC's and RDP's logins in words: name, and what First connection says.
  var recorded = "The password can be worked out by somebody who records the login, and everything on the screen can be read.";
  var unproved = "Encrypted, but somebody on the path could pretend to be this device.";
  var nobody = "Anybody who reaches this device can use it.";
  var SCREEN_WAYS = {
    "x509-plain": ["User name and password, encrypted, with a certificate", ""],
    "x509-vnc": ["VNC password, encrypted, with a certificate", ""],
    "tls-vnc": ["VNC password, encrypted, without a certificate", unproved],
    "vnc": ["VNC password, not encrypted", recorded],
    "tls-plain": ["User name and password, encrypted, without a certificate",
      "Encrypted, but somebody on the path could pretend to be this device and would get the user name and the password. So it is typed each time and cannot be saved."],
    "x509-none": ["No login, encrypted, with a certificate", nobody],
    "tls-none": ["No login, encrypted, without a certificate", unproved + " " + nobody],
    "none": ["No login, not encrypted", "Everything on the screen can be read. " + nobody],
    "nla": ["User name and password, before the screen opens (NLA)", ""],
    "nla-old": ["User name and password (NLA), an old server", "This server has not been updated since March 2018. The login goes only to the certificate that is accepted here."],
    "tls": ["No login by con-ng: people log in on the screen of Windows", "What is typed there goes through the viewer in the browser. No password can be saved."]
  };
  function screenWay(sec) { return SCREEN_WAYS[sec] || ["Unknown login", ""]; }
  function screenUser(sec) { return /-plain$|^nla/.test(sec); }
  function screenCert(sec) { return /^(x509-|nla|tls$)/.test(sec); }
  // screenStrength is an accepted or shown strength of TLS in words, "" for today's.
  function screenStrength(tls) { return tls === "old" ? "Old encryption is allowed: TLS 1.0 and 1.1, and small keys." : ""; }
  // screenChange is what to know before sec with the strength tls is accepted in place of was
  // ({sec, tls}): the new way by its name, whether it is weaker, and what becomes of a saved
  // password.
  function screenChange(was, sec, tls, saved) {
    if (!was.sec || was.sec === sec && was.tls === tls) return [];
    var order = Object.keys(SCREEN_WAYS), out = [];
    if (was.sec !== sec) {
      out.push("This is another login than the accepted one. Until now: " + screenWay(was.sec)[0] + ". From now on: " + screenWay(sec)[0] + ".");
      if (order.indexOf(sec) > order.indexOf(was.sec)) out.push("It is weaker. " + screenWay(sec)[1]);
    }
    if (tls === "old" && was.tls === "new") out.push("The encryption is weaker than accepted until now. " + screenStrength(tls));
    if (saved && screenUser(was.sec) && /^(x509-vnc|tls-vnc|vnc)$/.test(sec)) {
      out.push("The saved password goes on being used with it. It is the one of an account; from now on its first 8 characters are used as the VNC password.");
    } else if (saved) {
      out.push(/^(x509-plain|x509-vnc|tls-vnc|vnc|nla|nla-old)$/.test(sec) ? "The saved password goes on being used with it." :
        "The saved password is removed: con-ng saves none for this login.");
    }
    return out;
  }

  // screenMark is what to know of a screen's accepted login: whether anybody can read it, or
  // pretend to be the device, or use it.
  function screenMark(sec) {
    if (!sec) return "";
    return [sec === "vnc" || sec === "none" ? "not encrypted" : "", sec.indexOf("tls-") === 0 ? "device not proved" : "",
      /none$/.test(sec) ? "no login" : "", sec === "nla-old" ? "old login (server not updated)" : "", sec === "tls" ? "no NLA" : ""].filter(Boolean).join(", ");
  }

  // certEnds: the accepted certificate of a Windows, which makes a new one by itself, ends soon.
  function certEnds(day) {
    return "Windows will soon show a new certificate: the accepted one is good until " + day + ". An administrator then has to accept the new one.";
  }

  // byTelnet: a defined system reached by Telnet (p.protocol is absent for SSH).
  function byTelnet(p) { return !!p && p.protocol === "telnet"; }
  // PROXIED are the protocols of the systems reached through a TCP port of this unit: name in the
  // list, mark, port ("": to be given), and whether a browser opens it and its device has a
  // certificate.
  var PROXIED = {
    "web-tls": { name: "HTTP over TLS", mark: "", port: "443", web: true, cert: true },
    "web-oldtls": { name: "HTTP, old SSL/TLS", mark: "insecure", port: "443", web: true, cert: true, old: true },
    "web-tcp": { name: "HTTP", mark: "not encrypted", port: "80", web: true },
    "tls": { name: "TLS", mark: "", port: "443", cert: true },
    "oldtls": { name: "Old SSL/TLS", mark: "insecure", port: "443", cert: true, old: true },
    "tcp": { name: "TCP", mark: "not encrypted", port: "" }
  };
  // proxied is how a system is reached if that is through a TCP port of this unit, else null.
  function proxied(v) { return v && Object.prototype.hasOwnProperty.call(PROXIED, v.protocol) ? PROXIED[v.protocol] : null; }
  // wayName is how a tile says that a system is not reached by SSH.
  function wayName(p) {
    var way = proxied(p);
    if (way) return way.mark || (way.web ? "Web page" : way.name);
    return byTelnet(p) ? "Telnet" : p && p.screen ? { vnc: "VNC", rdp: "RDP", ilo4: "iLO 4" }[p.protocol] || p.protocol : "";
  }
  // A click in con-ng's own page notes which system it opens, here and now; the page of the pop-out
  // link (open.js) goes on by itself only with such a note, and uses it up. The page of a device,
  // on another port, can send a tab to that link, but not write here.
  var OPENING = "con-ng.opening.", OPENING_MS = 60000;
  function noteOpening(store, n, now) {
    try { store.setItem(OPENING + n, String(now)); } catch (e) { }
  }
  function takeOpening(store, n, now) {
    try {
      var at = store.getItem(OPENING + n);
      store.removeItem(OPENING + n);
      return /^[0-9]+$/.test(at || "") && now >= Number(at) && now - Number(at) < OPENING_MS && store.getItem(OPENING + n) === null;
    } catch (e) { return false; }
  }
  // openAt is where such a system is while it is open: the page's own name, another port.
  // hostname is as location.hostname has it.
  function openAt(hostname, port, web) {
    var h = String(hostname);
    if (h.indexOf(":") >= 0 && h.charAt(0) !== "[") h = "[" + h + "]";
    return web ? "https://" + h + ":" + port + "/" : h + ":" + port;
  }
  // openText is a system's opening in words (st: GET /api/ports/N/open; until: a time as text).
  function openText(st, until) {
    if (!st.open) return st.failure || "Not open.";
    var c = st.connections;
    return "open until " + until + " for " + st.addresses.join(", ") + " · " + (c === 1 ? "1 connection" : c + " connections");
  }
  // openNote is what is to be known besides: that it ends soon, the last failure ("" for none).
  function openNote(st) {
    if (!st.open) return "";
    var out = [];
    if (st.failure && st.failure_s <= 600) out.push(st.failure + " (" + ago(st.failure_s) + ")");
    if (st.until_s <= 300) out.push("It closes in " + Math.max(1, Math.ceil(st.until_s / 60)) + " min.");
    return out.join(" ");
  }
  // certLines describe the certificate that a device showed: {text, warn}. Its own words are
  // text only.
  function certLines(c, today) {
    if (!c) return [];
    var bits = /^RSA (\d+)/.exec(c.key || ""), small = bits && Number(bits[1]) < 2048;
    var version = c.tls === "ssl3" ? "SSL 3" : "TLS " + c.tls;
    var out = [{ text: "Its certificate: " + (c.subject || "(no name)") + ", issued by " + (c.issuer || "(no name)") },
      { text: "Valid from " + (c.from || "?") + " until " + (c.until || "?") + (c.until && c.until < today ? ": it has ended" : ""), warn: !!(c.until && c.until < today) },
      { text: "Key: " + (c.key || "?") + (small ? ": small, it can be broken" : ""), warn: !!small },
      { text: "Connection: " + version + ", " + (c.cipher || "?") + (c.tls === "1.2" || c.tls === "1.3" ? "" : ": old, others on that network may read or change it"), warn: !(c.tls === "1.2" || c.tls === "1.3") },
      { text: "SHA-384 " + c.sha384 }];
    return out;
  }
  // certNow is the accepted certificate, in the form.
  function certNow(v) {
    if (!v || !v.cert) return "None accepted yet: nobody can open this system until an administrator has accepted its certificate.";
    return "Device certificate accepted " + v.cert.at + " with " + (v.cert.tls === "ssl3" ? "SSL 3" : "TLS " + v.cert.tls) + (v.cert.until ? ", valid until " + v.cert.until : "") +
      (v.cert.via ? ", seen by mothership and not by this unit" : "") + ".";
  }

  // hasBreak: every port but a system reached by SSH.
  function hasBreak(p, system) { return !system || byTelnet(p); }

  // hasDTR: a serial port, or a USB console whose adapter has the line; no system.
  function hasDTR(p, system) { return !system && !(p && p.usb && !p.usb.dtr); }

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
    var f = { name: p.name, on: !p.off, baud: String(s.baud), data_bits: String(s.data_bits), parity: s.parity,
      stop_bits: String(s.stop_bits), flow: s.rtscts ? "rtscts" : "none", ssh: !p.ssh_off, ssh_port: String(p.ssh_port),
      log: !p.log_off, alerts: (p.alerts || []).join(", "), idle: String(p.idle_min || 0), device: p.device || "" };
    if (typeof p.syslog === "boolean") f.syslog = p.syslog; // a unit without the setting does not say it
    return f;
  }
  // configFromForm makes port n's settings from the form. The TCP port 3000 + n is sent as
  // 0, "the default", so that it follows the port's number.
  function configFromForm(f, n) {
    var sshPort = Number(f.ssh_port);
    var c = { name: f.name, off: !f.on, line: { baud: Number(f.baud), data_bits: Number(f.data_bits), parity: f.parity,
      stop_bits: Number(f.stop_bits), rtscts: f.flow === "rtscts" }, ssh_off: !f.ssh,
      ssh_port: sshPort === 3000 + n ? 0 : sshPort, log_off: !f.log,
      alerts: (f.alerts || "").split(",").map(function (x) { return x.trim(); }).filter(function (x) { return x !== ""; }),
      idle_min: Number(f.idle || 0), device: f.device || "" };
    if (typeof f.syslog === "boolean") c.syslog = f.syslog;
    return c;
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
  // statusParts is the header's status line as a list: has(name) says whether the unit
  // offers a capability (bank, temperature, logcard, notes: the unit's own words), data is /api/status.
  // Port logs that are off, or wait for the card's check, are said where the unit says so, and
  // the power supplies where it can tell them, and the UPS where one is followed. What cannot wait
  // comes first: the line is cut where the window is narrow.
  // logStore is what the port logs are kept on: an ACM7004-2 has a USB drive in the log card's place.
  function logStore(has) { return has("log-drive") ? "log drive" : "log card"; }
  function statusParts(data, has) {
    var parts = [], ups = data.ups || {};
    if (ups.down && ups.down.phase) parts.push(ups.down.phase === "wait" ? "SAFE SHUTDOWN in " + ups.down.left + " s" : "SHUTTING DOWN");
    if (ups.text) parts.push("UPS: " + ups.text);
    if (data.supplies && data.supplies.text) parts.push(data.supplies.text);
    if (has("logcard") && !data.logcard && data.logs === "off") parts.push("port logs off");
    if (has("logcard") && !data.logcard && data.logs === "checking") parts.push(logStore(has) + " being checked");
    if (has("notes") && data.notes) parts = parts.concat(data.notes);
    // (an ACM7000 has volumes of its flash for banks; 0: it runs from RAM)
    if (has("bank") && data.volume !== 0) parts.push(data.volume ? "volume " + data.volume : "bank " + data.bank);
    if (data.uptime) parts.push("up " + data.uptime);
    if (has("temperature") && typeof data.temp_c === "number") parts.push(Math.round(data.temp_c) + " °C");
    if (typeof data.mem_used_pct === "number") parts.push("mem " + data.mem_used_pct + "%");
    if (has("logcard") && data.logcard) parts.push(logStore(has) + " " + data.logcard.free_pct + "% free");
    return parts;
  }
  // shutdownText is the banner's text while the UPS's low battery shuts the unit down ("": it does not),
  // statusEvery how long the page waits before it asks again (ms): an outage is watched closely.
  function shutdownText(data) {
    var d = data && data.ups && data.ups.down;
    return d && d.phase ? upsDown(d) : "";
  }
  function statusEvery(data) {
    var u = (data && data.ups) || {};
    var out = (u.list || []).some(function (v) { return v.state === "battery" || v.state === "low"; });
    return out || (u.down && u.down.phase) ? 5000 : 30000;
  }
  // startText is the banner's text for a start that is not good (data is /api/status; "": nothing to say),
  // startHolds whether an administrator can hold the restart that comes.
  function startText(data) {
    var s = data && data.start;
    if (!s) return "";
    var t = "This start of the unit is not good. Missing: " + (s.missing || "not known") + ". ";
    if (s.state === "restart") return t + (s.in > 0 ? "The unit restarts by itself in about " + s.in + " s, to come back to its other system." : "The unit restarts by itself now, to come back to its other system.");
    if (s.state === "held") {
      return t + "The unit does not restart by itself now: " + (s.why || "someone is at work") +
        (s.in > 0 ? " (for " + Math.max(1, Math.round(s.in / 60)) + " min more)" : "") + ".";
    }
    return t + "The unit stays as it is: " + (s.why || "a restart would not help") + ".";
  }
  function startHolds(data) {
    var s = data && data.start;
    return !!s && (s.state === "restart" || (s.state === "held" && !s.in));
  }
  // panelBanner is the banner's text for GET /api/panel/event: the front panel's last event
  // while it is fresh ("" for none). A reset that runs says what it does to this page.
  // button: a unit with the Erase button, which has no front panel; the event names the button.
  function panelBanner(data, button) {
    var e = data && data.event;
    if (!e || !e.text) return "";
    var t = (button ? "" : "Front panel: ") + e.text;
    if (e.state === "running") {
      t += e.action === "reset users" ? " Every session ends: log in again as admin, password admin." :
        " This page loses the unit while it restarts.";
    }
    return t;
  }
  // panelBannerLost is the banner's text when the unit does not answer the poll (no answer,
  // 401, 5xx), ev the last event shown: a reset held or under way stays said, the unit most
  // likely restarting because of it; anything else goes.
  function panelBannerLost(ev, button) {
    if (!ev || (ev.state !== "holding" && ev.state !== "release" && ev.state !== "running")) return "";
    var t = panelBanner({ event: ev }, button);
    return t ? t + " (The unit is not answering: it may be restarting.)" : "";
  }
  // The rights a login server may give, from the form (f), as PUT /api/aaa's "rights".
  function rightsBody(f) {
    return { on: !!f.on, admin: !!f.admin, level: f.level || "use", ports: String(f.ports || "").replace(/\s+/g, ""),
      except: String(f.except || "").split(/[\s,]+/).filter(Boolean) };
  }
  // A login test's answer in words. A unit that shares its time between the servers also tells
  // how long its own work for a TLS handshake took, and warns (aaaWarnText).
  function aaaTestText(d) {
    var t = d.reached ? (d.ok ? "Accepted by " : "Refused by ") + d.server + (d.message ? ": " + d.message : "") +
      (d.rights ? ". Rights: " + d.rights : "") : "No server answered: " + d.message;
    if (d.handshake_ms) t += ". TLS handshake: " + (d.handshake_ms / 1000).toFixed(1) + " s of this unit's work";
    return t + (d.warning ? "." + aaaWarnText(d) : "");
  }
  // The ready-made settings of a kind of directory (aaa.LDAPPreset), and an example of a base.
  var ldapPresets = {
    ad: { filter: "(&(objectCategory=person)(objectClass=user)(sAMAccountName={user}))", key_field: "sshPublicKey", base: "DC=example,DC=com" },
    ipa: { filter: "(&(objectClass=posixAccount)(uid={user}))", key_field: "ipaSshPubKey", base: "cn=users,cn=accounts,dc=example,dc=com" },
    openldap: { filter: "(&(objectClass=inetOrgPerson)(uid={user}))", key_field: "sshPublicKey", base: "ou=people,dc=example,dc=com" } };
  // The directory's part of the form (f) as PUT /api/aaa's "ldap". A password goes as it was typed.
  function ldapBody(f) {
    var h = String(f.keep_hours).trim();
    return { kind: f.kind, encryption: f.encryption, account: f.account.trim(), password: f.password, base: f.base.trim(), filter: f.filter.trim(),
      group: f.group.trim(), keys: !!f.keys, key_field: f.key_field.trim(), keep_hours: /^\d+$/.test(h) ? Number(h) : -1 };
  }
  // A test's steps, one line each; and what saving this setting would mean.
  function ldapSteps(d) {
    if (!d.steps) return [];
    var out = d.steps.map(function (s) { return ({ "+": "✓ ", "-": "✕ " }[s.mark] || "– ") + s.text; });
    if (d.ok && !d.counts) out.push("– This user is no administrator of this unit: saving needs a test with one.");
    if (d.drops) out.push("– Saving this setting takes away the SSH keys kept for " + d.drops + (d.drops === 1 ? " person" : " people") + ": it looks for other people or keys. They are fetched again.");
    return out;
  }
  function agoText(s) { return s < 90 ? s + " s" : s < 5400 ? Math.round(s / 60) + " min" : Math.round(s / 3600) + " h"; }
  // How asking the directory goes (GET /api/aaa/ldap).
  function ldapStateText(d) {
    if (!d.on) return "";
    var out = d.servers.map(function (s) { return s.server + ": " + (s.down ? "no answer for " + agoText(s.down_s) : "in use"); });
    if (d.refused) out.push(d.refused);
    out.push(d.fetching ? "Asking for the users now" : d.round_ago_s < 0 ? "The users have not been asked for yet" : "All users asked for " + agoText(d.round_ago_s) + " ago");
    if (!d.fetching && d.round_in_s >= 0) out[out.length - 1] += ", again in " + agoText(d.round_in_s);
    if (d.in_doubt.length) out.push("Suddenly gone from the directory, or without keys: " + d.in_doubt.join(", ") + ". Their SSH keys stay for up to 24 hours, unless they are really gone");
    if (d.left_out.length) out.push("No SSH keys from LDAP, for want of room or for their names: " + d.left_out.join(", "));
    return out.join(". ") + ".";
  }
  // What the directory gives one user, for the list; "" for nothing to say.
  function ldapUserText(p) {
    if (!p) return "";
    var out = [];
    if (p.keys.length || p.refused) out.push(p.keys.length + (p.keys.length === 1 ? " key" : " keys") + (p.refused ? ", " + p.refused + " refused" : ""));
    if (p.doubt) out.push("in doubt");
    if (p.why) out.push(p.why);
    if (p.out) out.push("without a server refused too");
    return out.length ? "LDAP: " + out.join("; ") : "";
  }
  // What the unit warns of about the setting, after another text ("": nothing).
  function aaaWarnText(d) { return d.warning ? " Warning: " + d.warning + "." : ""; }

  // The SNMP traps' form (f: its values by name) as PUT /api/snmp's body. The passwords go
  // only when one is given: without them the unit keeps its keys.
  var snmpEvents = ["start", "link", "login", "alert", "logcard", "temperature"];
  function snmpBody(f) {
    var b = { on: !!f.on, user: String(f.user || "").trim(),
      receivers: String(f.receivers || "").split(/[\s,]+/).filter(Boolean),
      events: snmpEvents.filter(function (e) { return f[e]; }) };
    if (f.auth || f.priv) { b.auth_password = f.auth || ""; b.priv_password = f.priv || ""; }
    return b;
  }
  function snmpKeysText(s) {
    return s.keys_set ? "Passwords are set; leave both empty to keep them. They are not in a settings backup."
      : "No passwords are set.";
  }
  function snmpStateText(s) {
    return "Since the service started: " + s.sent + " sent, " + s.dropped + " dropped." + (s.error ? " Last problem: " + s.error + "." : "");
  }

  // panelBody is PUT /api/panel's body: both settings, always.
  // (restart undefined: a page without a box for it, which leaves it as it is)
  function panelBody(factoryReset, resetUsers, restart) {
    var b = { factory_reset: !!factoryReset, reset_users: !!resetUsers };
    if (restart !== undefined) b.restart = !!restart;
    return b;
  }
  // noPortsText is the strip's text when there is no port to show.
  function noPortsText(isAdmin, has) {
    if (!isAdmin) return "You have not been given any ports yet: ask an administrator.";
    return has("fpga") ? "This unit has no serial ports: the I/O board did not load. See /run/slc-fpga.status on the unit." :
      "This unit has no serial ports.";
  }
  // noStorageText is the port log panel's note for a unit with nowhere to keep logs.
  function noStorageText(has) {
    return has("logcard") ? "This unit has no log storage yet: the logs will be kept on the " + logStore(has) + " once it is in use." :
      "The unit has no log storage: the logs are not kept.";
  }
  // --- The alert snapshots (internal/snapshot). Their name and the tab's are here only. ---
  var snapshotNames = { one: "Snapshot", many: "Incident Snapshots", tab: "Snapshots" };
  // snapshotText is a snapshot in the log view's list.
  function snapshotText(s) {
    var a = s.alert.length > 60 ? s.alert.slice(0, 60) + "…" : s.alert;
    return snapshotNames.one + " " + whenUTC(s.at) + " · " + a + (s.running ? " (still recording)" : s.memory ? " (in memory only)" : "");
  }
  // snapshotNone says why an alert has no snapshot (yet); "" if it has one, or the unit keeps none.
  function snapshotNone(a) {
    return a.snapshot === "none" ? "No snapshot: " + a.why + "." : "";
  }
  // snapshotReach says how long a busy device's first part is: a snapshot has room for after bytes of it.
  function snapshotReach(after) {
    function s(baud) { return +(after * 10 / baud).toPrecision(2) + " s"; }
    return "A snapshot reaches at 9600 baud about " + s(9600) + " after the alert, at 115200 about " + s(115200) + ", and always has the last 8 KiB.";
  }
  function snapshotState(s, has) {
    var t = s.count + " kept " + (s.where === "memory" ? "in memory only: a restart loses them. " :
      (has("logcard") ? "on the " + logStore(has) + ": " : "on the internal USB drive: ")) + formatBytes(s.bytes) + " of " + formatBytes(s.most) + " at most.";
    if (s.reading) t += " Those on the storage are still being read.";
    if (s.slow) t += " The storage does not answer.";
    return t;
  }
  // snapshotBody is PUT /api/automation's body, or {error}.
  function snapshotBody(f) {
    var b = { on: !!f.on };
    var fields = [["lines", "The lines before an alert", 10, 500], ["seconds", "The seconds after an alert", 10, 600], ["keep", "The snapshots kept", 10, 200]];
    for (var i = 0; i < fields.length; i++) {
      var k = fields[i], t = String(f[k[0]]).trim();
      if (!/^\d{1,4}$/.test(t) || +t < k[2] || +t > k[3]) return { error: k[1] + ": a whole number, " + k[2] + " to " + k[3] + "." };
      b[k[0]] = +t;
    }
    return { snapshots: b };
  }

  // --- A UPS at a NUT server (internal/ups). ---
  var upsAlerts = ["battery", "mains", "low", "replace", "overload", "silent", "answers"];
  // upsBody is PUT /api/ups's body, or {error}. f: ups (a list of {on, server, port, ...}, as typed),
  // the other fields by their names, alerts by theirs.
  function upsBody(f) {
    var b = { entries: [], alerts: {}, shutdown: !!f.shutdown, again: !!f.again };
    for (var i = 0; i < f.ups.length; i++) {
      var u = f.ups[i], who = "UPS " + (i + 1) + ": ";
      if (!u.on) continue;
      var server = u.server.trim(), port = String(u.port).trim() || "3493", name = u.name.trim();
      if (!server) return { error: who + "the NUT server is missing." };
      if (!name) return { error: who + "the UPS's name at the server is missing. If you do not know it, save any name: Test then lists those it has." };
      if (!/^\d{1,5}$/.test(port) || +port < 1 || +port > 65535) return { error: who + "the TCP port is 1 to 65535." };
      b.entries.push({ server: server, port: +port, name: name, link: u.link, cert: "", user: u.user.trim(), clear_password: u.link === "clear" && !!u.clear_password, feeds: !!u.feeds });
    }
    upsAlerts.forEach(function (k) { b.alerts[k] = !!f.alerts[k]; });
    var numbers = [["alert_percent", "The percent for the alert", 0, 95], ["alert_minutes", "The minutes for the alert", 0, 240],
      ["percent", "The percent for the shutdown", 0, 95], ["minutes", "The minutes for the shutdown", 0, 240], ["wait", "The wait before the shutdown", 30, 600]];
    for (i = 0; i < numbers.length; i++) {
      var k = numbers[i], t = String(f[k[0]]).trim();
      if (!/^\d{1,4}$/.test(t) || +t < k[2] || +t > k[3]) return { error: k[1] + ": a whole number, " + k[2] + " to " + k[3] + "." };
      b[k[0]] = +t;
    }
    if (b.shutdown && !b.entries.some(function (e) { return e.feeds; })) return { error: "A safe shutdown needs a UPS that feeds this unit." };
    return b;
  }
  // upsWarnings are the sentences above the form for GET /api/ups's answer.
  function upsWarnings(v) {
    var out = [], memory = false;
    v.entries.forEach(function (e, i) {
      var who = "UPS " + (i + 1), now = e.now, minutes = now.runtime < 0 ? -1 : Math.floor(now.runtime / 60);
      if (e.link === "clear") {
        out.push(who + " is not encrypted: anyone on the way can read and change what the UPS says." +
          (v.shutdown && e.feeds ? " With the safe shutdown on, someone in that network can shut this unit down." : ""));
      }
      if (e.offers_tls) out.push(who + ": the server offers encryption now. Test the connection and accept its certificate; until then no password is sent.");
      if (e.password_lost) out.push(who + ": the saved password cannot be read (" + e.password_lost + "). Enter it again.");
      if (e.login && e.login !== "ok") out.push(who + ": " + e.login + ". The server does not wait for this unit.");
      if (v.low_memory && e.link === "tls" && !memory) {
        memory = true;
        out.push("While it is set, an encrypted UPS link takes about " + v.low_memory + " of memory: about one session fewer at the same time, at times two.");
      }
      if (now.state === "new" || now.state === "silent") return;
      [["alert", v.alert_percent, v.alert_minutes], ["shutdown", v.shutdown ? v.percent : 0, v.shutdown ? v.minutes : 0]].forEach(function (l) {
        [[l[1], now.charge, "%"], [l[2], minutes, "min"]].forEach(function (x) {
          if (!x[0]) return;
          var limit = "The limit of " + x[0] + " " + x[2] + " for the " + l[0];
          if (x[1] < 0) out.push(who + " reports no " + (x[2] === "%" ? "percent" : "minutes") + ": " + limit.charAt(0).toLowerCase() + limit.slice(1) + " cannot work.");
          else if (now.state === "mains" && x[1] <= x[0]) out.push(who + " reports " + x[1] + " " + x[2] + " on mains. " + limit + " is reached at once in every power cut.");
        });
      });
    });
    if (v.starts >= 3) out.push("The unit has started again " + v.starts + " times without the mains in between: after another shutdown it stays off.");
    return out;
  }
  // upsAfter says what comes after the shutdown, again being the box as it is ticked now.
  function upsAfter(again) {
    return again ? "If the outage lasts longer than that, the unit starts on what is left of the battery. The UPS's server may be off by then, no second safe shutdown comes, and the power may still end hard." :
      "After this shutdown the unit stays off until its power has been away once. If mains comes back before the UPS is empty, someone must unplug the unit and plug it in again.";
  }
  // upsDown is the line about a shutdown under way or stopped, "" for none.
  function upsDown(d) {
    if (d.phase === "going") return "The unit shuts down now: a low battery of the UPS.";
    if (d.phase) {
      return "Safe shutdown in " + d.left + " s: the UPS is on battery and low." + (d.silent ? " A server does not answer any more; the shutdown goes on." : "") +
        (d.refused ? " It was refused and is tried again every 30 s: " + d.refused + "." : "");
    }
    return d.stopped ? "The safe shutdown was stopped: none begins until the mains was back, or until it is allowed again." : "";
  }
  // upsState is one UPS's line.
  function upsState(e) {
    var t = "Now: " + e.now.text + (e.now.notes.length ? " (" + e.now.notes.join(", ") + ")" : "") + (e.link === "clear" ? " · not encrypted" : "") + ".";
    var what = (e.maker + " " + e.model).trim();
    if (what) t += " " + what + ".";
    if (e.low_at >= 0) t += " The server says low at " + e.low_at + " %.";
    if (e.login === "ok") t += " Logged in: the server waits for this unit.";
    return t;
  }
  // upsTested is the result of a test.
  function upsTested(t) {
    var s = t.error ? "Not read: " + t.error + "." : "It works: " + t.text + "." + (t.encrypted ? " Encrypted." : " Not encrypted.");
    if (t.login) s += t.login === "ok" ? " The login works." : " " + t.login.charAt(0).toUpperCase() + t.login.slice(1) + ".";
    if (t.names.length) s += " The server has: " + t.names.join(", ") + ".";
    if (t.certificate && !t.accepted) {
      s += " The server's certificate: " + (t.certificate.subject || "no name") + ", " + t.certificate.key + ", until " + t.certificate.until + ", SHA-384 " +
        t.certificate.fingerprint.replace(/(.{8})(?=.)/g, "$1 ") + ". Compare it with the server's own before you accept it.";
    }
    return s;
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

  // parsePorts reads "1-3, 5" into [1, 2, 3, 5]: {ports} or {error}. "none" is no port, on purpose.
  function parsePorts(text, count) {
    var set = {};
    if (text.trim().toLowerCase() === "none") return { ports: [] };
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

  // policyBody makes the password policy's request from its form's fields (value(NAME)):
  // {body} or {error}.
  function policyBody(value) {
    var body = {}, bad = "";
    [["min_length", "The shortest password", 8, 64], ["classes", "The kinds of characters", 1, 4],
      ["max_age_days", "The days a password lasts", 0, 3650], ["history", "The recent passwords refused", 0, 10]].forEach(function (f) {
      var t = String(value(f[0])).trim();
      if (!bad && (!/^[0-9]{1,5}$/.test(t) || Number(t) < f[2] || Number(t) > f[3])) bad = f[1] + ": a whole number, " + f[2] + " to " + f[3] + ".";
      body[f[0]] = Number(t);
    });
    return bad ? { error: bad } : { body: body };
  }

  // The Update tab of a unit whose flash holds one image (the Opengear), from
  // GET /api/update/image: what runs, what is on the internal USB drive, a flash in doubt,
  // the image that is ready, what is under way. v.target: the unit has two volumes of its flash for
  // con-ng (the ACM7000), and an image is written to that one, the one that does not run.
  function fwState(v) {
    if (v.target) {
      var t = "Running " + shortVersion(v.flash_version || "an unknown version") + " from volume " + v.volume + " of the flash.";
      if (v.next === 2) t += " The next start runs Opengear's own system.";
      else if (v.next && v.next !== v.volume) t += " The next start runs volume " + v.next + ".";
      return t + notNow(v);
    }
    if (!v.booted) return v.looking ? "Looking at what the unit holds..." : "What the unit holds is not known.";
    var holds = v.flash === "none" ? "no image" : v.flash_version || "an image that is not con-ng's";
    if (fwDoubt(v)) return "Running from memory" + (v.booted === "second" ? " (started from the internal USB drive)" : "") + ". The flash holds no whole image now.";
    if (v.booted === "flash") return "Running " + holds + " from the flash." + (v.confirmed ? "" : " This start is not confirmed yet.") + notNow(v);
    if (v.booted === "second") return "Running from the internal USB drive" + (v.trial ? ", a trial: the next start is the flash's again" : ", the second image") + ". The flash holds " + holds + "." + notNow(v);
    return "Running from RAM (a recovery): con-flash install, as root, puts con-ng in the flash.";
  }
  // notNow is why an update is not to be written now (both makes): there would be no way back.
  function notNow(v) { return v.refuse ? " Not to be written now: " + v.refuse + "." : ""; }
  function fwDrive(v) {
    if (!v.booted) return "";
    if (v.target) return "An image is written to volume " + v.target + ", in the place of what is there. The one that runs stays, and is the way back.";
    if (!v.drive) return "The internal USB drive is not prepared (con-usb prepare, as root): there is no second image, so no way back to the present one but the network recovery, no trial, and no update unless an administrator allows it on the command line (con-flash no-way-back). An image is kept in RAM, if there is room, for 15 minutes.";
    return "On the internal USB drive: " + (v.second ? "the second image, " + v.second : "no second image yet") + (v.previous ? ", and the one before, " + v.previous : "") + ". The present image is kept there when another is sent, once its start is confirmed.";
  }
  function fwDoubt(v) {
    return v.flash === "unsure" || v.flash === "partial" ? "The last write to the flash did not come to its end: the flash may not start. Do not restart the unit or switch it off. Write an image to it again." : "";
  }
  function fwReady(v) {
    if (!v.ready) return "";
    return (v.target ? "Written to volume " + v.target + " and compared: " : "Ready: ") + (v.ready.version || "an image") + ", " + formatBytes(v.ready.size) + ", SHA-256 " + v.ready.sha256 + (v.ready.where !== "ram" ? "" : v.flash === "unsure" ? " (in RAM, until it is written)" : " (in RAM, for 15 minutes)");
  }
  function fwNote(v) {
    if (v.restarting) return "The unit is restarting.";
    if (v.busy === "send") return "Sending: " + (v.size ? Math.floor(v.sent * 100 / v.size) : 0) + "%. Keep this page open.";
    if (v.busy === "check" && v.target) return "Sent. The unit checks it, writes it to volume " + v.target + " and compares it.";
    if (v.busy === "restart") return "The unit makes ready for the restart.";
    if (v.busy === "check") return "Sent. The unit checks it: a few minutes.";
    if (v.busy === "write") return "The unit writes its flash, then it restarts: do not cut its power.";
    if (v.busy === "try") return "The unit restarts into the image on its drive.";
    return "";
  }
  // fwFile is what is wrong with a file before it is sent, from its size and first four
  // bytes ("" if nothing): the unit looks again, at all of it. copies: the unit has two volumes for it
  // (the ACM7000, whose image begins as the IM4248's does).
  function fwFile(size, head, copies) {
    var h = Array.prototype.map.call(head || [], function (b) { return (b < 16 ? "0" : "") + b.toString(16); }).join("");
    if (h === "27051956") return "this is a kernel for the SLC, not an Opengear image";
    if (h === "68737173") return "this is a system image for the SLC, not an Opengear image";
    if (h.length === 8 && h !== "453dcd28") return "this is not an Opengear image of con-ng (" + (copies ? "acm7000-flash.img" : "image.bin") + ")";
    if (size > (copies ? 36000000 : 13893632)) return "it is too big for this unit's flash";
    return "";
  }
  // endsText says whose sessions end when the unit goes down. ports: GET /api/ports, or null
  // when it was not answered.
  function endsText(ports) {
    var on = (ports || []).filter(function (p) { return p.attached && p.attached.length; });
    return !ports ? "Who is on the ports is not known. Every session ends."
      : on.length ? "Every session ends. On the ports now: " + on.map(function (p) { return portLabel(p.n, p.kind) + ": " + who(p); }).join("; ") + "."
        : "Every session ends. Nobody is on a port now.";
  }
  // powerConfirm is the question before a restart or a shutdown (v: GET /api/power), powerNote
  // what the page says of one: state asked, going, away (the unit has stopped answering), long
  // (it should be back by now) or back.
  function powerConfirm(v, action, ports) {
    var t = [action === "shutdown" ? "Shut " + v.name + " down? IT DOES NOT COME BACK BY ITSELF: someone must unplug its power and plug it in again."
      : "Restart " + v.name + "?", endsText(ports)];
    if (v.warning) t.push(v.warning);
    return t.join("\n\n");
  }
  function powerNote(action, state, panel) {
    if (state === "asked") return "Asked for: the unit looks whether it can be done now...";
    if (action === "shutdown") return "The unit is shutting down, usually within two minutes. Its serial console" + (panel ? " and its front panel say" : " says") +
      " when it is safe to unplug: do not unplug it before. It comes back when its power is plugged in again.";
    if (state === "back") return "The unit is back.";
    if (state === "long") return "The unit has not come back after ten minutes: look at its serial console" + (panel ? " or front panel" : "") + ". This page goes on trying.";
    return "The unit is restarting. This page says when it is back, in a few minutes.";
  }

  // fwConfirm is the question before a write or a trial: who is on which port now, what is
  // lost, the way back. ports: GET /api/ports, or null when it was not answered.
  function fwConfirm(v, trial, ports) {
    if (v.target) {
      return ["Restart into " + (v.ready ? v.ready.version || "the image" : "the system that was there before") + " in volume " + v.target + "?", endsText(ports),
        "If it does not start well, the unit comes back to volume " + v.volume + " by itself after three starts."].join("\n\n");
    }
    var t = [trial ? "Restart once into " + v.ready.version + " on the internal USB drive?" : "Write " + v.ready.version + " to the flash and restart?"];
    t.push(endsText(ports));
    t.push(v.drive ? "Port logs on the drive stay; what is only in RAM is lost." : "The port logs are in RAM and are lost.");
    if (trial) t.push("The flash is not changed: the start after that is the present image's again.");
    else {
      t.push("Do not cut the power until the unit is back, in about five minutes.");
      if (!v.drive) t.push("There is no second image: the way back is the network recovery.");
      else if (!v.second) t.push("The present image is not on the drive: the way back is the network recovery.");
    }
    return t.join("\n\n");
  }

  // updateState is the Update tab's first line, updateImage what it says of one image, from
  // GET /api/update.
  function shortVersion(t) { return t.replace(/[0-9a-f]{12,}/g, function (x) { return x.slice(0, 8); }); }
  function updateState(v) {
    var t = "Running " + shortVersion(v.version || "an unknown version") + " from bank " + v.running + ". An update is written to bank " + v.target + ".";
    if (v.next && v.next !== v.running) t += " The next start runs bank " + v.next + ".";
    return t + notNow(v);
  }
  function updateImage(v, kind) {
    if (v.last && v.last.busy && v.last.kind === kind) {
      return v.last.sent < v.last.size ? "(writing: " + Math.floor(v.last.sent * 100 / v.last.size) + "%)" : "(checking what was written)";
    }
    return v[kind] && v[kind].bank === v.target ? "(written to bank " + v.target + ", SHA-256 " + v[kind].sha256.slice(0, 12) + "...)" : "";
  }

  // updateFrom is the update that mothership brings to the unit: {text, drop: it can be dropped
  // still, over: it has ended}, null for none.
  function updateFrom(m) {
    if (!m) return null;
    var state = { taking: "its image is coming", ready: "its image is here and waits for the restart", again: "its image has to come again",
      "asked-trial": "it is started once, from the drive", "trial-ok": "it has started well from the drive, and waits to be written to the flash",
      "asked-final": "the restart into it is asked for", done: "done", "fell-back": "it did not hold", failed: "failed", dropped: "dropped" }[m.state] || m.state;
    var over = ["done", "fell-back", "failed", "dropped"].indexOf(m.state) >= 0;
    var sums = (m.parts || []).map(function (p) { return p.kind + " " + p.sha256; }).join(", ");
    var t = (over ? "The last update from mothership" : "An update from mothership is under way") + ": " + JSON.stringify(m.label) + ", asked for by " + m.by + ": " + state + (m.why ? " (" + m.why + ")" : "") + ". SHA-256: " + sums + ".";
    if (m.state === "dropped" && (m.parts || []).length > 1) t += " The other bank may hold its image still. If that image cannot read encrypted logins, this unit's saved logins are in clear until that bank gets one that can.";
    // (one image and a bank: an ACM7000's volume)
    else if (m.state === "dropped" && m.bank) t += " Volume " + m.bank + " may hold its image still. If that image cannot read encrypted logins, this unit's saved logins are in clear until that volume gets one that can.";
    return { text: t, drop: !over && m.state !== "asked-final" && m.state !== "asked-trial", over: over };
  }

  // offboxLast is how the last off-box backup went, from GET /api/backup/offbox.
  function offboxLast(v, when) {
    if (v.running) return "Sending a copy...";
    if (!v.last_try) return "No copy has been sent yet.";
    var kept = v.copies + (v.copies === 1 ? " copy" : " copies") + " there.";
    if (v.error && v.last_ok !== v.last_try) return "The last try, " + when(v.last_try) + ", failed: " + v.error + (v.last_ok ? " The last copy that arrived: " + when(v.last_ok) + "; " + kept : "");
    if (v.error) return "Sent " + when(v.last_ok) + ", but older copies could not be removed: " + v.error;
    return "Sent " + when(v.last_ok) + "; " + kept;
  }

  // expiryText is what the header's Password link says of when the password expires (Unix
  // seconds; undefined: never): nothing until two weeks before.
  function expiryText(expires, now) {
    if (!expires) return "";
    var days = Math.ceil((expires - now) / 86400);
    if (days > 14) return "";
    return days > 1 ? "expires in " + days + " days" : "expires today";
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
      // Nothing named, here or below: all ports. "none" is for someone who gets no port on purpose.
      var named = [f.ports, f.watch, f.manage].some(function (t) { return !!(t || "").trim(); });
      body.ports = named ? p.ports : null;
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

  // systemsBody makes the users request's "systems" from the levels chosen in the form
  // (picks: [{n, level}], level "" for none): an administrator has every system, so none.
  function systemsBody(picks, role) {
    var out = {};
    if (role === "admin") return out;
    picks.forEach(function (p) { if (p.level) out[String(p.n)] = p.level; });
    return out;
  }

  // systemsText says which systems (or USB consoles) a user has, by label and name (systems:
  // [{n, name}]), in number order: "NET-A core-sw use, NET-C old-rtr watch"; one no longer
  // defined by its label alone.
  function systemsText(grants, systems) {
    var names = {};
    (systems || []).forEach(function (s) { names[s.n] = s.name; });
    return Object.keys(grants || {}).map(Number).sort(function (a, b) { return a - b; }).map(function (n) {
      return portLabel(n) + (names[n] ? " " + names[n] : "") + " " + grants[n];
    }).join(", ");
  }

  // givenText is a user's grants in the users' list: " · USB consoles USB-1 core-sw use ·
  // systems NET-A lab watch" ("" for none).
  function givenText(grants, systems) {
    var usb = {}, sys = {}, out = "";
    Object.keys(grants || {}).forEach(function (n) { (Number(n) > 200 ? usb : sys)[n] = grants[n]; });
    var u = systemsText(usb, systems), s = systemsText(sys, systems);
    if (u) out += " · USB consoles " + u;
    if (s) out += " · systems " + s;
    return out;
  }

  // --- USB consoles (Settings › USB consoles). ---
  // usbID says which adapter it is: "05a6:0009, serial number ABC123, socket 1-1.2".
  function usbID(a) {
    return a.vendor + ":" + a.product + ", " + (a.serial ? "serial number " + a.serial : "no serial number") + ", socket " + a.path;
  }
  // usbHow is what an adapter is and how it is known again.
  function usbHow(a) {
    return a.what + ", recognized by " + (a.by === "serial" ? "its serial number (in any socket)" : "socket (only there)");
  }
  // usbWarn is what to know before trusting an adapter's name and rights ("": nothing).
  function usbWarn(a) {
    if (a.cable) return "A cable: its name and rights go with the cable, to whatever device it is plugged into next.";
    if (/^CP210x/.test(a.what)) return "Name and rights go with the adapter: if it is a cable, they go with the cable.";
    return "";
  }
  // usbState is a remembered port's state in the list.
  function usbState(p) {
    return p.present ? (p.off ? "turned off" : p.state) : "unplugged";
  }
  // usbChoices are what an administrator can do with a new adapter: a new port, or the
  // settings of one that is not there.
  function usbChoices(a, view) {
    var out = view.ports.length < view.max ? [{ n: 0, text: "set up as a new port" }] : [];
    view.ports.forEach(function (p) {
      if (p.present) return;
      out.push({ n: p.n, text: "use the settings of " + p.label + (p.name ? " " + p.name : "") + " (unplugged)" });
    });
    return out;
  }
  // usbForgettable: only a port whose adapter is gone, or that is turned off.
  function usbForgettable(p) { return !p.present || p.off; }

  // --- Defined systems (Settings › Systems). ---

  // systemForm and systemBody go between a defined system (GET /api/systems; null for a new
  // one) and the Systems form's fields. A new system has no port on this unit (an
  // empty field: SSH through the unit is off) and its own port 22. 3000 + n is sent as 0, "the default", as for a serial port.
  function systemForm(v) {
    if (!v) return { type: "ssh", name: "", host: "", tcp_port: "22", username: "", ssh_port: "", log: true, idle: "0", alerts: "", key: "" };
    if (proxied(v)) {
      return { type: v.protocol, name: v.name, host: v.host, tcp_port: String(v.tcp_port), username: "", ssh_port: "", log: true, idle: "0", alerts: "", key: "",
        present: v.present || "link", proxy_port: v.ssh_port ? String(v.ssh_port) : "", open_min: String(v.open_min || 60) };
    }
    if (v.screen) return { type: v.protocol, name: v.name, host: v.host, tcp_port: String(v.tcp_port), username: v.screen.user, domain: v.screen.domain || "", view_only: v.screen.view_only,
      ssh_port: "", log: false, idle: String(v.idle_min || 0), alerts: "", key: "" };
    return { type: v.protocol || "ssh", name: v.name, host: v.host, tcp_port: String(v.tcp_port), username: v.username,
      ssh_port: v.ssh_off ? "" : String(v.ssh_port || 3000 + v.n), log: !v.log_off, idle: String(v.idle_min || 0), alerts: (v.alerts || []).join(", "),
      key: v.key || "" };
  }
  // protocolOf is what a system is reached by: "ssh", "telnet", one of PROXIED, "vnc" or "rdp" (a screen), or ""
  // when a newer con-ng defined it with a protocol that this one does not know.
  function protocolOf(v) {
    var p = v.protocol || "ssh";
    return p === "ssh" || p === "telnet" || isScreen(p) || proxied({ protocol: p }) ? p : "";
  }
  function isScreen(type) { return type === "vnc" || type === "rdp"; }
  function defaultPort(type) {
    var way = proxied({ protocol: type });
    return way ? way.port : { telnet: "23", vnc: "5900", rdp: "3389" }[type] || "22";
  }
  function systemBody(f, n, algorithms) {
    if (!f.name || !validName(f.name)) return { error: "The name: 1 to 32 letters, digits, '.', '-' and '_'." };
    if (!f.host.trim()) return { error: "The address is needed: an IP address or a host name." };
    var telnet = f.type === "telnet", way = proxied({ protocol: f.type });
    if (way) {
      var at = Number(f.tcp_port || way.port || 0), show = way.web ? f.present || "link" : "port";
      if (!at) return { error: "Its port is needed." };
      if (show !== "link" && !Number(f.proxy_port || 0)) return { error: "The port on this unit is needed." };
      var b = { name: f.name, host: f.host.trim(), tcp_port: at, protocol: f.type, open_min: Number(f.open_min || 60), ssh_off: true };
      if (way.web) b.present = show;
      if (show !== "link") b.ssh_port = Number(f.proxy_port); // a link's port is con-ng's to choose
      return { body: b };
    }
    if (!f.username && f.type === "ssh") return { error: "The user name is needed." };
    if (isScreen(f.type)) {
      return { body: { name: f.name, host: f.host.trim(), tcp_port: Number(f.tcp_port || defaultPort(f.type)), protocol: f.type, idle_min: Number(f.idle || 0),
        screen: { user: f.username, domain: f.type === "rdp" ? f.domain || "" : "", view_only: f.type === "vnc" && !!f.view_only } } };
    }
    var sshPort = Number(f.ssh_port || 0);
    var body = { name: f.name, host: f.host.trim(), tcp_port: Number(f.tcp_port || defaultPort(f.type)), username: telnet ? "" : f.username, ssh_off: !sshPort,
      ssh_port: sshPort === 3000 + n ? 0 : sshPort, log_off: !f.log, idle_min: Number(f.idle || 0), alerts: alertList(f.alerts),
      algorithms: telnet ? { kex: [], ciphers: [], macs: [], hostkeys: [] } : algorithms, key: telnet ? "" : f.key || "" };
    // Said whenever it is not SSH: one of a newer con-ng is refused by the unit, not made SSH.
    if (f.type !== "ssh") body.protocol = f.type;
    return { body: body };
  }
  // systemErrorTab is the sub-tab a refusal's text is about, "" for what is above them.
  function systemErrorTab(text) {
    var t = String(text || "");
    if (/^"[^"]+" is (?:not an algorithm|chosen twice)|^ChaCha20/.test(t)) return "sys-algos";
    if (/host key/.test(t)) return "sys-hostkeys";
    if (/certificate/.test(t)) return "sys-cert";
    if (/alert/i.test(t)) return "sys-logs";
    if (/^idle time|user name|password|^the key /i.test(t)) return "sys-login";
    return "";
  }
  // legacyText is the mark on the algorithms' sub-tab: how many legacy ones are ticked (chosen: names by list).
  function legacyText(chosen, catalogue) {
    var n = (catalogue || []).filter(function (c) { return /^legacy/.test(c.mark) && (chosen[c.list] || []).indexOf(c.name) >= 0; }).length;
    return n ? n + " legacy" : "";
  }
  // systemPresentation is how people reach a system through this unit, in the list.
  function systemPresentation(v) {
    if (!protocolOf(v)) return "";
    if (proxied(v)) {
      var shows = proxied(v).web ? v.present || "link" : "port";
      return { link: "Pop-out ", port: "Port ", both: "Pop-out and port " }[shows] + v.ssh_port;
    }
    if (v.screen) return "HTML5 screen" + (v.screen.view_only ? ", view only" : "");
    return "HTML5" + (v.ssh_off ? "" : ", port " + (v.ssh_port || 3000 + v.n));
  }
  // systemState is whether the unit can connect to a system, in the list. telnet: the unit
  // has the Telnet client.
  function systemState(v, telnet, proxy) {
    var p = protocolOf(v);
    if (!p) return "needs a newer con-ng";
    if (proxied(v)) {
      if (!proxy) return "left out of this unit";
      if (v.port_taken) return "port used by " + v.port_taken;
      if (!proxied(v).cert) return "ready";
      if (!v.cert) return "certificate not accepted";
      if (v.cert_other) return "another certificate";
      return v.cert.via ? "through mothership only" : "ready";
    }
    if (v.screen) return v.screen.sec ? (v.login_lost ? "login cannot be read" : v.cert_ends ? "certificate ends soon" : "ready") : "nothing accepted yet";
    if (p === "telnet") return telnet ? "ready" : "left out of this unit";
    if (!v.host_key_fingerprint) return "host key not accepted";
    if (v.key_changed) return "host key changed";
    if (v.login_refused) return "login refused";
    if (v.login_lost) return "login cannot be read";
    return v.needs_credentials ? "no login saved" : "ready";
  }
  // connState is the state of a system's connection in one line: word (cls colours it) and
  // text. v: the system as saved (null: not yet); last: what was tested on this page, {ok,
  // at, why} (null: nothing); changed: the form holds what is not saved.
  function connState(v, last, changed) {
    if (!v) return { cls: "", word: "", text: "Not connected yet. The connection is made from the saved form." };
    var s, way = proxied(v);
    if (way && v.port_taken) s = { cls: "bad", word: "Port " + v.ssh_port + " is used", text: " by " + v.port_taken + ": nobody can open this system. Choose another port." };
    else if (last && last.ok) s = { cls: "ok", word: "Works", text: " tested " + last.at + (way ? way.cert ? ", certificate accepted." : "." : ", host key accepted.") };
    else if (last) s = { cls: "bad", word: "Failed", text: " " + last.at + ": " + last.why };
    else if (way && way.cert && !v.cert) s = { cls: "warn", word: "Certificate not accepted", text: ": nobody can open this system yet." };
    else if (way && v.cert_other) s = { cls: "bad", word: "Another certificate", text: ": the device showed another one than the accepted one. Nobody can open this system until you have looked at it." };
    else if (way && v.cert && v.cert.via) s = { cls: "", word: "", text: "Through mothership only: this unit cannot speak with the device itself." };
    else if (way) s = { cls: "", word: "", text: (way.cert ? "Certificate accepted. " : "") + "Not tested since this page was opened." };
    else if (!v.host_key_fingerprint) s = { cls: "warn", word: "Host key not accepted", text: ": the unit does not connect yet." };
    else if (v.key_changed) s = { cls: "bad", word: "Host key changed", text: ": the system showed another key than the accepted one (" + when(v.key_changed) + "), so the unit does not connect. Test connection shows the new key." };
    else if (v.login_refused) s = { cls: "bad", word: "Failed", text: ": the login was refused." };
    else s = { cls: "", word: "", text: "Host key accepted. Not tested since this page was opened." };
    if (changed) s.text += " The form has changes that are not saved: this is the state before them.";
    return s;
  }
  // connButton is the words on the connection's button: with changes, it says that it saves.
  function connButton(v, changed) {
    var test = !!(v && (proxied(v) ? v.cert || !proxied(v).cert : v.host_key_fingerprint));
    if (changed) return test ? "Save and test connection" : "Save and make first connection";
    return test ? "Test connection" : "First connection";
  }
  // secretBody is the password request from the form: a field left empty keeps what is
  // saved, a ticked "clear" clears it (""); null when nothing changes. (A key is chosen by
  // name in the definition: systemBody.) A new password goes with what the person had before
  // them (shown): the unit refuses it if the system is another by now.
  function secretBody(f, shown) {
    if (f.pw_clear) return { password: "" };
    return f.password ? { password: f.password, for: shown } : null;
  }
  // shownOf is a definition (a request's body) as a password's "for" (systems.Shown), with the
  // host key's fingerprint, or the certificate's, that the page showed.
  function shownOf(d, pin) {
    var sc = d.screen || {};
    return { protocol: d.protocol || "ssh", host: d.host, tcp_port: d.tcp_port || Number(defaultPort(d.protocol || "ssh")), user: (d.screen ? sc.user : d.username) || "",
      domain: sc.domain || "", sec: sc.sec || "", tls: sc.tls || "", pin: pin || "" };
  }

  // --- Keys (Settings › Systems): the keys the unit logs in to systems with. ---

  // KEY_TYPES are the types the unit makes, with their words, the first the page's choice.
  var KEY_TYPES = [["ecdsa-p384", "ECDSA P-384"], ["ecdsa-p521", "ECDSA P-521"], ["rsa-4096", "RSA 4096"],
    ["rsa-3072", "RSA 3072"], ["rsa-2048", "RSA 2048 (for older devices)"]];
  // keyBody is the Add key request from its form ({name, paste, type, private_key}): a key
  // made of a type, or a pasted one.
  function keyBody(f) {
    if (!f.name || !validName(f.name)) return { error: "The key's name: 1 to 32 letters, digits, '.', '-' and '_'." };
    if (!f.paste) return { body: { name: f.name, type: f.type } };
    if (!(f.private_key || "").trim()) return { error: "Paste the private key (PEM, as ssh-keygen writes it)." };
    return { body: { name: f.name, private_key: f.private_key } };
  }
  // keyTypeText is a key's type in words: a pasted key's with its kind, from its public line.
  function keyTypeText(k) {
    if (k.type === "imported") return "pasted (" + String(k.public || "").split(" ")[0] + ")";
    for (var i = 0; i < KEY_TYPES.length; i++) if (KEY_TYPES[i][0] === k.type) return KEY_TYPES[i][1].replace(" (for older devices)", "");
    return k.type;
  }
  // keyChoices are the choices of a system's "Key for logging in": none, then the keys by
  // name; a key whose private half is not here is marked and cannot be chosen, unless it is
  // the one the system names (kept); a name the system has that is no key at all, marked.
  // The one the system names is selected, matched without regard to letter case (the
  // choice's value is the key's own name).
  function keyChoices(keys, current) {
    var out = [{ value: "", text: "none", disabled: false, selected: !current }];
    var seen = false;
    (keys || []).slice().sort(function (a, b) { return a.name.toLowerCase() < b.name.toLowerCase() ? -1 : 1; }).forEach(function (k) {
      var mine = !!current && k.name.toLowerCase() === current.toLowerCase();
      if (mine) seen = true;
      out.push({ value: k.name, text: k.private ? k.name : k.name + " (its private half is not on this unit)", disabled: !k.private && !mine, selected: mine });
    });
    if (current && !seen) out.push({ value: current, text: current + " (not on this unit)", disabled: false, selected: true });
    return out;
  }
  // runningFor is how long since started (an ISO time, the server's) at now (ms), as m:ss,
  // or h:mm:ss past an hour; 0:00 for a start in the future (another clock).
  function runningFor(started, now) {
    var s = Math.max(0, Math.floor((now - Date.parse(started)) / 1000));
    if (isNaN(s)) return "";
    var pad = function (n) { return (n < 10 ? "0" : "") + n; };
    var h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60;
    return (h ? h + ":" + pad(m) : String(m)) + ":" + pad(s % 60);
  }
  // chunks is s in pieces of n characters.
  function chunks(s, n) {
    var out = [];
    for (var i = 0; i < s.length; i += n) out.push(s.slice(i, i + n));
    return out;
  }
  // ssh2Header is an RFC 4716 header line ("Tag: value"), carried on to further lines with
  // a backslash where it would pass 72 bytes (section 3.3).
  function ssh2Header(tag, value) {
    var line = tag + ": " + value, out = [];
    while (line.length > 72) {
      out.push(line.slice(0, 71) + "\\");
      line = line.slice(71);
    }
    out.push(line);
    return out.join("\n");
  }
  // publicForms are a public key's forms to paste on a device, from its one line ("TYPE
  // BASE64 NAME") and its name: the line as it is; the same text in lines of 64 characters
  // (only line breaks added: for a device that takes a key in pieces and joins them); and
  // RFC 4716's SSH2 block (section 3: the BEGIN and END lines, a quoted Comment, the key in
  // lines of 70).
  function publicForms(line, name) {
    var oneLine = String(line || "").trim();
    var blob = oneLine.split(/\s+/)[1] || "";
    var ssh2 = ["---- BEGIN SSH2 PUBLIC KEY ----", ssh2Header("Comment", '"' + name + '"')].concat(chunks(blob, 70),
      ["---- END SSH2 PUBLIC KEY ----"]).join("\n");
    return { oneLine: oneLine, wrapped: chunks(oneLine, 64).join("\n"), ssh2: ssh2 };
  }
  // usedByText is the systems using a key, by label.
  function usedByText(ns) {
    return (ns || []).length ? ns.map(function (n) { return portLabel(n, "system"); }).join(", ") : "none";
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
      // Router advertisements (the box only where a unit offers it): unset is on for eth0, and
      // where IPv6 says "auto" (settings from before the box).
      f[k + "_accept_ra"] = typeof c[k].accept_ra === "boolean" ? c[k].accept_ra : k === "eth0" || c[k].v6 === "auto";
      // The DHCP server (only where a unit offers it): its fields are there only when set.
      if (c[k].dhcp_server) {
        f[k + "_dhcp_from"] = c[k].dhcp_server.from || "";
        f[k + "_dhcp_to"] = c[k].dhcp_server.to || "";
      }
    });
    return f;
  }

  // netRead collects the network form from its fields: get(name) is a field's value. It
  // reads every field netForm fills, so that none is left out of what is sent.
  // more names the fields a unit adds (the DHCP server's and router advertisements', where
  // offered) that the page has.
  function netRead(get, more) {
    var f = {};
    Object.keys(netForm({ eth0: {}, eth1: {} })).forEach(function (k) { if (!/_accept_ra$/.test(k)) f[k] = get(k); });
    (more || []).forEach(function (k) { f[k] = get(k); });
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
      if (mode === "static" || mode === "both") {
        var addr = f[s + "_address"].trim();
        if (!/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(addr)) return { error: s + ": the address with its prefix, such as 192.0.2.10/24." };
        body[s] = { mode: mode, address: addr };
        var gw = f[s + "_gateway"].trim();
        if (gw !== "" && mode === "static") body[s].gateway = gw;
        var dfrom = (f[s + "_dhcp_from"] || "").trim(), dto = (f[s + "_dhcp_to"] || "").trim();
        if (mode === "static" && (dfrom !== "" || dto !== "")) {
          if (dfrom === "" || dto === "") return { error: s + ": the DHCP server needs the first and the last address." };
          body[s].dhcp_server = { from: dfrom, to: dto };
        }
      } else {
        body[s] = { mode: mode };
      }
      var ra = f[s + "_accept_ra"]; // a boolean only where the page has the box
      if (typeof ra === "boolean") body[s].accept_ra = ra;
      if (ra === false && v6 === "auto") return { error: "IPv6 auto needs router advertisements: turn them on, or choose static or off", tab: s };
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

  // routesBody makes the static routes' list from the Routes tab's rows ({to, via, dev}):
  // {routes} or {error}. The server checks the rest.
  function routesBody(rows) {
    var out = [];
    for (var k = 0; k < rows.length; k++) {
      var to = rows[k].to.trim(), via = rows[k].via.trim();
      if (to === "" && via === "") continue;
      if (to === "") return { error: "the route by " + via + " needs a network, such as 198.51.100.0/24." };
      if (!/^[0-9a-fA-F:.]+\/\d+$/.test(to)) return { error: "the route to " + to + ": the network with its prefix, such as 198.51.100.0/24." };
      if (via === "") return { error: "the route to " + to + " needs a gateway." };
      out.push({ to: to, via: via, dev: rows[k].dev });
    }
    return { routes: out };
  }

  // joinedLines says how the two sockets used as one do (GET /api/network's joining).
  function joinedLines(j) {
    if (!j.mode) return [];
    if (!j.joined) return j.doubt ? [j.doubt] : [];
    var out = j.sockets.map(function (s) { return s.name + (s.used ? " (in use)" : "") + ": " + s.text; });
    return j.note ? out.concat(j.note) : out;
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

  // formatBytes is a size in binary units, one decimal (the recovery store's figures).
  function formatBytes(n) {
    if (n < 1024) return n + " B";
    var units = ["KiB", "MiB", "GiB"], i = 0;
    for (n /= 1024; n >= 1023.95 && i < units.length - 1; i++) n /= 1024;
    return n.toFixed(1) + " " + units[i];
  }

  // recoveryBanner says what the recovery TFTP store is open to; "" while it is off.
  function recoveryBanner(cfg) {
    if (!cfg.enabled) return "";
    if (!cfg.listen.length) return "TFTP is on but listening nowhere: choose an interface";
    return "TFTP is listening on " + cfg.listen.join(", ") + (cfg.tftp_upload ? ", upload open" : "") +
      (cfg.sftp_enabled ? ", sftp open" : "");
  }

  // downloadable: whether the unit gives out a file of that name (recovery.CleanName's rule;
  // a device's sftp can make names it refuses).
  function downloadable(name) { return /^(?!\.)[A-Za-z0-9._+-]{1,128}$/.test(name); }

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
  // noBreak (a defined system, which has no break): without the items that send one.
  // dtr: the port has a DTR line, and the page can have it dropped.
  function keyMenu(noBreak, dtr) {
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
    if (!noBreak && dtr) groups[0].items.push({ label: "Hang up: drop DTR for a second", dtr: true, confirm: true,
      note: "Ends the login on a device that looks at its DTR or carrier line; not every cable carries it" });
    if (!noBreak) return groups;
    return groups.map(function (g) {
      return { title: g.title, items: g.items.filter(function (i) { return !i.brk && !i.sysrq; }) };
    }).filter(function (g) { return g.items.length; });
  }

  // cryptoWarnings says who a choice of cryptography would shut out (me: this browser's own
  // connection, {version, group, cipher}, and the groups and ciphers it could connect with;
  // empty where the unit does not know them).
  function cryptoWarnings(c, me) {
    var w = [];
    [["tls_groups", "TLS groups"], ["tls_ciphers", "TLS ciphers"], ["ssh_kex", "SSH key exchanges"], ["ssh_ciphers", "SSH ciphers"], ["ssh_macs", "SSH MACs"]]
      .forEach(function (k) { if (!c[k[0]] || !c[k[0]].length) w.push(k[1] + ": at least one is needed."); });
    var g = c.tls_groups || [], kex = c.ssh_kex || [];
    var classic = g.some(function (x) { return x.indexOf("MLKEM") < 0; });
    if (c.tls12 && g.length && !classic) w.push("Web UI: TLS 1.2 has no post-quantum groups: with these alone, TLS 1.2 clients cannot connect anyway.");
    if (g.length && !classic) w.push("Web UI: browsers and tools without post-quantum key exchange (older ones, curl with an older OpenSSL) cannot connect.");
    if (g.length && g.indexOf("X25519MLKEM768") < 0 && !classic) w.push("Web UI: browsers offer X25519MLKEM768 only among the post-quantum groups; without it or a classic group, no browser connects.");
    var ci = c.tls_ciphers || [];
    var none = function (chosen, has) { return chosen.length && has && has.length && !chosen.some(function (x) { return has.indexOf(x) >= 0; }); };
    if (me && none(g, me.groups)) w.push("Web UI: this browser has none of these groups (it has " + me.groups.join(", ") + "): the unit will refuse the change.");
    if (me && none(ci, me.ciphers)) w.push("Web UI: this browser does not have this cipher (it has " + me.ciphers.join(", ") + "): the unit will refuse the change.");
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
    var lab = portLabel(n);
    return (lab === String(n) ? "port" + n : lab) + (name ? "-" + name : "") + "-" + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) +
      "-" + p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds()) + ".txt";
  }

  // mshipState is the Mothership tab's first line, from /api/mothership (con-uplink's
  // status): enrolled or not (or enrolled while con-uplink has not said so yet), and "via
  // Internet" while the unit's setting says it reaches mothership over the Internet.
  // The Opengear may keep the link down (held: why).
  function mshipState(d) {
    if (d.held) return "Enrolled, but the link to mothership is stopped (" + d.held + "). Leave the mothership and join it again, or restart the unit to try the link once more.";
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
  // is a field's value (the box's: true or false; mship-usb's, a question: "yes", "no" or ""). The values are trimmed; con-uplink
  // checks them.
  function mshipJoin(get) {
    var body = { address: get("mship-address").trim(), name: get("mship-name").trim(), code: get("mship-code").trim(),
      fingerprint: get("mship-fingerprint").trim(), internet: !!get("mship-internet") };
    if (!body.address || !body.name || !body.code || !body.fingerprint)
      return { error: "Mothership's address, this unit's name there, the join code and the CA's fingerprint are all needed (mothership shows them when the unit is added)." };
    var usb = get("mship-usb"); // "yes", "no", "" for no answer; undefined on a unit without USB
    if (usb === "") return { error: "Say whether this unit's USB consoles are to be shown on mothership: yes or no." };
    if (usb !== undefined) body.usb = usb === "yes";
    return { body: body };
  }

  // The unit's policy for mothership (design 5.1) on the Mothership tab: one select per key
  // (mship-pol-KEY), "" for a value left to the default.
  var mshipPolicyKeys = ["ports", "shell", "updates", "restore", "admin"];
  // Those said to be in force: mothership does nothing yet with the shell and a settings restore.
  var mshipPolicyWords = { ports: "ports", updates: "updates", admin: "administration" };

  // mshipPolicyForm gives the selects' values for the values set (a key missing: unset); updates
  // and admin have one control each with their switch (mshipBoth).
  function mshipPolicyForm(set) {
    var f = {};
    ["ports", "shell", "restore"].forEach(function (k) { f["mship-pol-" + k] = (set && set[k]) || ""; });
    return f;
  }

  // mshipPolicyRead makes the request from the selects: get(id) is a select's value. What has one
  // control with its switch is as d (the policy) has it, but where the control was changed (was,
  // now: {restart, take}).
  function mshipPolicyRead(get, d, was, now) {
    var p = {}, set = (d && d.set) || {};
    mshipPolicyKeys.forEach(function (k) { p[k] = k === "updates" || k === "admin" ? set[k] || "" : get("mship-pol-" + k) || ""; });
    if (now.take !== was.take) p.updates = now.take === "off" ? "off" : "on";
    if (now.restart !== was.restart) p.admin = now.restart ? "on" : "off";
    return p;
  }
  // mshipBoth is a control for what needs the policy and the switch for the mothership joined.
  function mshipBoth(policy, sw, what) {
    var why = policy === sw ? "" : policy ? "Off: the unit's policy allows it, but it is not turned on for the mothership joined." :
      "Off: it is turned on for the mothership joined, but the unit's policy does not allow it.";
    return { on: policy && sw, why: why && why + " " + (what === "updates" ? "Choosing once or on here" : "A tick here") + " sets both." };
  }

  // mshipPolicyNote says what is in force, from /api/mothership/policy: the defaults depend
  // on whether the unit reaches mothership over the Internet (internet); a damaged file is
  // said first, and so is a policy that is in force but could not be saved (the Opengear).
  function mshipPolicyNote(d, internet) {
    var e = (internet ? d.effective_internet : d.effective) || {};
    var text = (internet ? "In force (this unit reaches mothership over the Internet): " : "In force: ") +
      Object.keys(mshipPolicyWords).map(function (k) { return mshipPolicyWords[k] + " " + e[k]; }).join(", ") + ".";
    if (d.error) text = "The policy's file cannot be read (" + d.error + "): nothing is allowed until it is saved again. " + text;
    if (d.unsaved) text = "NOT SAVED: " + d.unsaved + ". " + text;
    return text;
  }

  // mshipUsers is what the Mothership tab says of the people from mothership who may log in on this
  // unit, one line each: d is /api/mothership/policy, m /api/mothership; when gives a time in words.
  function mshipUsers(d, m, when) {
    var u = d.users || {}, s = u.state || {}, l = s.list, out = [];
    if (s.damaged) out.push("The switch cannot be read (" + s.damaged + "): it is off. Turn it on again; mothership then has to accept this unit's new key.");
    if (!s.level || s.level === "off") return out;
    var ports = (d.effective || {}).ports, sys = d.systems_effective || "none";
    out.push("With the settings above, ordinary users get at most: ports: " + ports + (ports === "none" ? ", so they will see no port" : "") +
      "; defined systems: " + sys + ".");
    var on = ((m && m.links) || []).filter(function (x) { return x.connected; }).length > 0;
    if (l) {
      out.push(l.users + (l.users === 1 ? " user" : " users") + " from mothership " + l.from + (l.made ? ", list of " + when(l.made) : "") +
        (on ? ", mothership is reached." : ", mothership is not reached now."));
      if (l.server) out.push(l.server + " of them only through this unit's login server: they have neither a password nor a key that mothership may send.");
      if (l.own && l.own.length) out.push(l.own.length + " not used, because this unit has its own user of that name: " + l.own.join(", ") + ".");
      if (!l.stored) out.push("NOT STORED: the storage is full or cannot be written. After a restart of the unit the former list counts again.");
    } else if (s.unreadable) out.push("The stored list cannot be read (" + s.unreadable + "): nobody from mothership can log in until mothership sends it again.");
    else if (s.opening) out.push("The stored list is being opened.");
    else out.push("Waits: on mothership an administrator has to accept this unit's key, " + s.key + ". Nobody from mothership can log in until then.");
    if (s.other_ca) out.push("THE LIST IS NOT KEPT UP TO DATE: this unit has another mothership's certificate than the one its users come from. Turn the switch off and on again if this unit has joined another mothership.");
    out.push("This unit's key, to compare with the one on mothership: " + s.key + ". Its private half is stored " +
      (s.sealed ? "encrypted with this unit's master key." : "in clear: who has the storage card can read these users' password hashes, as those of this unit's own users."));
    return out;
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

  // screenSays is what the page takes from a screen's locked frame (webterm/screen, port.js):
  // fixed words and numbers within limits, else null. What draws in there may be a hostile
  // device's by now: no text of it is shown, and nothing else of the message is looked at.
  function screenSays(m) {
    if (!m || typeof m !== "object" || m.t !== "say") return null;
    if (["here", "ready", "failed", "power", "exit", "cipher", "redirected", "heavy", "notext", "stop"].indexOf(m.word) >= 0) return { word: m.word };
    var v = m.value;
    if (m.word === "over") return Number.isInteger(v) && v >= 0 && v <= 0xffffffff ? { word: "over", reason: v } : null;
    if (m.word !== "size" || !v || typeof v !== "object") return null;
    var side = function (n) { return Number.isInteger(n) && n >= 1 && n <= 16384; };
    return side(v.w) && side(v.h) ? { word: "size", w: v.w, h: v.h } : null;
  }
  // RDP_OVER is why a Windows ended a session, by its number (MS-RDPBCGR 2.2.5.1.1).
  var RDP_OVER = { 1: "An administrator of the server has disconnected you.", 2: "An administrator of the server has logged you off.",
    3: "The server ends sessions that are idle for so long.", 4: "The server's time limit for a session is reached.",
    5: "Somebody else has connected to this session with the same user.", 6: "The server has too little memory.", 7: "The server denied the connection.",
    9: "This user may not log in over Remote Desktop.", 10: "This server takes no saved password: it has to be typed.", 11: "You were disconnected from inside the session.",
    12: "You logged off.", 25: "The server is shutting down.", 26: "The server is restarting." };
  function rdpOver(n) {
    if (!n) return "The server ended the session.";
    if (Object.prototype.hasOwnProperty.call(RDP_OVER, n)) return RDP_OVER[n];
    if (n >= 0x100 && n <= 0x10a) return "The server has no licence for another Remote Desktop session (0x" + n.toString(16) + ").";
    return "The server ended the session (reason 0x" + n.toString(16) + ").";
  }
  // deviceSays is a device's own text, made fit to be shown (as text, never as HTML): 200
  // characters, printable, and never without saying whose words they are. "" if there is none.
  function deviceSays(text) {
    if (typeof text !== "string") return "";
    var t = Array.from(text.slice(0, 2000).replace(/[\p{C}\p{Z}]+/gu, " ").trim()), cut = t.length > 200;
    return t.length ? "The device says: " + t.slice(0, 200).join("") + (cut ? "…" : "") : "";
  }

  return { screenSays: screenSays, rdpOver: rdpOver, isScreen: isScreen, certEnds: certEnds, deviceSays: deviceSays, mshipState: mshipState, mshipLink: mshipLink, mshipDB: mshipDB, mshipTags: mshipTags, mshipJoin: mshipJoin, mshipPolicyForm: mshipPolicyForm, mshipPolicyRead: mshipPolicyRead, mshipBoth: mshipBoth, mshipPolicyNote: mshipPolicyNote, mshipUsers: mshipUsers,
    termThemes: termThemes, termTheme: termTheme, findLine: findLine, fontStep: fontStep, scrollbackName: scrollbackName, themeNext: themeNext,
    cryptoWarnings: cryptoWarnings, addAlerts: addAlerts, alertText: alertText, pasteLines: pasteLines, sessionText: sessionText, speedText: speedText, fkey: fkey, parseSend: parseSend, keyMenu: keyMenu, paneCount: paneCount, viewOf: viewOf, hostText: hostText, sizeText: sizeText, formatBytes: formatBytes, recoveryBanner: recoveryBanner, downloadable: downloadable, netForm: netForm, netRead: netRead, netBody: netBody, routesBody: routesBody, whereNext: whereNext, clock: clock, validUser: validUser, portsText: portsText, parsePorts: parsePorts, keysFromText: keysFromText,
    userBody: userBody, policyBody: policyBody, offboxLast: offboxLast, updateState: updateState, updateFrom: updateFrom, updateImage: updateImage, fwState: fwState, fwDrive: fwDrive, fwDoubt: fwDoubt, fwReady: fwReady, fwNote: fwNote, fwFile: fwFile, fwConfirm: fwConfirm, powerConfirm: powerConfirm, powerNote: powerNote, expiryText: expiryText, systemsBody: systemsBody, systemForm: systemForm, systemBody: systemBody, secretBody: secretBody, shownOf: shownOf, screenMark: screenMark, SCREEN_WAYS: SCREEN_WAYS, screenWay: screenWay, screenUser: screenUser, screenCert: screenCert, screenStrength: screenStrength, screenChange: screenChange, wayName: wayName, KEY_TYPES: KEY_TYPES, keyBody: keyBody, keyTypeText: keyTypeText, keyChoices: keyChoices, usedByText: usedByText, runningFor: runningFor, publicForms: publicForms, ssh2Header: ssh2Header, systemsText: systemsText, givenText: givenText, called: called, usbID: usbID, usbHow: usbHow, usbWarn: usbWarn, usbState: usbState, usbChoices: usbChoices, usbForgettable: usbForgettable, portLabel: portLabel, mark: mark, refusedNote: refusedNote, ago: ago, who: who, tileTitle: tileTitle, lineOf: lineOf, byTelnet: byTelnet, hasBreak: hasBreak, hasDTR: hasDTR, protocolOf: protocolOf, defaultPort: defaultPort, systemErrorTab: systemErrorTab, legacyText: legacyText, systemPresentation: systemPresentation, systemState: systemState, connState: connState, connButton: connButton, tagNames: tagNames, tagPick: tagPick, tagsKey: tagsKey, tagIndex: tagIndex, tagsOf: tagsOf, active: active, placePanes: placePanes, proxied: proxied, openAt: openAt, noteOpening: noteOpening, takeOpening: takeOpening, openText: openText, openNote: openNote, certLines: certLines, certNow: certNow,
    statusParts: statusParts, shutdownText: shutdownText, statusEvery: statusEvery, whenUTC: whenUTC, startText: startText, startHolds: startHolds, panelBanner: panelBanner, panelBannerLost: panelBannerLost, panelBody: panelBody, rightsBody: rightsBody, aaaTestText: aaaTestText, aaaWarnText: aaaWarnText, snmpEvents: snmpEvents, snmpBody: snmpBody, snmpKeysText: snmpKeysText, snmpStateText: snmpStateText, noPortsText: noPortsText, noStorageText: noStorageText, ldapPresets: ldapPresets, ldapBody: ldapBody, ldapSteps: ldapSteps, ldapStateText: ldapStateText, ldapUserText: ldapUserText, joinedLines: joinedLines,
    upsAlerts: upsAlerts, upsBody: upsBody, upsWarnings: upsWarnings, upsAfter: upsAfter, upsDown: upsDown, upsState: upsState, upsTested: upsTested,
    snapshotNames: snapshotNames, snapshotText: snapshotText, snapshotNone: snapshotNone, snapshotReach: snapshotReach, snapshotState: snapshotState, snapshotBody: snapshotBody,
    compactLabel: compactLabel, stripMode: stripMode, termFiles: termFiles,
    fitPanes: fitPanes, validName: validName, formFromPort: formFromPort, configFromForm: configFromForm };
})();
if (typeof module === "object") module.exports = SLC;
