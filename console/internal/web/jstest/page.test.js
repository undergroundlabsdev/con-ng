// SPDX-License-Identifier: GPL-2.0-only
// The console page's own scripts run in a stand-in browser built from the real template:
// with data-offers="" (an administrator) nothing may throw and no request may go to a route
// the unit does not offer; without data-offers the page asks as it always did.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("vm");

const { read, ghost, makeNode, parse, run, rowsFit, noFingerprintsAndTitles } = require("./page-stand-in.js");

const gone = /^\/api\/(network|devices|aaa|mothership|crypto|settings|recovery|panel)/;

test("page: data-offers empty, an administrator: nothing throws and no unoffered route is asked", async () => {
  const r = await run("");
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.requests.filter(function (u) { return gone.test(u); }), []);
  assert.ok(r.requests.indexOf("/api/ports") >= 0 && r.requests.indexOf("/api/status") >= 0, "the page still polls what it has: " + r.requests);
  ["network", "crypto", "backup", "aaa-form", "suggest", "alerts"].forEach(function (id) {
    assert.equal(r.doc.getElementById(id), null, id + " should be gone");
  });
});

test("page: settings and users open without a removed pane", async () => {
  const r = await run("");
  r.requests.length = 0;
  const click = function (id) { (r.doc.getElementById(id).listeners.click || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: {} }); }); };
  click("settings-open");
  click("users-open");
  for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); });
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.requests.filter(function (u) { return gone.test(u); }), []);
});

test("page: data-offers absent: the page asks for everything as always", async () => {
  const r = await run(null);
  assert.deepEqual(r.errors, []);
  assert.ok(r.requests.indexOf("/api/network") >= 0, "network poll: " + r.requests);
  assert.ok(r.requests.indexOf("/api/devices") >= 0, "devices: " + r.requests);
  assert.ok(r.doc.getElementById("network"), "network pane stays");
});

test("page: only network offered: the network is asked, the mothership is not", async () => {
  const r = await run("network");
  assert.deepEqual(r.errors, []);
  assert.ok(r.requests.indexOf("/api/network") >= 0);
  assert.deepEqual(r.requests.filter(function (u) { return /^\/api\/(mothership|aaa|crypto|devices)/.test(u); }), []);
  assert.equal(r.doc.getElementById("mship-state"), null);
});

// A port as GET /api/ports gives it (portops.Port), an administrator managing it; alert texts
// set (by the API or a restored backup) though the unit does not offer them.
const port1 = { n: 1, name: "rtr-a", label: "rtr-a", off: false, state: "idle",
  settings: { baud: 115200, data_bits: 8, parity: "N", stop_bits: 1, rtscts: false }, line: "115200 8N1",
  cts: false, dsr: false, attached: [], bytes_in: 0, bytes_out: 0, idle_s: -1, ssh_off: false, ssh_port: 3001,
  log_off: false, alerts: ["%SYS-2-", "Traceback:"], idle_min: 0, access: "manage", device: "",
  alert: { count: 0, last: "", at: "0001-01-01T00:00:00Z" } };

test("page: data-offers empty with a port: its tile, its terminal, its settings opened and saved", async () => {
  const r = await run("", [port1]);
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  assert.deepEqual(r.errors, []);
  // the tile is drawn
  const tile = r.doc.querySelector("#strip .tile");
  assert.ok(tile, "a tile for port 1");
  assert.equal(r.doc.querySelectorAll("#strip .tile").length, 1);
  assert.equal(tile.querySelector(".label").textContent, "rtr-a");
  assert.notEqual(tile.querySelector(".mark").textContent, "");
  assert.equal(tile.querySelector(".alert").hidden, true, "no alert waiting");
  // its terminal opened: the speed finder is hidden (not offered)
  fire(tile.querySelector(".open"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const speed = r.doc.querySelectorAll("#panes .pbtns button").filter(function (b) { return b.textContent === "Speed?"; })[0];
  assert.ok(speed, "the pane's speed button");
  assert.equal(speed.hidden, true, "findspeed is not offered");
  // its settings: the device type and the alert texts are not on the page
  assert.equal(r.doc.getElementById("settings").elements.namedItem("device"), null);
  assert.equal(r.doc.querySelector("#settings .listedit"), null);
  fire(tile.querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.equal(r.doc.getElementById("panel").hidden, false, "the panel is open");
  assert.equal(r.doc.getElementById("panel-save").hidden, false, "an administrator may save");
  const form = r.doc.getElementById("settings");
  assert.equal(form.elements.namedItem("name").value, "rtr-a");
  assert.equal(form.elements.namedItem("alerts").value, "%SYS-2-, Traceback:");
  // saved as it was: device "", the alert texts unchanged
  r.calls.length = 0;
  fire(form, "submit");
  await ticks();
  assert.deepEqual(r.errors, []);
  const puts = r.calls.filter(function (c) { return c.method === "PUT"; });
  assert.equal(puts.length, 1, "one PUT: " + JSON.stringify(r.calls));
  assert.equal(puts[0].url, "/api/ports/1");
  assert.deepEqual(JSON.parse(puts[0].body), { name: "rtr-a", off: false,
    line: { baud: 115200, data_bits: 8, parity: "N", stop_bits: 1, rtscts: false }, ssh_off: false, ssh_port: 0,
    log_off: false, alerts: ["%SYS-2-", "Traceback:"], idle_min: 0, device: "" });
  assert.equal(r.doc.getElementById("panel").hidden, true, "the panel closes after the save");
  assert.deepEqual(r.calls.filter(function (c) { return gone.test(c.url); }), []);
});

// The Opengear (plan 3's ruling R7): its offers, GET /api/network as con-consoled gives it
// after a change was undone with no good settings (wanted: the Opengear's defaults), and the
// crypto panel's wording with none of its sentences one make's alone.
const ogDefaults = { hostname: "con-ng", eth0: { mode: "both", address: "192.168.0.1/24" },
  eth1: { mode: "static", address: "192.168.250.1/24", dhcp_server: { from: "192.168.250.100", to: "192.168.250.199" } } };

test("page: the Opengear's offers: Settings opens the Network tab with the unit's defaults, Crypto has its wording", async () => {
  const r = await run("accept-ra crypto dhcp-server net-both network", null, {
    "/api/network": { addresses: { eth0: [], eth1: [] }, good: null, trial: null, undone: true, wanted: ogDefaults },
  });
  assert.deepEqual(r.errors, []);
  const click = function (id) { (r.doc.getElementById(id).listeners.click || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: {} }); }); };
  r.requests.length = 0;
  click("settings-open");
  for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); });
  assert.deepEqual(r.errors, []);
  assert.ok(r.requests.indexOf("/api/network") >= 0, "the network is asked: " + r.requests);
  assert.deepEqual(r.requests.filter(function (u) { return /^\/api\/(mothership|aaa|settings|devices)/.test(u); }), []);
  const form = r.doc.getElementById("net-form");
  assert.equal(form.elements.namedItem("hostname").value, "con-ng");
  assert.equal(form.elements.namedItem("eth0_mode").value, "both");
  assert.equal(form.elements.namedItem("eth0_address").value, "192.168.0.1/24");
  assert.equal(form.elements.namedItem("eth1_mode").value, "static");
  assert.equal(form.elements.namedItem("eth1_dhcp_from").value, "192.168.250.100");
  assert.equal(form.elements.namedItem("eth0_accept_ra").checked, true, "eth0 takes router advertisements unless set");
  assert.equal(form.elements.namedItem("eth1_accept_ra").checked, false, "eth1 does not unless set");
  assert.equal(r.doc.getElementById("backup"), null, "no backup yet");
  const crypto = r.doc.getElementById("crypto");
  assert.ok(crypto, "the crypto pane is there");
  const needs = crypto.all().map(function (n) { return n.dataset && n.dataset.needs; }).filter(Boolean);
  assert.deepEqual(needs, []);
});

test("page: the DHCP server's fields: on both sockets, or on eth1 alone where the unit says so", async () => {
  const slc = await run("dhcp-server dhcp-server-eth1 network");
  assert.deepEqual(slc.errors, []);
  assert.equal(slc.doc.querySelectorAll('.dhcpsrv[data-for="eth0"]').length, 0);
  assert.equal(slc.doc.querySelectorAll('.dhcpsrv[data-for="eth1"]').length, 1);
  const og = await run("dhcp-server net-both network");
  assert.equal(og.doc.querySelectorAll('.dhcpsrv[data-for="eth0"]').length, 1);
});

// The web UI's ciphers: a checkbox each beside the TLS groups, the same on both makes; what is
// saved holds the ones left on.
test("page: the web UI's ciphers: AES-128 is turned off by its checkbox", async () => {
  const all = { tls_groups: ["X25519MLKEM768", "P-384"], tls_ciphers: ["AES-256-GCM", "AES-128-GCM"],
    ssh_kex: ["curve25519-sha256"], ssh_ciphers: ["aes256-ctr"], ssh_macs: ["hmac-sha2-256-etm@openssh.com"] };
  const catalog = {};
  Object.keys(all).forEach(function (k) { catalog[k] = all[k].map(function (n) { return { name: n, pq: false, note: "", default: true }; }); });
  for (const [offers, me, shown] of [
    ["con-crypto crypto fips network", { version: "TLS 1.3", group: "X25519MLKEM768", cipher: "AES-256-GCM", groups: ["X25519MLKEM768"], ciphers: ["AES-256-GCM"] }, "TLS 1.3, X25519MLKEM768, AES-256-GCM"],
    ["crypto network", { version: "", group: "", cipher: "", groups: [], ciphers: [] }, "not known to this unit's web server"]]) {
    const r = await run(offers, null, { "/api/network": { addresses: { eth0: [], eth1: [] }, good: null, trial: null, undone: true, wanted: ogDefaults },
      "/api/crypto": { catalog, config: Object.assign({ tls12: false }, all), pq_only: false, this: me, not_in_force: me.version ? "" : "lighttpd refused it" } });
    const click = function (id) { (r.doc.getElementById(id).listeners.click || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: {} }); }); };
    click("settings-open");
    r.doc.querySelectorAll("#setup [data-tab=crypto]").forEach(function (b) { (b.listeners.click || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: b }); }); });
    for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); });
    assert.deepEqual(r.errors, []);
    assert.equal(r.doc.getElementById("crypto-this").textContent, shown);
    const err = r.doc.getElementById("crypto-error"); // the unit's word of a choice its servers do not have
    assert.equal(err.hidden, !!me.version);
    if (!me.version) assert.match(err.textContent, /^The saved choice is not in force: lighttpd refused it$/);
    const boxes = r.doc.querySelectorAll("#crypto-tls_ciphers input");
    assert.deepEqual(boxes.map(function (b) { return [b.value, b.checked]; }), [["AES-256-GCM", true], ["AES-128-GCM", true]]);
    assert.equal(boxes[0].parent.parent.parent.dataset.pane, "tls", "beside the TLS groups");
    boxes[1].checked = false;
    r.calls.length = 0;
    click("crypto-save");
    for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); });
    const put = r.calls.filter(function (c) { return c.method === "PUT"; });
    assert.equal(put.length, 1);
    assert.deepEqual(JSON.parse(put[0].body), Object.assign({ tls12: false }, all, { tls_ciphers: ["AES-256-GCM"] }));
    // The defaults: both again.
    boxes[1].checked = false;
    click("crypto-default");
    assert.deepEqual(boxes.map(function (b) { return b.checked; }), [true, true]);
  }
});

// A defined system (kind "system", 101-116) beside a serial port: its pane has no Speed?
// and its Keys menu no break; its header shows its host; its settings panel has no line
// settings. The serial port keeps all of them.
test("page: system-tile-no-break-speed", async () => {
  const serial = Object.assign({}, port1, { kind: "serial" });
  const sys = Object.assign({}, port1, { n: 101, kind: "system", host: "core-sw.example", name: "core-sw", label: "core-sw",
    ssh_off: true, ssh_port: 0, alerts: [] });
  const r = await run("findspeed", [serial, sys]);
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  assert.deepEqual(r.errors, []);
  const tiles = r.doc.querySelectorAll("#strip .tile");
  assert.equal(tiles.length, 2);
  assert.equal(tiles[1].querySelector(".label").textContent, "core-sw");
  // The labels (E-23): a serial port's number, a system's NET-A.
  assert.equal(tiles[0].querySelector(".num").textContent, "1");
  assert.equal(tiles[1].querySelector(".num").textContent, "NET-A");
  assert.equal(tiles[0].querySelector(".gear").title, "Settings of port 1");
  assert.equal(tiles[1].querySelector(".gear").title, "Settings of NET-A");
  assert.match(tiles[1].querySelector(".open").title, /^NET-A · core-sw\n/);
  tiles.forEach(function (t) { fire(t.querySelector(".open"), "click"); });
  await ticks();
  assert.deepEqual(r.errors, []);
  const panes = r.doc.querySelectorAll("#panes .pane");
  assert.equal(panes.length, 2);
  assert.equal(panes[1].querySelector(".plabel").textContent, "NET-A · core-sw");
  assert.equal(r.doc.querySelectorAll("#tabs .tab")[1].querySelector(".tlabel").textContent, "NET-A core-sw");
  const speedOf = function (pane) { return pane.querySelectorAll(".pbtns button").filter(function (b) { return b.textContent === "Speed?"; })[0]; };
  assert.equal(speedOf(panes[0]).hidden, false, "the serial port's Speed?");
  assert.equal(speedOf(panes[1]).hidden, true, "the system's Speed?");
  assert.equal(panes[0].querySelector(".pline").textContent, "115200 8N1");
  assert.equal(panes[1].querySelector(".pline").textContent, "core-sw.example");
  assert.equal(r.keys.length, 2);
  assert.equal(typeof r.keys[0].brk, "function", "the serial port's Keys menu has a break");
  assert.equal(r.keys[1].brk, null, "the system's Keys menu has no break");
  // The settings panel is the serial port's; a system's ⚙ opens Settings › Systems (its
  // own test: systems-tab).
  const form = r.doc.getElementById("settings");
  const line = function () { return [form.elements.namedItem("baud").closest(".row"), form.elements.namedItem("flow").closest("label")]; };
  assert.ok(line()[0] && line()[1] && line()[0] !== line()[1]);
  fire(tiles[1].querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.equal(r.doc.getElementById("panel").hidden, true, "a system's ⚙ opened the serial port's panel");
  fire(tiles[0].querySelector(".gear"), "click");
  await ticks();
  line().forEach(function (x) { assert.equal(x.hidden, false, "a line setting hidden for the serial port"); });
  assert.deepEqual(r.errors, []);
});

// The users form: the unit's defined systems (from GET /api/ports, kind "system"), each with
// its level by name; the grants go with the request as "systems". Without systems (the
// Opengear, or no system defined) the form has none and the request has no "systems".
test("page: users-form-system-grants", async () => {
  const serial = Object.assign({}, port1, { kind: "serial" });
  const sys = function (n, name) { return Object.assign({}, port1, { n: n, kind: "system", host: name + ".example", name: name, label: name, ssh_off: true, ssh_port: 0, alerts: [] }); };
  const vic = { name: "vic", role: "user", ports: null, watch: [], manage: [], keys: [], must_change: false, systems: { "103": "watch" } };
  const r = await run("", [serial, sys(101, "core-sw"), sys(103, "old-rtr")], { "/api/users": [vic] });
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  fire(r.doc.getElementById("users-open"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const row = r.doc.querySelectorAll("#users-list tr")[0];
  assert.ok(row.textContent.indexOf("all · systems NET-C old-rtr watch") >= 0, "the list: " + row.textContent);
  fire(row.querySelector("button"), "click");
  await ticks();
  const box = r.doc.getElementById("user-systems");
  assert.ok(box, "the systems in the form");
  assert.equal(box.hidden, false);
  const sels = box.querySelectorAll("select");
  assert.equal(sels.length, 2);
  assert.deepEqual(box.querySelectorAll("label").map(function (l) { return l.textContent.split(/none/)[0].trim(); }), ["NET-A · core-sw", "NET-C · old-rtr"]);
  assert.equal(sels[0].value, "");
  assert.equal(sels[1].value, "watch");
  sels[0].value = "use";
  r.calls.length = 0;
  fire(r.doc.getElementById("user-form"), "submit");
  await ticks();
  assert.deepEqual(r.errors, []);
  const put = r.calls.filter(function (c) { return c.method === "PUT"; })[0];
  assert.ok(put, "a PUT: " + JSON.stringify(r.calls));
  assert.equal(put.url, "/api/users/vic");
  assert.deepEqual(JSON.parse(put.body).systems, { "101": "use", "103": "watch" });
  // An administrator has every system: the levels are not asked, none are sent.
  fire(r.doc.getElementById("user-add"), "click");
  const form = r.doc.getElementById("user-form");
  form.elements.namedItem("role").value = "admin";
  fire(form.elements.namedItem("role"), "change");
  assert.equal(box.disabled, true, "the systems' levels for an administrator");
});

// A user of a name that mothership has too: the question before removing says who counts then.
test("page: removing a user that mothership has too", async () => {
  const who = function (name, more) { return Object.assign({ name: name, role: "user", ports: null, watch: [], manage: [], keys: [], must_change: false, systems: {} }, more); };
  const note = "mothership central also has a user vic with a right on this unit; it will count from then on";
  const r = await run("", [Object.assign({}, port1, { kind: "serial" })], { "/api/users": [who("vic", { also_pushed: note }), who("wim")] });
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  const asked = [];
  r.ctx.confirm = function (t) { asked.push(t); return false; };
  fire(r.doc.getElementById("users-open"), "click");
  await ticks();
  for (let i = 0; i < 2; i++) {
    fire(r.doc.querySelectorAll("#users-list tr")[i].querySelector("button"), "click");
    fire(r.doc.getElementById("user-delete"), "click");
    await ticks();
  }
  assert.deepEqual(asked, ["Remove the user vic? Their sessions end now.\n\nNote: " + note + ".", "Remove the user wim? Their sessions end now."]);
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "DELETE"; }), []);
  assert.deepEqual(r.errors, []);
});

test("page: users form without systems sends no systems", async () => {
  const vic = { name: "vic", role: "user", ports: [1], watch: [], manage: [], keys: [], must_change: false };
  const r = await run("", [Object.assign({}, port1, { kind: "serial" })], { "/api/users": [vic] });
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  fire(r.doc.getElementById("users-open"), "click");
  await ticks();
  const row = r.doc.querySelectorAll("#users-list tr")[0];
  assert.equal(row.textContent.indexOf("systems"), -1, row.textContent);
  fire(row.querySelector("button"), "click");
  await ticks();
  const box = r.doc.getElementById("user-systems");
  assert.ok(!box || box.hidden, "no systems to grant");
  r.calls.length = 0;
  fire(r.doc.getElementById("user-form"), "submit");
  await ticks();
  assert.deepEqual(r.errors, []);
  const put = r.calls.filter(function (c) { return c.method === "PUT"; })[0];
  assert.ok(put, "a PUT: " + JSON.stringify(r.calls));
  assert.deepEqual(JSON.parse(put.body), { role: "user", ports: [1], watch: [], manage: [], keys: [] });
});

// systems-tab: Settings › Systems lists the defined systems, defines one, changes one (from its
// tile's ⚙), sends its credentials only when given, fetches and accepts its host key; a
// unit that does not offer systems has no tab and is never asked.
test("page: systems-tab", async () => {
  const sysPort = Object.assign({}, port1, { n: 101, kind: "system", host: "sw.example", name: "core-sw", label: "core-sw", ssh_off: true, ssh_port: 3101, alerts: [] });
  const view = { n: 101, name: "core-sw", host: "sw.example", tcp_port: 22, username: "netops", ssh_off: true, log_off: false,
    idle_min: 0, algorithms: { kex: ["diffie-hellman-group1-sha1"] }, password_set: true, key_set: false, needs_credentials: false,
    host_key_fingerprint: "" };
  const catalogue = [{ name: "curve25519-sha256", list: "kex", mark: "default" }, { name: "diffie-hellman-group1-sha1", list: "kex", mark: "legacy (insecure)" },
    { name: "diffie-hellman-group-exchange-sha256", list: "kex", mark: "legacy (insecure)", hint: "it may use a 1024-bit group" },
    { name: "aes256-ctr", list: "ciphers", mark: "default" }, { name: "3des-cbc", list: "ciphers", mark: "legacy (insecure)" },
    { name: "hmac-md5", list: "macs", mark: "legacy (insecure)" }, { name: "ssh-rsa", list: "hostkeys", mark: "legacy (insecure)" }];
  const r = await run("systems", [Object.assign({}, port1, { kind: "serial" }), sysPort], {
    "/api/systems": [view], "/api/systems/catalogue": catalogue,
  });
  const algoText = function () { return r.doc.getElementById("sys-algo-list").querySelectorAll("label").map(function (l) { return l.textContent; }); };
  const ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  assert.deepEqual(r.errors, []);
  assert.equal(r.requests.filter(function (u) { return u.indexOf("/api/systems") === 0; }).length, 0, "asked before the tab was opened");
  // The tile's ⚙: Settings › Systems at that system.
  fire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.equal(r.doc.getElementById("setup").hidden, false, "Settings is open");
  assert.equal(r.doc.getElementById("systems").hidden, false, "on the Systems tab");
  assert.equal(r.doc.getElementById("panel").hidden, true);
  const rows = r.doc.querySelectorAll("#sys-list tr");
  assert.equal(rows.length, 1);
  // E-31: Port, Name (the host in its tooltip), Protocol, Opens as, State (the login and
  // the host key in its tooltip).
  const tds = rows[0].querySelectorAll("td");
  assert.deepEqual(tds.slice(0, 5).map(function (td) { return td.textContent; }), ["NET-A", "core-sw", "SSH", "HTML5", "host key not accepted"]);
  assert.equal(tds[4].title, "Login: netops, password. Host key: none accepted");
  assert.equal(tds[1].title, "core-sw (sw.example)");
  assert.ok(/<th>Port<\/th><th>Name<\/th><th>Protocol<\/th><th>Opens as<\/th><th>State<\/th><th><\/th>/.test(read("web/templates/console.html")), "the systems' columns");
  noFingerprintsAndTitles(r.doc);
  rowsFit(r.doc);
  assert.equal(rows[0].querySelectorAll("td")[0].textContent, "NET-A", "the Port column");
  assert.equal(r.doc.getElementById("sys-title").textContent, "Change system NET-A");
  // What a system's alert texts do, as it is (M3): recorded, no mark on the tile.
  assert.ok(read("web/templates/console.html").indexOf("Such a line is recorded in the activity record and the unit's log, and reaches whatever the unit forwards those to. It puts no mark on the tile.") >= 0, "the alert texts' hint");
  // A choice's hint is said beside its mark (M7).
  assert.ok(algoText().some(function (t) { return t.indexOf("diffie-hellman-group-exchange-sha256") >= 0 && t.indexOf("legacy (insecure) it may use a 1024-bit group") >= 0; }),
    algoText().join(" | "));
  const form = r.doc.getElementById("sys-form");
  const f = function (n) { return form.elements.namedItem(n); };
  assert.equal(form.hidden, false, "the form is open at the system");
  assert.equal(f("sys_name").value, "core-sw");
  assert.equal(f("sys_host").value, "sw.example");
  assert.equal(f("sys_password").value, "", "a saved password is never put back in the form");
  assert.ok(r.doc.getElementById("sys-pw-state").textContent.indexOf("saved") >= 0);
  const boxes = r.doc.querySelectorAll("#sys-algo-list input");
  assert.equal(boxes.length, catalogue.length);
  const ticked = boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.value; });
  assert.deepEqual(ticked, ["diffie-hellman-group1-sha1"]);
  assert.ok(r.doc.getElementById("sys-algo-list").textContent.indexOf("legacy (insecure)") >= 0);
  // Changed, with 3des-cbc ticked and no credentials typed: one PUT, no secret.
  boxes.filter(function (b) { return b.value === "3des-cbc"; })[0].checked = true;
  f("sys_host").value = "sw2.example";
  r.calls.length = 0;
  fire(form, "submit");
  await ticks();
  assert.deepEqual(r.errors, []);
  const puts = r.calls.filter(function (c) { return c.method === "PUT"; });
  assert.deepEqual(puts.map(function (c) { return c.url; }), ["/api/systems/101"], JSON.stringify(r.calls));
  assert.deepEqual(JSON.parse(puts[0].body), { name: "core-sw", host: "sw2.example", tcp_port: 22, username: "netops", ssh_off: true,
    ssh_port: 0, log_off: false, idle_min: 0, alerts: [],
    algorithms: { kex: ["diffie-hellman-group1-sha1"], ciphers: ["3des-cbc"], macs: [], hostkeys: [] }, key: "" });
  // A new one, with a password: POST, then the secret.
  fire(r.doc.getElementById("sys-add"), "click");
  await ticks();
  assert.equal(form.hidden, false);
  assert.equal(f("sys_name").value, "");
  assert.equal(f("sys_ssh_port").value, "", "no port on this unit for a new system");
  const nums = f("sys_n").querySelectorAll("option").map(function (o) { return o.value; });
  assert.equal(nums.indexOf("101"), -1, "101 is taken");
  assert.equal(nums[0], "102");
  const words = f("sys_n").querySelectorAll("option").map(function (o) { return o.textContent; });
  assert.equal(words.join(" "), "NET-B NET-C NET-D NET-E NET-F NET-G NET-H NET-I NET-J NET-K NET-L NET-M NET-N NET-O NET-P");
  assert.equal(r.doc.getElementById("sys-title").textContent, "Add system");
  f("sys_n").value = "102";
  f("sys_name").value = "edge"; f("sys_host").value = "192.0.2.7"; f("sys_user").value = "admin"; f("sys_password").value = "secret pw";
  r.calls.length = 0;
  fire(form, "submit");
  await ticks();
  assert.deepEqual(r.errors, []);
  const sent = r.calls.filter(function (c) { return c.method !== "GET"; });
  assert.deepEqual(sent.map(function (c) { return c.method + " " + c.url; }), ["POST /api/systems", "PUT /api/systems/102/secret"]);
  assert.equal(JSON.parse(sent[0].body).n, 102);
  assert.equal(JSON.parse(sent[0].body).password, undefined, "the password goes only to the secret route");
  assert.deepEqual(JSON.parse(sent[1].body), { password: "secret pw", for: { protocol: "ssh", host: "192.0.2.7", tcp_port: 22, user: "admin",
    domain: "", sec: "", tls: "", pin: "" } }, "and only for what the form shows");
  // Saved: the password typed is not left in the (hidden) form.
  assert.equal(form.hidden, true);
  assert.equal(f("sys_password").value, "", "the password stays in the form after Save");
  // Cancelled: nor then.
  fire(r.doc.getElementById("sys-add"), "click");
  await ticks();
  f("sys_password").value = "typed";
  fire(r.doc.getElementById("sys-cancel"), "click");
  await ticks();
  assert.equal(form.hidden, true);
  assert.equal(f("sys_password").value, "", "the password stays in the form after Cancel");
  // The host key: First connection on the saved definition, then the key accepted and the
  // login tested (the whole flow has its own test: first-connection).
  fire(r.doc.querySelectorAll("#sys-list tr")[0].querySelector("button"), "click");
  await ticks();
  assert.equal(r.doc.getElementById("sys-connect").textContent, "First connection");
  assert.equal(r.doc.getElementById("sys-fetch"), null, "no Fetch host key button");
});

// system-keys: the Keys table above the systems (name, type, fingerprint, used by; Show
// public key with Copy; Remove); Add key, made (the page asks again until it is done, then
// shows its public key) or pasted (the pasted key not left in the form); a system's "Key
// for logging in", a key without its private half marked and not chosen.
test("page: system-keys", async () => {
  const sysPort = Object.assign({}, port1, { n: 101, kind: "system", host: "sw.example", name: "core-sw", label: "core-sw", ssh_off: true, alerts: [] });
  const view = { n: 101, name: "core-sw", host: "sw.example", tcp_port: 22, username: "netops", ssh_off: true, log_off: false,
    idle_min: 0, algorithms: {}, password_set: false, key: "LAB", key_missing: false, needs_credentials: false, host_key_fingerprint: "" };
  const lab = { name: "lab", type: "ecdsa-p384", public: "ecdsa-sha2-nistp384 AAAAE2VjZHNh lab", fingerprint: "SHA256:labfp", made: "2026-12-14T10:00:00Z",
    by: "admin", private: true, used_by: [101] };
  const old = { name: "old", type: "imported", public: "ssh-rsa AAAAB3Nz old", fingerprint: "SHA256:oldfp", made: "2026-12-01T10:00:00Z",
    by: "admin", private: false, used_by: [] };
  const answers = { "/api/systems": [view], "/api/systems/catalogue": [], "/api/system-keys": { keys: [lab, old], job: null } };
  const r = await run("systems", [Object.assign({}, port1, { kind: "serial" }), sysPort], answers);
  const ticks = async function () { for (let i = 0; i < 12; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  fire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  // The table.
  let rows = r.doc.querySelectorAll("#key-list tr");
  assert.equal(rows.length, 2);
  const cells = function (row) { return row.querySelectorAll("td").map(function (td) { return td.textContent; }); };
  // E-31: Name (its fingerprint in the name's tooltip), Type, Used by, and the actions.
  assert.deepEqual(cells(rows[0]).slice(0, 3), ["lab", "ECDSA P-384", "NET-A"]);
  assert.equal(rows[0].querySelectorAll("td")[0].title, "lab: SHA256:labfp");
  assert.ok(/<th>Name<\/th><th>Type<\/th><th>Used by<\/th><th><\/th><\/tr><\/thead><tbody id="key-list">/.test(read("web/templates/console.html")), "the keys' columns");
  noFingerprintsAndTitles(r.doc);
  rowsFit(r.doc);
  assert.ok(cells(rows[1])[0] === "old" && cells(rows[1])[1].indexOf("private half missing") >= 0, cells(rows[1]).join("|"));
  assert.ok(cells(rows[1])[1].indexOf("pasted (ssh-rsa)") === 0, cells(rows[1])[1]);
  // The system names its key.
  assert.match(r.doc.querySelectorAll("#sys-list tr")[0].querySelectorAll("td")[4].title, /key lab/i);
  // Show public key: the line, read-only, with Copy.
  const showBtn = rows[0].querySelectorAll("button").filter(function (b) { return b.textContent === "Show public key"; })[0];
  assert.ok(showBtn, "no Show public key");
  fire(showBtn, "click");
  assert.equal(r.doc.getElementById("key-public").hidden, false);
  assert.equal(r.doc.getElementById("key-public-line").value, lab.public);
  assert.equal(r.doc.getElementById("key-public-name").textContent, "lab");
  assert.equal(r.doc.getElementById("key-public-line").attrs.readonly, "", "the public key's box is not read-only");
  // Three Copy buttons (E-30, E-31): the one line, the wrapped lines, the SSH2 block; and
  // the hint, without a vendor's name.
  const tmpl = read("web/templates/console.html");
  for (const [id, words] of [["key-copy-one", "Copy (one line)"], ["key-copy-wrapped", "Copy (wrapped lines)"], ["key-copy-ssh2", "Copy (SSH2 block)"]]) {
    assert.ok(r.doc.getElementById(id) && tmpl.indexOf('id="' + id + '">' + words + "</button>") >= 0, "no " + words);
  }
  assert.ok(tmpl.indexOf("An old device may cut off a long pasted line: use the wrapped lines.") >= 0, "no hint");
  assert.ok(!/wrap="off"/.test(tmpl), "a box that does not wrap");
  // With a clipboard: each form copied, the button says Copied for two seconds.
  const copied = [];
  r.ctx.navigator.clipboard = { writeText: async function (t) { copied.push(t); } };
  const forms = r.ctx.SLC.publicForms(lab.public, "lab");
  r.timers.length = 0;
  for (const [id, text] of [["key-copy-one", forms.oneLine], ["key-copy-wrapped", forms.wrapped], ["key-copy-ssh2", forms.ssh2]]) {
    fire(r.doc.getElementById(id), "click");
    await ticks();
    assert.equal(copied[copied.length - 1], text, id);
    assert.equal(r.doc.getElementById(id).textContent, "Copied", id);
  }
  const back = r.timers.filter(function (x) { return x.ms === 2000; });
  assert.equal(back.length, 3, "the label does not come back after two seconds");
  back[0].f();
  assert.equal(r.doc.getElementById("key-copy-one").textContent, "Copy (one line)");
  assert.equal(r.doc.getElementById("key-public-line").value, lab.public, "the box shows the one line");
  // Without a clipboard: the text selected and copied (execCommand); with neither, the
  // form left in the box and the button says to copy it by hand.
  delete r.ctx.navigator.clipboard;
  let execs = 0;
  r.doc.execCommand = function (c) { execs++; return c === "copy"; };
  fire(r.doc.getElementById("key-copy-wrapped"), "click");
  await ticks();
  assert.equal(execs, 1);
  assert.equal(r.doc.getElementById("key-copy-wrapped").textContent, "Copied");
  assert.equal(r.doc.getElementById("key-public-line").value, lab.public);
  r.doc.execCommand = function () { return false; };
  fire(r.doc.getElementById("key-copy-ssh2"), "click");
  await ticks();
  assert.equal(r.doc.getElementById("key-copy-ssh2").textContent, "Select the text and copy it by hand");
  assert.equal(r.doc.getElementById("key-public-line").value, forms.ssh2, "the form to copy by hand is not in the box");
  assert.ok(rows[0].querySelectorAll("button").some(function (b) { return b.textContent === "Remove"; }));
  // The system's form: the key pull-down.
  const form = r.doc.getElementById("sys-form");
  const f = function (n) { return form.elements.namedItem(n); };
  const opts = f("sys_key").querySelectorAll("option");
  assert.deepEqual(opts.map(function (o) { return o.textContent; }), ["none", "lab", "old (its private half is not on this unit)"]);
  assert.deepEqual(opts.map(function (o) { return o.disabled; }), [false, false, true]);
  assert.equal(f("sys_key").value, "lab", "the system names it LAB: the key's own name chosen");
  f("sys_key").value = "";
  r.calls.length = 0;
  fire(form, "submit");
  await ticks();
  const put = r.calls.filter(function (c) { return c.method === "PUT"; })[0];
  assert.equal(JSON.parse(put.body).key, "", "none chosen");
  // Add key, made: the type pull-down, ECDSA P-384 first and chosen.
  fire(r.doc.getElementById("key-add"), "click");
  await ticks();
  const kform = r.doc.getElementById("key-form");
  const k = function (n) { return kform.elements.namedItem(n); };
  assert.equal(kform.hidden, false);
  assert.deepEqual(k("key_type").querySelectorAll("option").map(function (o) { return o.textContent; }),
    ["ECDSA P-384", "ECDSA P-521", "RSA 4096", "RSA 3072", "RSA 2048 (for older devices)"]);
  assert.equal(k("key_type").value, "ecdsa-p384");
  k("key_name").value = "new";
  // What the page says of the time a key takes: plainly, without numbers.
  assert.ok(/An ECDSA key is made in a few seconds; an RSA key takes up to several minutes on this unit\./.test(read("web/templates/console.html")),
    "no word on how long a key takes");
  const started = new Date(Date.now() - 75000).toISOString();
  answers["/api/system-keys"] = { keys: [lab, old], job: { name: "new", type: "ecdsa-p384", by: "admin", started: started, done: false } };
  // The page asks again every few seconds (3 s), and counts the time every second.
  const polls = function () { return r.timers.filter(function (x) { return x.ms === 3000; }); };
  r.calls.length = 0;
  r.timers.length = 0;
  fire(kform, "submit");
  await ticks();
  assert.deepEqual(r.errors, []);
  const posts = r.calls.filter(function (c) { return c.method === "POST"; });
  assert.deepEqual(posts.map(function (c) { return c.url; }), ["/api/system-keys"]);
  assert.deepEqual(JSON.parse(posts[0].body), { name: "new", type: "ecdsa-p384" });
  assert.equal(kform.hidden, true);
  rows = r.doc.querySelectorAll("#key-list tr");
  const making = rows.filter(function (row) { return row.textContent.indexOf("new") >= 0 && row.textContent.indexOf("being made…") >= 0; })[0];
  assert.ok(making, rows.map(function (x) { return x.textContent; }).join(" | "));
  rowsFit(r.doc); // a key being made, a made key, a key without its private half
  // How long it has been running (from the server's start time), counted by the page.
  assert.ok(/being made… 1:1[4-6]/.test(making.textContent), making.textContent);
  const tick = r.timers.filter(function (x) { return x.ms === 1000; })[0];
  assert.ok(tick, "the time is not counted");
  answers["/api/system-keys"].job.started = new Date(Date.now() - 135000).toISOString();
  const runningCell = making.querySelectorAll("td").filter(function (td) { return td.textContent.indexOf("being made") >= 0; })[0];
  // Cancel: DELETE /api/system-keys/job.
  const cancel = making.querySelectorAll("button").filter(function (b) { return b.textContent === "Cancel"; })[0];
  assert.ok(cancel, "no Cancel");
  assert.ok(polls().length > 0, "the page does not ask again");
  // A request that fails while the key is made: asked again all the same.
  answers["/api/system-keys"] = "__unreachable";
  let t = polls()[polls().length - 1];
  r.timers.length = 0;
  t.f();
  await ticks();
  assert.ok(polls().length > 0, "a failed request stopped the asking");
  // The count goes on.
  tick.f();
  assert.ok(/being made… 1:1[5-7]/.test(runningCell.textContent), runningCell.textContent);

  // Asked again: done; its public key shown at once.
  const made = { name: "new", type: "ecdsa-p384", public: "ecdsa-sha2-nistp384 AAAAnew new", fingerprint: "SHA256:newfp", made: "2026-12-14T11:00:05Z",
    by: "admin", private: true, used_by: [] };
  answers["/api/system-keys"] = { keys: [lab, made, old], job: { name: "new", type: "ecdsa-p384", by: "admin", started: "2026-12-14T11:00:00Z", done: true } };
  t = polls()[polls().length - 1];
  r.timers.length = 0;
  t.f();
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.ok(!r.doc.querySelectorAll("#key-list tr").some(function (row) { return row.textContent.indexOf("being made") >= 0; }));
  assert.equal(r.doc.getElementById("key-public").hidden, false);
  assert.equal(r.doc.getElementById("key-public-line").value, made.public);
  assert.equal(polls().length, 0, "asked again after it was done");
  // Another key made, and cancelled: DELETE /api/system-keys/job.
  fire(r.doc.getElementById("key-add"), "click");
  await ticks();
  k("key_name").value = "new2";
  k("key_type").value = "rsa-4096";
  answers["/api/system-keys"] = { keys: [lab, made, old], job: { name: "new2", type: "rsa-4096", by: "admin", started: started, done: false } };
  fire(kform, "submit");
  await ticks();
  const making2 = r.doc.querySelectorAll("#key-list tr").filter(function (row) { return row.textContent.indexOf("being made") >= 0; })[0];
  const cancel2 = making2.querySelectorAll("button").filter(function (b) { return b.textContent === "Cancel"; })[0];
  answers["/api/system-keys"] = { keys: [lab, made, old], job: { name: "new2", type: "rsa-4096", by: "admin", started: started, done: true, error: "cancelled" } };
  r.calls.length = 0;
  fire(cancel2, "click");
  await ticks();
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "DELETE"; }).map(function (c) { return c.url; }), ["/api/system-keys/job"]);
  assert.ok(!r.doc.querySelectorAll("#key-list tr").some(function (row) { return row.textContent.indexOf("being made") >= 0; }), "still being made after the cancel");
  assert.deepEqual(r.errors, []);
  // A cancel that comes once the key was kept: refused (409), and the key's box opens.
  fire(r.doc.getElementById("key-add"), "click");
  await ticks();
  k("key_name").value = "new3";
  answers["/api/system-keys"] = { keys: [lab, made, old], job: { name: "new3", type: "ecdsa-p384", by: "admin", started: started, done: false } };
  fire(kform, "submit");
  await ticks();
  const making3 = r.doc.querySelectorAll("#key-list tr").filter(function (row) { return row.textContent.indexOf("being made") >= 0; })[0];
  const cancel3 = making3.querySelectorAll("button").filter(function (b) { return b.textContent === "Cancel"; })[0];
  const made3 = Object.assign({}, made, { name: "new3", public: "ecdsa-sha2-nistp384 AAAAnew3 new3" });
  answers["/api/system-keys"] = { keys: [lab, made, made3, old], job: { name: "new3", type: "ecdsa-p384", by: "admin", started: started, done: true } };
  answers["/api/system-keys/job"] = { __status: 409, error: "the key was already made" };
  fire(cancel3, "click");
  await ticks();
  assert.equal(r.doc.getElementById("key-public").hidden, false, "the kept key's box does not open");
  assert.equal(r.doc.getElementById("key-public-line").value, made3.public);
  delete answers["/api/system-keys/job"];
  assert.deepEqual(r.errors, []);
  // Add key, pasted: the textarea; the key does not stay in the form.
  fire(r.doc.getElementById("key-add"), "click");
  await ticks();
  assert.equal(k("key_name").value, "", "the form starts empty");
  k("key_name").value = "pasted";
  k("key_paste").checked = true;
  fire(k("key_paste"), "change");
  assert.equal(r.doc.getElementById("key-paste-box").hidden, false);
  k("key_private").value = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
  r.calls.length = 0;
  fire(kform, "submit");
  await ticks();
  const pasted = r.calls.filter(function (c) { return c.method === "POST"; });
  assert.deepEqual(JSON.parse(pasted[0].body), { name: "pasted", private_key: "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n" });
  assert.equal(kform.hidden, true);
  assert.equal(k("key_private").value, "", "the pasted key stays in the form after Add");
  fire(r.doc.getElementById("key-add"), "click");
  k("key_private").value = "typed";
  fire(r.doc.getElementById("key-cancel"), "click");
  assert.equal(k("key_private").value, "", "the pasted key stays in the form after Cancel");
  assert.deepEqual(r.errors, []);
});

// mothership-systems-setting: the Mothership tab shows the setting systems as the policy's
// answer gives it, with what it lets a mothership user do in words, and saves it on its own
// route; a unit that does not offer systems shows none of it.
test("page: mothership-systems-setting", async () => {
  const policy = { set: { ports: "", shell: "", updates: "", restore: "", admin: "" },
    effective: { ports: "use", shell: "on", updates: "off", restore: "off", admin: "off" },
    effective_internet: { ports: "use", shell: "off", updates: "off", restore: "off", admin: "off" } };
  const ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  const openTab = async function (r) {
    const tab = r.doc.querySelector("[data-tab=mothership]");
    tab.className = "on"; // as the tab helper marks it (the stand-in's classList does nothing)
    fire(tab, "click");
    await ticks();
  };
  const r = await run("network mothership mship-systems systems", null, {
    "/api/mothership/policy": Object.assign({ systems: "watch", systems_effective: "watch" }, policy),
    "/api/mothership/systems": Object.assign({ systems: "use", systems_effective: "use" }, policy),
  });
  await openTab(r);
  assert.deepEqual(r.errors, []);
  const sel = r.doc.getElementById("mship-sys");
  assert.ok(sel, "no setting systems on the tab");
  assert.equal(sel.value, "watch");
  assert.deepEqual(sel.querySelectorAll("option").map(function (o) { return o.attrs.value; }), ["", "none", "watch", "use", "manage"]);
  // the template's words (the stand-in keeps no text of the template)
  const box = /<div data-needs="mship-systems">[\s\S]*?<\/div>/.exec(read("web/templates/console.html"))[0];
  for (const words of ["mothership never gets it", "NET-A to NET-P", "watch", "manage"]) {
    assert.ok(box.indexOf(words) >= 0, "the tab does not say: " + words);
  }
  sel.value = "use";
  fire(r.doc.getElementById("mship-pol-save"), "click");
  await ticks();
  const put = r.calls.filter(function (c) { return c.url === "/api/mothership/systems"; });
  assert.equal(put.length, 1);
  assert.equal(put[0].method, "PUT");
  assert.deepEqual(JSON.parse(put[0].body), { systems: "use" });
  assert.equal(sel.value, "use");
  assert.equal(r.doc.getElementById("mship-note").textContent, "Saved.", "nobody to tell before a join");
  const pol = r.calls.filter(function (c) { return c.url === "/api/mothership/policy" && c.method === "PUT"; });
  assert.equal(pol.length, 1);
  assert.equal(JSON.parse(pol[0].body).systems, undefined);

  // A unit that does not offer systems: none of it, and nothing asked of it. Nor one that
  // has systems but does not offer them to a mothership (I3: the held wiring).
  for (const offers of ["network mothership", "network mothership systems"]) {
    const o = await run(offers, null, { "/api/mothership/policy": policy });
    await openTab(o);
    assert.deepEqual(o.errors, []);
    assert.equal(o.doc.getElementById("mship-sys"), null, offers);
    assert.deepEqual(o.calls.filter(function (c) { return c.url === "/api/mothership/systems"; }), [], offers);
  }
});

test("page: no systems offered: no Systems tab, never asked", async () => {
  const r = await run("backup");
  const click = function (id) { (r.doc.getElementById(id).listeners.click || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: {} }); }); };
  click("settings-open");
  for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); });
  assert.deepEqual(r.errors, []);
  assert.equal(r.doc.getElementById("systems"), null);
  assert.equal(r.doc.querySelector("[data-tab=systems]"), null);
  assert.deepEqual(r.requests.filter(function (u) { return u.indexOf("/api/systems") === 0; }), []);
});

// first-connection: the Host key box's one button. First connection (no key accepted) saves
// the form if it changed, asks the system what it offers, ticks what was set (marked legacy),
// shows the key and offers to accept it, then tests the login; with a key accepted the button
// is Test connection, and the same key goes straight to the login test; a changed key is
// shown with a warning before it can be accepted.
test("page: first-connection", async () => {
  const sysPort = Object.assign({}, port1, { n: 101, kind: "system", host: "192.0.2.1", name: "rtr", label: "rtr", ssh_off: true, alerts: [] });
  const view = { n: 101, name: "rtr", host: "192.0.2.1", tcp_port: 22, username: "admin", ssh_off: true, log_off: false,
    idle_min: 0, algorithms: {}, password_set: true, key_set: false, needs_credentials: false, host_key_fingerprint: "" };
  const catalogue = [{ name: "curve25519-sha256", list: "kex", mark: "default" }, { name: "diffie-hellman-group1-sha1", list: "kex", mark: "legacy (insecure)" },
    { name: "aes256-ctr", list: "ciphers", mark: "default" }, { name: "aes128-cbc", list: "ciphers", mark: "legacy (insecure)" },
    { name: "hmac-sha1", list: "macs", mark: "default" }, { name: "ssh-ed25519", list: "hostkeys", mark: "default" },
    { name: "ssh-rsa", list: "hostkeys", mark: "legacy (insecure)" }];
  const connect = { software: "SSH-1.99-Cisco-1.25",
    offer: { software: "SSH-1.99-Cisco-1.25", kex: ["diffie-hellman-group1-sha1"], hostkeys: ["ssh-rsa"], ciphers: ["aes128-cbc", "3des-cbc"], macs: ["hmac-sha1"] },
    set: [{ list: "kex", name: "diffie-hellman-group1-sha1", legacy: true }, { list: "hostkeys", name: "ssh-rsa", legacy: true }, { list: "ciphers", name: "aes128-cbc", legacy: true }],
    key_type: "ssh-rsa", fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", accepted: false, same: false };
  const accepted = Object.assign({}, view, { host_key_fingerprint: connect.fingerprint, host_key: "ssh-rsa AAAA",
    algorithms: { kex: ["diffie-hellman-group1-sha1"], hostkeys: ["ssh-rsa"], ciphers: ["aes128-cbc"] } });
  const answers = { "/api/systems": [view], "/api/systems/catalogue": catalogue, "/api/systems/101/connect": connect,
    "/api/systems/101/hostkey/accept": accepted, "/api/systems/101/test": { ok: true, how: "password" }, "/api/systems/101": view };
  const r = await run("systems", [Object.assign({}, port1, { kind: "serial" }), sysPort], answers);
  const ticks = async function () { for (let i = 0; i < 12; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  fire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const form = r.doc.getElementById("sys-form");
  const f = function (n) { return form.elements.namedItem(n); };
  const button = r.doc.getElementById("sys-connect"), accept = r.doc.getElementById("sys-accept"), steps = r.doc.getElementById("sys-steps");
  assert.equal(button.textContent, "First connection");
  assert.equal(steps.getAttribute("role"), "status");
  // Unchanged form: no save first. (The server saves what it sets: it reads so after.)
  answers["/api/systems"] = [Object.assign({}, view, { algorithms: { kex: ["diffie-hellman-group1-sha1"], hostkeys: ["ssh-rsa"], ciphers: ["aes128-cbc"] } })];
  r.calls.length = 0;
  fire(button, "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.calls.filter(function (c) { return c.method !== "GET"; }).map(function (c) { return c.method + " " + c.url; }), ["POST /api/systems/101/connect"]);
  const text = steps.textContent;
  for (const want of ["SSH-1.99-Cisco-1.25", "diffie-hellman-group1-sha1", "ssh-rsa", connect.fingerprint, "legacy"]) {
    assert.ok(text.indexOf(want) >= 0, want + " in " + text);
  }
  const ticked = r.doc.querySelectorAll("#sys-algo-list input").filter(function (b) { return b.checked; }).map(function (b) { return b.value; });
  assert.deepEqual(ticked.sort(), ["aes128-cbc", "diffie-hellman-group1-sha1", "ssh-rsa"]);
  assert.equal(accept.hidden, false);
  assert.equal(accept.textContent, "Accept this key and test the login");
  // Accepted: the accept route with the fingerprint shown, then the login test.
  r.calls.length = 0;
  fire(accept, "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const posts = r.calls.filter(function (c) { return c.method === "POST"; });
  assert.deepEqual(posts.map(function (c) { return c.url; }), ["/api/systems/101/hostkey/accept", "/api/systems/101/test"]);
  assert.deepEqual(JSON.parse(posts[0].body), { fingerprint: connect.fingerprint });
  assert.ok(steps.textContent.indexOf("The login works (with the password)") >= 0, steps.textContent);
  assert.equal(button.textContent, "Test connection");
  rowsFit(r.doc); // a system with an accepted key
  assert.equal(accept.hidden, true);
  // Test connection with the same key: straight to the login test; a failure says why.
  answers["/api/systems/101/connect"] = Object.assign({}, connect, { set: [], accepted: true, same: true });
  answers["/api/systems/101/test"] = { ok: false, reason: "the system refused the login" };
  r.calls.length = 0;
  fire(button, "click");
  await ticks();
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "POST"; }).map(function (c) { return c.url; }),
    ["/api/systems/101/connect", "/api/systems/101/test"]);
  assert.ok(steps.textContent.indexOf("The login failed: the system refused the login") >= 0, steps.textContent);
  assert.equal(accept.hidden, true);
  // The same key as accepted: said so, its fingerprint only in that line's tooltip (E-34).
  const same = steps.querySelectorAll("p").filter(function (p) { return p.textContent === "Its host key is the one accepted."; })[0];
  assert.ok(same, steps.textContent);
  assert.equal(same.title, "ssh-rsa " + connect.fingerprint);
  assert.ok(steps.textContent.indexOf(connect.fingerprint) < 0, "the accepted key's fingerprint in plain view: " + steps.textContent);
  // A key chosen and a password saved: the key taken, or the password, saying the key was not.
  answers["/api/systems/101/test"] = { ok: true, how: "key", key: "lab" };
  fire(button, "click");
  await ticks();
  // What the unit can tell: the key was offered and no password asked for (whether the key
  // itself was checked, the client does not say reliably).
  assert.ok(steps.textContent.indexOf("The login works (the unit offered the key lab; the system did not ask for the password).") >= 0, steps.textContent);
  answers["/api/systems/101/test"] = { ok: true, how: "password", key: "lab", key_refused: true };
  fire(button, "click");
  await ticks();
  // True whether the key was refused, or accepted and not enough (a device asking for both).
  assert.ok(steps.textContent.indexOf("The login works with the password; the system asked for it after the key lab.") >= 0, steps.textContent);
  // A changed key: a warning, and nothing tested until it is accepted.
  answers["/api/systems/101/connect"] = Object.assign({}, connect, { set: [], accepted: true, same: false, fingerprint: "SHA256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz" });
  r.calls.length = 0;
  fire(button, "click");
  await ticks();
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "POST"; }).map(function (c) { return c.url; }), ["/api/systems/101/connect"]);
  assert.ok(steps.textContent.indexOf("not the key accepted before") >= 0, steps.textContent);
  assert.ok(steps.textContent.indexOf("Its host key: ssh-rsa SHA256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz") >= 0, "a changed key's fingerprint not shown: " + steps.textContent);
  assert.equal(accept.hidden, false);
  // A changed form is saved first, then connected.
  f("sys_host").value = "192.0.2.2";
  r.calls.length = 0;
  fire(button, "click");
  await ticks();
  assert.deepEqual(r.calls.filter(function (c) { return c.method !== "GET"; }).map(function (c) { return c.method + " " + c.url; }),
    ["PUT /api/systems/101", "POST /api/systems/101/connect"]);
});

// system-sub-tabs: the form's one row of sub-tabs; the connection above them; a legacy choice
// marked on its sub-tab; a refusal opens the sub-tab it is about; what is on a hidden one is
// saved; with changes, the connection's button says that it saves; the keys are shut.
test("page: system-sub-tabs", async () => {
  const sysPort = Object.assign({}, port1, { n: 101, kind: "system", host: "sw.example", name: "core-sw", label: "core-sw", ssh_off: true, alerts: [] });
  const view = { n: 101, name: "core-sw", host: "sw.example", tcp_port: 22, username: "netops", ssh_off: true, log_off: false,
    idle_min: 0, algorithms: { kex: ["old-kex"] }, password_set: true, host_key_fingerprint: "SHA256:abc", protocol: "ssh" };
  const catalogue = [{ name: "old-kex", list: "kex", mark: "legacy (insecure)" }, { name: "new-kex", list: "kex", mark: "default" },
    { name: "3des-cbc", list: "ciphers", mark: "legacy (insecure)" }, { name: "hmac-md5", list: "macs", mark: "legacy (insecure)" }];
  const answers = { "/api/systems": [view], "/api/systems/catalogue": catalogue, "/api/system-keys": { keys: [], job: null } };
  const r = await run("systems telnet alerts", [port1, sysPort], answers);
  const ticks = async function () { for (let i = 0; i < 12; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  const id = function (x) { return r.doc.getElementById(x); };
  fire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const form = id("sys-form"), f = function (n) { return form.elements.namedItem(n); };
  const tab = function (n) { return form.querySelector("[data-tab=" + n + "]"); };
  const open = function () { return form.querySelectorAll("[data-pane]").filter(function (p) { return !p.hidden; }).map(function (p) { return p.dataset.pane; }).join(); };
  const names = ["sys-login", "sys-logs", "sys-hostkeys", "sys-algos", "sys-cert"];
  assert.deepEqual(form.querySelectorAll("[data-tab]").map(function (b) { return b.dataset.tab; }), names);
  assert.equal(form.querySelectorAll(".tabbar").length, 1, "one row, no tabs inside tabs");
  assert.equal(form.querySelector(".tabbar").getAttribute("role"), "tablist");
  for (const n of names) assert.equal(tab(n).getAttribute("role"), "tab");
  assert.equal(open(), "sys-login");
  assert.equal(tab("sys-login").getAttribute("aria-selected"), "true");
  assert.equal(id("systems").hidden, false, "the settings' own tabs are left alone");
  // The order down the form: address, protocol, the connection, the sub-tabs, Save.
  const all = form.all(), at = function (x) { return all.indexOf(all.filter(function (e) { return e === x || e.id === x || e.attrs.name === x; })[0]); };
  assert.ok(at("sys_host") < at("sys_type") && at("sys_type") < at("sys-connect") && at("sys-accept") < at("sys_ssh_port") && at("sys_ssh_port") < at("sys-tabs") && at("sys-tabs") < at("sys-cancel"));
  // The keys: shut, with the count.
  assert.equal(id("key-sect").tag, "details");
  assert.ok(!("open" in id("key-sect").attrs));
  assert.equal(id("key-count").textContent, "(0)");
  // Legacy choices marked on their sub-tab, as they are ticked.
  assert.equal(tab("sys-algos").textContent, "1 legacy");
  form.querySelectorAll("input").filter(function (b) { return b.value === "3des-cbc"; })[0].checked = true;
  fire(form, "change");
  assert.equal(tab("sys-algos").textContent, "2 legacy");
  // Changed: the button says that it saves, the line that what it says is of before.
  assert.equal(id("sys-connect").textContent, "Save and test connection");
  assert.match(id("sys-conn-state").textContent, /changes that are not saved/);
  // Refused: the sub-tab it is about, and nothing tested.
  answers["/api/systems/101"] = { __status: 400, error: "idle time 2000 minutes: 0 (never) to 1440" };
  fire(tab("sys-algos"), "click");
  assert.equal(open(), "sys-algos");
  r.calls.length = 0;
  fire(id("sys-connect"), "click");
  await ticks();
  assert.equal(open(), "sys-login");
  assert.equal(id("sys-form-error").hidden, false);
  assert.deepEqual(r.calls.filter(function (c) { return c.method !== "GET"; }).map(function (c) { return c.method + " " + c.url; }), ["PUT /api/systems/101"]);
  assert.match(id("sys-steps").textContent, /nothing was tested/);
  // Saved from another sub-tab: what is on the hidden ones goes too.
  delete answers["/api/systems/101"];
  answers["/api/systems/101/test"] = { ok: true, how: "password" };
  fire(tab("sys-logs"), "click");
  r.calls.length = 0;
  fire(form, "submit");
  await ticks();
  const body = JSON.parse(r.calls.filter(function (c) { return c.method === "PUT"; })[0].body);
  assert.deepEqual(body.algorithms, { kex: ["old-kex"], ciphers: ["3des-cbc"], macs: [], hostkeys: [] });
  assert.equal(body.username, "netops");
  assert.equal(body.protocol, undefined, "SSH is said as ever");
  assert.deepEqual(r.errors, []);
});

// system-screen: a VNC system's first connection and its changed certificate, in its form.
test("page: system-screen", async () => {
  const ports = [port1, Object.assign({}, port1, { n: 101, kind: "system", host: "desk.example", name: "desk", label: "desk", protocol: "vnc", ssh_off: true, alerts: [], screen: { sec: "", open: [] } })];
  const view = { n: 101, name: "desk", host: "desk.example", tcp_port: 5900, username: "", ssh_off: true, log_off: false, idle_min: 0, algorithms: {},
    password_set: false, needs_credentials: false, host_key_fingerprint: "", protocol: "vnc", screen: { user: "", sec: "", tls: "" } };
  const cert = { sha384: "ab".repeat(48), subject: "CN=desk", issuer: "CN=desk", from: "2026-01-01", until: "2027-01-01", key: "RSA, 2048 bits", tls: "1.3" };
  const done = Object.assign({}, view, { password_set: true, screen: { user: "", sec: "x509-vnc", tls: "new" }, cert: { sha384: cert.sha384, tls: "1.3", at: "2026-12-25" } });
  const answers = { "/api/me": { screens: ["vnc"] }, "/api/systems": [view], "/api/systems/catalogue": [], "/api/system-keys": { keys: [], job: null },
    "/api/systems/101/screen/look": { sec: ["x509-vnc", "vnc"], others: "", proposal: "x509-vnc", cert: cert, tls: "new" }, "/api/systems/101/screen/accept": done };
  const ticks = async function () { for (let i = 0; i < 12; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  const r = await run("systems", ports, answers);
  const id = function (x) { return r.doc.getElementById(x); };
  fire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await ticks();
  const ask = id("sys-screen-ask"), accept = id("sys-screen-accept"), offer = id("sys-screen-offer");
  assert.equal(ask.textContent, "First connection");
  assert.equal(id("sys-screen-open").hidden, true, "nothing to open yet");
  assert.equal(accept.hidden, true);
  fire(ask, "click");
  await ticks();
  assert.match(offer.textContent, /with a certificate \(proposed\)/);
  assert.match(offer.textContent, /can be worked out by somebody who records the login/, "what is weak is said");
  assert.ok(offer.textContent.includes(cert.sha384));
  assert.equal(accept.hidden, false);
  assert.match(accept.textContent, /certificate/);
  r.calls.length = 0;
  fire(accept, "click");
  await ticks();
  assert.deepEqual(JSON.parse(r.calls.filter(function (c) { return /accept$/.test(c.url); })[0].body), { sec: "x509-vnc", sha384: cert.sha384, tls: "new", ver: "1.3" });
  assert.equal(accept.hidden, true);
  assert.equal(ask.textContent, "Look at the device again");
  assert.equal(id("sys-screen-open").hidden, false);
  // Later the device shows another one.
  answers["/api/systems/101/screen/look"].cert = Object.assign({}, cert, { sha384: "cd".repeat(48) });
  fire(ask, "click");
  await ticks();
  assert.match(offer.textContent, /not the accepted certificate.*only if you know why.*saved password goes on being used/i);
  assert.equal(accept.hidden, false);
  // Another login, a weaker one: named, and what becomes of the password, before the yes.
  const choose = function (sec) {
    const i = offer.querySelectorAll("input").filter(function (x) { return x.value === sec; })[0];
    i.checked = true;
    fire(i, "change");
  };
  choose("vnc");
  assert.match(offer.textContent, /another login than the accepted one/);
  assert.match(offer.textContent, /weaker/);
  assert.match(offer.textContent, /saved password goes on being used/);
  // What is not saved yet is not asked for: the button says that it saves first, and does.
  const field = function (n) { return id("sys-form").elements.namedItem(n); };
  field("sys_host").value = "other.example";
  fire(id("sys-form"), "input");
  assert.equal(ask.disabled, false);
  assert.equal(ask.textContent, "Save and look at the device again");
  assert.equal(accept.hidden, true);
  r.calls.length = 0;
  fire(ask, "click");
  await ticks();
  const sent = r.calls.filter(function (c) { return c.method !== "GET"; }).map(function (c) { return c.method + " " + c.url; });
  assert.deepEqual(sent, ["PUT /api/systems/101", "POST /api/systems/101/screen/look"]);
  assert.equal(id("sys-form").hidden, false, "the form stays open");
  assert.deepEqual(r.errors, []);
});

// system-telnet: the choice, its warning, no crypto, host key, saved login or test; the tile
// marked; without the client, said and not offered.
test("page: system-telnet", async () => {
  const sys = function (n, more) { return Object.assign({}, port1, { n: n, kind: "system", host: "old.example", name: "s" + n, label: "s" + n, ssh_off: true, alerts: [] }, more); };
  const ports = [port1, sys(101, { protocol: "telnet" }), sys(102, {})];
  const view = { n: 101, name: "s101", host: "old.example", tcp_port: 23, username: "", ssh_off: true, log_off: false, idle_min: 0, algorithms: {},
    password_set: false, needs_credentials: false, host_key_fingerprint: "", protocol: "telnet" };
  const newer = Object.assign({}, view, { n: 104, name: "s104", username: "newer(no-login)", protocol: "newer" });
  const old = Object.assign({}, view, { n: 105, name: "s105", tcp_port: 22, username: "u", host_key_fingerprint: "SHA256:x", protocol: "ssh" });
  const answers = { "/api/systems": [view, newer, old], "/api/systems/catalogue": [], "/api/system-keys": { keys: [], job: null } };
  const ticks = async function () { for (let i = 0; i < 12; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  let r = await run("systems telnet", ports, answers);
  const tiles = r.doc.querySelectorAll("#strip .tile");
  assert.deepEqual(tiles.map(function (t) { return t.querySelector(".way").hidden ? "" : t.querySelector(".way").textContent; }), ["", "Telnet", ""]);
  assert.match(tiles[1].firstChild.title, /Telnet, not encrypted/);
  fire(tiles[1].querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const id = function (x) { return r.doc.getElementById(x); };
  const form = id("sys-form"), f = function (n) { return form.elements.namedItem(n); };
  const shown = function () { return form.querySelectorAll("[data-tab]").filter(function (b) { return !b.hidden; }).map(function (b) { return b.dataset.tab; }).join(" "); };
  const cells = r.doc.querySelectorAll("#sys-list tr").map(function (tr) { return tr.querySelectorAll("td").slice(2, 5).map(function (td) { return td.textContent; }); });
  assert.deepEqual(cells, [["not encrypted", "HTML5", "ready"], ["newer", "", "needs a newer con-ng"], ["SSH", "HTML5", "ready"]]);
  assert.equal(f("sys_type").value, "telnet");
  assert.equal(id("sys-telnet").hidden, false);
  assert.match(read("web/templates/console.html"), /id="sys-telnet" hidden><b>Not encrypted\.<\/b> Only the stretch from con-ng to the device is Telnet.*passwords too, can be read/);
  assert.equal(id("sys-conn").hidden, true);
  assert.equal(form.querySelector(".by-ssh").hidden, true);
  assert.equal(shown(), "sys-login sys-logs");
  f("sys_name").value = "renamed";
  r.calls.length = 0;
  fire(form, "submit");
  await ticks();
  const body = JSON.parse(r.calls.filter(function (c) { return c.method === "PUT"; })[0].body);
  assert.equal(body.protocol, "telnet");
  assert.equal(body.username, "");
  // To SSH: its port, the login and the rest are there again.
  fire(r.doc.querySelectorAll("#sys-list tr")[0].querySelector("button"), "click");
  await ticks();
  f("sys_type").value = "ssh";
  fire(f("sys_type"), "change");
  assert.equal(f("sys_tcp_port").value, "22");
  assert.equal(id("sys-telnet").hidden, true);
  assert.equal(id("sys-conn").hidden, false);
  assert.equal(shown(), "sys-login sys-logs sys-hostkeys sys-algos");
  assert.deepEqual(r.errors, []);
  // A saved SSH system about to be made a Telnet one: what goes with it, and who keeps it.
  assert.equal(id("sys-from-ssh").hidden, true);
  fire(r.doc.querySelectorAll("#sys-list tr")[2].querySelector("button"), "click");
  await ticks();
  assert.equal(id("sys-from-ssh").hidden, true);
  f("sys_type").value = "telnet";
  fire(f("sys_type"), "change");
  assert.equal(id("sys-from-ssh").hidden, false);
  assert.match(read("web/templates/console.html"), /id="sys-from-ssh" hidden>[^<]*Save deletes[^<]*everybody who may use it now may still use it, unencrypted\.</);
  fire(r.doc.querySelectorAll("#sys-list tr")[0].querySelector("button"), "click");
  await ticks();
  assert.equal(id("sys-from-ssh").hidden, true, "a Telnet system: nothing more to lose");
  // A newer con-ng's protocol: said, and sent as it is, so that the unit refuses it.
  assert.equal(id("sys-newer").hidden, true);
  fire(r.doc.querySelectorAll("#sys-list tr")[1].querySelector("button"), "click");
  await ticks();
  assert.equal(id("sys-newer").hidden, false);
  assert.equal(id("sys-conn").hidden, true);
  assert.equal(shown(), "sys-login sys-logs");
  assert.equal(f("sys_type").value, "newer");
  r.calls.length = 0;
  fire(form, "submit");
  await ticks();
  assert.equal(JSON.parse(r.calls.filter(function (c) { return c.method === "PUT"; })[0].body).protocol, "newer");
  assert.deepEqual(r.errors, []);
  // Made SSH: what stood for its login is no user name; one that was typed stays.
  fire(r.doc.querySelectorAll("#sys-list tr")[1].querySelector("button"), "click");
  await ticks();
  assert.equal(f("sys_user").value, "newer(no-login)");
  f("sys_type").value = "ssh";
  fire(f("sys_type"), "change");
  assert.equal(f("sys_user").value, "");
  f("sys_user").value = "netops";
  fire(f("sys_type"), "change");
  assert.equal(f("sys_user").value, "netops");
  assert.match(read("web/templates/console.html"), /<select name="sys_type"><optgroup label="Terminal"><option value="ssh">/);
  // A unit without the client: said, not to be chosen; a system that has it is shown as it is.
  r = await run("systems", ports, answers);
  fire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const opts = function () { return r.doc.getElementById("sys-form").elements.namedItem("sys_type").querySelectorAll("option").map(function (o) { return o.textContent; }); };
  assert.deepEqual(opts(), ["", "Telnet (left out of this unit's software)"]);
  assert.match(read("web/templates/console.html"), /<p class="dim" data-needs="!telnet">Telnet is left out of this unit's software: too little memory\./);
  fire(r.doc.getElementById("sys-add"), "click");
  await ticks();
  assert.deepEqual(opts(), [""]);
});

// login-refused (I2): a system held after a refused login says "login refused" under State,
// the time and what lets it go in the cell's tooltip; its tile's tooltip says it too.
test("page: login-refused", async () => {
  const sysPort = Object.assign({}, port1, { n: 101, kind: "system", host: "sw.example", name: "core-sw", label: "core-sw", ssh_off: true, ssh_port: 3101, alerts: [],
    state: "error: the login was refused: an administrator tests the connection in Settings › Systems", refused: "2026-12-14T09:30:00Z" });
  const view = { n: 101, name: "core-sw", host: "sw.example", tcp_port: 22, username: "netops", ssh_off: true, log_off: false,
    idle_min: 0, algorithms: {}, password_set: true, key_set: false, needs_credentials: false,
    host_key_fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", login_refused: "2026-12-14T09:30:00Z" };
  const r = await run("systems", [Object.assign({}, port1, { kind: "serial" }), sysPort], { "/api/systems": [view], "/api/systems/catalogue": [] });
  const ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  const tile = r.doc.querySelectorAll("#strip .tile")[1];
  assert.ok(/\nlogin refused at /.test(tile.firstChild.title), tile.firstChild.title);
  fire(tile.querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const login = r.doc.querySelectorAll("#sys-list tr")[0].querySelectorAll("td")[4];
  assert.equal(login.textContent, "login refused");
  assert.ok(login.title.indexOf("The login was refused at ") >= 0 && login.title.indexOf("tests the connection in Settings › Systems") >= 0, login.title);
  noFingerprintsAndTitles(r.doc);
  rowsFit(r.doc);
});

// log-stopped: a system whose log keeps nothing now says so under its name, why and since
// when in the tooltip; one whose log goes on does not.
test("page: log-stopped", async () => {
  const sysPort = Object.assign({}, port1, { n: 101, kind: "system", host: "sw.example", name: "core-sw", label: "core-sw", ssh_off: true, ssh_port: 3101, alerts: [], state: "open" });
  const view = { n: 101, name: "core-sw", host: "sw.example", tcp_port: 22, username: "netops", ssh_off: true, log_off: false,
    idle_min: 0, algorithms: {}, password_set: true, key_set: false, needs_credentials: false,
    host_key_fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", log_stopped: "for today at 09:15 UTC: more than 128 MiB came" };
  const other = Object.assign({}, view, { n: 102, name: "lab" });
  delete other.log_stopped;
  const r = await run("systems", [Object.assign({}, port1, { kind: "serial" }), sysPort], { "/api/systems": [view, other], "/api/systems/catalogue": [] });
  const ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  fire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const names = r.doc.querySelectorAll("#sys-list tr").map(function (tr) { return tr.querySelectorAll("td")[1]; });
  assert.equal(names[0].textContent, "core-sw · log stopped");
  assert.equal(names[0].title, "core-sw (sw.example). Its log stopped for today at 09:15 UTC: more than 128 MiB came");
  assert.equal(names[1].textContent, "lab");
  rowsFit(r.doc);
});

// first-connection-proposal: with a key accepted, what the system now offers is only
// proposed (warn style, with the check-the-device sentence); "Apply these choices" sends
// the same proposal back. The definition is read again after every connect, whatever its
// outcome. A system that asked for nothing says so.
test("page: first-connection-proposal", async () => {
  const sysPort = Object.assign({}, port1, { n: 101, kind: "system", host: "192.0.2.1", name: "rtr", label: "rtr", ssh_off: true, alerts: [] });
  const view = { n: 101, name: "rtr", host: "192.0.2.1", tcp_port: 22, username: "admin", ssh_off: true, log_off: false,
    idle_min: 0, algorithms: { kex: ["diffie-hellman-group14-sha1"] }, password_set: true, key_set: false, needs_credentials: false,
    host_key_fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG" };
  const catalogue = [{ name: "curve25519-sha256", list: "kex", mark: "default" }, { name: "diffie-hellman-group14-sha1", list: "kex", mark: "legacy (insecure)" },
    { name: "diffie-hellman-group1-sha1", list: "kex", mark: "legacy (insecure)" }, { name: "ssh-rsa", list: "hostkeys", mark: "legacy (insecure)" },
    { name: "ssh-ed25519", list: "hostkeys", mark: "default" }];
  const proposal = { software: "SSH-1.99-Cisco-1.25", offer: { kex: ["diffie-hellman-group1-sha1"], hostkeys: ["ssh-ed25519"], ciphers: [], macs: [] },
    proposed: [{ list: "kex", name: "diffie-hellman-group1-sha1", legacy: true }, { list: "hostkeys", name: "ssh-ed25519", legacy: false }],
    key_gone: true, key_note: "the system no longer offers the kind of host key accepted for it: applying removes the accepted key, and a new one must be accepted",
    base: "abc123", accepted: true };
  const answers = { "/api/systems": [view], "/api/systems/catalogue": catalogue, "/api/systems/101/connect": proposal,
    "/api/systems/101/test": { ok: true, how: "none" } };
  const r = await run("systems", [Object.assign({}, port1, { kind: "serial" }), sysPort], answers);
  const ticks = async function () { for (let i = 0; i < 12; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  fire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await ticks();
  const button = r.doc.getElementById("sys-connect"), apply = r.doc.getElementById("sys-apply"), steps = r.doc.getElementById("sys-steps");
  assert.equal(button.textContent, "Test connection");
  rowsFit(r.doc); // a system with an accepted key
  r.calls.length = 0;
  fire(button, "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const after = r.calls.map(function (c) { return c.method + " " + c.url; });
  assert.deepEqual(after.filter(function (c) { return c.indexOf("POST") === 0; }), ["POST /api/systems/101/connect"]);
  assert.ok(after.indexOf("GET /api/systems") > after.indexOf("POST /api/systems/101/connect"), "the definition read again: " + after);
  const warn = steps.querySelectorAll(".warn").map(function (p) { return p.textContent; }).join(" ");
  assert.ok(warn.indexOf("diffie-hellman-group1-sha1 (legacy (insecure))") >= 0, warn);
  assert.ok(warn.indexOf("check the device") >= 0, warn);
  assert.ok(warn.indexOf("the system no longer offers the kind of host key accepted for it") >= 0, warn);
  assert.ok(warn.indexOf("Applying ends the sessions open on this system.") >= 0, warn);
  assert.equal(apply.hidden, false);
  assert.equal(apply.textContent, "Apply these choices");
  assert.equal(r.doc.getElementById("sys-accept").hidden, true);
  // Applied: the same proposal sent back; then the new key to accept.
  answers["/api/systems/101/connect"] = { software: "x", offer: proposal.offer, set: proposal.proposed, key_type: "ssh-ed25519",
    fingerprint: "SHA256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", accepted: false, same: false };
  r.calls.length = 0;
  fire(apply, "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const sent = r.calls.filter(function (c) { return c.method === "POST"; });
  assert.equal(sent[0].url, "/api/systems/101/connect");
  assert.deepEqual(JSON.parse(sent[0].body), { apply: proposal.proposed, remove_key: true, base: "abc123" });
  assert.equal(apply.hidden, true);
  assert.equal(r.doc.getElementById("sys-accept").hidden, false);
  // A failed connect: the definition is read again all the same.
  answers["/api/systems/101/connect"] = undefined;
  r.calls.length = 0;
  fire(button, "click");
  await ticks();
  assert.ok(r.calls.map(function (c) { return c.method + " " + c.url; }).indexOf("GET /api/systems") >= 0);
  // A login with nothing asked: said.
  answers["/api/systems/101/connect"] = { software: "x", offer: proposal.offer, set: [], key_type: "ssh-ed25519", fingerprint: "SHA256:zz", accepted: true, same: true };
  fire(button, "click");
  await ticks();
  assert.ok(steps.textContent.indexOf("The system let the unit in without checking a password or key.") >= 0, steps.textContent);
});

// Settings › Recovery, as the Task 8 routes answer.
const recCfg = { enabled: true, listen: ["eth0"], size_cap_mib: 256, slow_clients: true, tftp_upload: true,
  sftp_enabled: false, sftp_password_set: true, sftp_keys: ["ssh-ed25519 AAAA a, b"],
  store: { mounted: true, used: 1536, free: 1000, total: 2536 } };
const recFiles = [{ name: "a.bin", size: 1536, mod: "2026-12-22T10:00:00Z" },
  { name: "my config", size: 1, mod: "2026-12-22T10:00:00Z" },
  { name: "<img src=x>", size: 1, mod: "2026-12-22T10:00:00Z" }];

async function recovery(cfg, more) {
  const answers = Object.assign({ "/api/recovery": cfg, "/api/recovery/files": recFiles }, more);
  const r = await run("recovery-tftp", null, answers);
  r.answers = answers;
  r.ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
  r.id = function (id) { return r.doc.getElementById(id); };
  r.fire = async function (node, ev) {
    (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); });
    await r.ticks();
  };
  r.field = function (form, name) { return r.id(form).elements.namedItem(name); };
  await r.fire(r.id("settings-open"), "click");
  return r;
}
const sent = function (r) { return r.calls.filter(function (c) { return c.method !== "GET"; }); };

test("page: recovery not offered: no tab, no pane, no request", async () => {
  const r = await run("network");
  assert.equal(r.doc.getElementById("recovery"), null);
  assert.equal(r.doc.querySelector("#setup [data-tab=recovery]"), null);
  assert.deepEqual(r.requests.filter(function (u) { return /recovery/.test(u); }), []);
});

test("page: recovery pane: the setting, the banner, the files", async () => {
  const r = await recovery(recCfg);
  assert.deepEqual(r.errors, []);
  assert.equal(r.field("rec-form", "rec_enabled").checked, true);
  assert.equal(r.field("rec-form", "rec_eth0").checked, true);
  assert.equal(r.field("rec-form", "rec_eth1").checked, false);
  assert.equal(String(r.field("rec-form", "rec_cap").value), "256");
  assert.equal(r.field("rec-form", "rec_password").value, "", "never prefilled");
  assert.equal(r.id("rec-pw-state").textContent, "(a password is set)");
  assert.equal(r.field("rec-form", "rec_keys").value, "ssh-ed25519 AAAA a, b");
  assert.equal(r.id("rec-banner").textContent, "TFTP is listening on eth0, upload open");
  assert.equal(r.id("rec-usage").textContent, "1.5 KiB used, 1000 B free of 2.5 KiB");
  const rows = r.id("rec-files").querySelectorAll("tr");
  assert.equal(rows.length, 3);
  assert.equal(rows[2].querySelector("td").textContent, "<img src=x>");
  assert.equal(rows[2].querySelector("img"), null);
  assert.equal(rows[0].querySelector("a").href, "/api/recovery/files/a.bin");
  assert.equal(rows[1].querySelector("a"), null, "a name the server refuses has no download link");
  assert.equal(rows[2].querySelector("a"), null);
  rows.forEach(function (tr) { assert.equal(tr.querySelectorAll("button").length, 1, "Delete for every name"); });
});

// A restore of a backup: the request it sends, and what the page says.
async function restoring(offers, tick, notes, extra) {
  const r = await run(offers, [port1], Object.assign({ ["/api/settings/restore" + (tick.length ? "?" + tick.map(function (n) { return n + "=1"; }).join("&") : "")]: { restored: 5, restart: true, notes: notes } }, extra));
  const said = [];
  r.ctx.confirm = function () { return true; };
  r.ctx.alert = function (t) { said.push(t); };
  const boxes = Array.from(r.doc.getElementById("backup").querySelectorAll("fieldset")).filter(function (f) { return /^backup-/.test(f.id); })
    .reduce(function (all, f) { return all.concat(Array.from(f.querySelectorAll("input"))); }, []);
  const file = r.doc.getElementById("backup-file");
  file.files = [{ name: "old.tar.gz" }];
  boxes.forEach(function (b) { b.checked = true; });
  const fire = async function (node, ev) {
    (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); });
    for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); });
  };
  await fire(file, "change");
  assert.ok(boxes.every(function (b) { return !b.checked; }), "another file: all off again");
  boxes.forEach(function (b) { b.checked = tick.indexOf(b.getAttribute("name")) >= 0; });
  await fire(r.doc.getElementById("backup-restore"), "click");
  return { boxes: boxes, text: !r.doc.getElementById("backup-choices-text").hidden, said: said, urls: r.calls.filter(function (c) { return /settings.restore/.test(c.url); }).map(function (c) { return c.url; }) };
}

test("page: a restore's choices, off unless ticked, and what was left out", async () => {
  let r = await restoring("backup systems", [], ["Not restored: 4 defined systems", "And more"]);
  assert.deepEqual(r.boxes.map(function (b) { return b.getAttribute("name"); }), ["systems_settings", "systems_rights"]);
  assert.deepEqual(r.urls, ["/api/settings/restore"]);
  assert.deepEqual(r.said, ["Restored, but:\n\nNot restored: 4 defined systems\nAnd more"]);
  r = await restoring("backup systems", ["systems_settings", "systems_rights"], []);
  assert.deepEqual(r.urls, ["/api/settings/restore?systems_settings=1&systems_rights=1"]);
  assert.deepEqual(r.said, []);
  r = await restoring("backup", [], []);
  assert.deepEqual(r.boxes, []);
  assert.equal(r.text, false, "a text about nothing");
});

test("template: a restore's choices have labels, off, and the text is tied to them", () => {
  const h = read("web/templates/console.html");
  const text = /<p class="dim" id="backup-choices-text">([^]*?)<\/p>/.exec(h)[1];
  assert.match(text, /^<b>Defined systems.*are not restored unless ticked\.<\/b> Leave these off unless you need them\./);
  const sets = h.match(/<fieldset id="backup-[^]*?<\/fieldset>/g);
  assert.ok(sets.length >= 1);
  sets.forEach(function (s) {
    assert.match(s, /aria-describedby="backup-choices-text"><legend>(Defined systems|USB consoles)<\/legend>/);
    assert.equal((s.match(/<label><input type="checkbox" name="[a-z]+_(settings|rights)" autocomplete="off" aria-describedby="backup-choices-text"> (Settings|Access rights)<\/label>/g) || []).length, 2);
    assert.ok(!/checked/.test(s));
  });
});

test("page: recovery delete asks first, then names the file in the URL", async () => {
  const r = await recovery(recCfg);
  const del = r.id("rec-files").querySelectorAll("tr")[1].querySelector("button");
  await r.fire(del, "click");
  assert.deepEqual(sent(r), [], "not confirmed");
  r.ctx.confirm = function () { return true; };
  await r.fire(del, "click");
  assert.deepEqual(sent(r).map(function (c) { return c.method + " " + c.url; }), ["DELETE /api/recovery/files/my%20config"]);
});

test("page: recovery save sends the setting only and shows what the unit answers", async () => {
  const r = await recovery(recCfg);
  r.field("rec-form", "rec_eth1").checked = true;
  r.field("rec-form", "rec_cap").value = "512";
  r.answers["/api/recovery"] = Object.assign({}, recCfg, { listen: ["eth0", "eth1"], size_cap_mib: 512,
    store: { mounted: false, used: 0, free: 0, total: 0 } });
  await r.fire(r.id("rec-form"), "submit");
  assert.deepEqual(r.errors, []);
  const puts = sent(r);
  assert.equal(puts.length, 1);
  assert.equal(puts[0].method + " " + puts[0].url, "PUT /api/recovery");
  assert.deepEqual(JSON.parse(puts[0].body), { enabled: true, listen: ["eth0", "eth1"], size_cap_mib: 512,
    slow_clients: true, tftp_upload: true, sftp_enabled: false });
  assert.equal(r.id("rec-usage").textContent, "The store is being prepared.");
  assert.equal(r.id("rec-error").hidden, true);
  assert.equal(r.id("rec-banner").textContent, "TFTP is listening on eth0, eth1, upload open");
  // it is asked again, and shown once it is there
  r.answers["/api/recovery"] = recCfg;
  r.timers.filter(function (t) { return t.ms === 2000; }).pop().f();
  await r.ticks();
  assert.equal(r.id("rec-usage").textContent, "1.5 KiB used, 1000 B free of 2.5 KiB");
});

test("page: recovery save: a size that is no whole number is not sent; a refusal is shown", async () => {
  const r = await recovery(recCfg);
  r.field("rec-form", "rec_cap").value = "";
  await r.fire(r.id("rec-form"), "submit");
  assert.deepEqual(sent(r), []);
  assert.match(r.id("rec-error").textContent, /whole number/);
  r.field("rec-form", "rec_cap").value = "5";
  r.answers["/api/recovery"] = { __status: 400, error: "size out of range" };
  await r.fire(r.id("rec-form"), "submit");
  assert.equal(r.id("rec-error").textContent, "size out of range");
});

test("page: recovery: one Save sends a password typed and keys changed, with scp/sftp ticked only", async () => {
  const on = Object.assign({}, recCfg, { sftp_enabled: true });
  const r = await recovery(on, { "/api/recovery/sftp-password": on, "/api/recovery/sftp-keys": on });
  const save = async function () { r.calls.length = 0; await r.fire(r.id("rec-form"), "submit"); return sent(r).map(function (c) { return [c.url, JSON.parse(c.body)]; }); };
  assert.equal(r.id("rec-account").hidden, false);
  assert.deepEqual((await save()).map(function (c) { return c[0]; }), ["/api/recovery"], "nothing typed, nothing sent");
  r.field("rec-form", "rec_password").value = "correct horse";
  r.field("rec-form", "rec_keys").value = "ssh-ed25519 AAAA one\n\nssh-ed25519 BBBB two\n";
  assert.deepEqual((await save()).slice(1), [["/api/recovery/sftp-password", { password: "correct horse" }],
    ["/api/recovery/sftp-keys", { keys: ["ssh-ed25519 AAAA one", "", "ssh-ed25519 BBBB two", ""] }]]);
  assert.equal(r.field("rec-form", "rec_password").value, "", "cleared once set");
  assert.equal(r.id("rec-state").textContent, "Saved.");
  // a refusal after the settings: said so, and what was typed stays
  r.answers["/api/recovery/sftp-password"] = { __status: 400, error: "too short" };
  r.field("rec-form", "rec_password").value = "x";
  await save();
  assert.equal(r.id("rec-error").textContent, "Not all of it was saved: too short");
  assert.equal(r.field("rec-form", "rec_password").value, "x");
  // unticked: hidden, and not sent
  r.field("rec-form", "rec_sftp").checked = false;
  await r.fire(r.field("rec-form", "rec_sftp"), "change");
  assert.equal(r.id("rec-account").hidden, true);
  assert.equal((await save()).length, 1);
  assert.deepEqual(r.errors, []);
});

test("page: recovery upload: too big is not sent; a dropped connection is explained; a good one is listed", async () => {
  const r = await recovery(recCfg);
  const file = r.id("rec-upload-file");
  file.files = [{ name: "big.bin", size: 1001 }];
  await r.fire(file, "change");
  assert.equal(r.id("rec-upload").disabled, false);
  await r.fire(r.id("rec-upload"), "click");
  assert.deepEqual(sent(r), []);
  assert.match(r.id("rec-file-error").textContent, /1001 B.*1000 B free/);
  file.files = [{ name: "ok.bin", size: 1000 }];
  await r.fire(file, "change");
  const real = r.ctx.fetch;
  r.ctx.fetch = async function (url, opts) {
    if (opts && opts.method === "POST") throw new TypeError("Failed to fetch");
    return real(url, opts);
  };
  r.calls.length = 0;
  await r.fire(r.id("rec-upload"), "click");
  assert.equal(r.id("rec-file-error").textContent, "Upload failed: the store may be full.");
  const last = r.calls.map(function (c) { return c.url; });
  assert.ok(last.filter(function (u) { return u === "/api/recovery"; }).length >= 2, "usage asked again after: " + last);
  r.ctx.fetch = real;
  r.calls.length = 0;
  await r.fire(r.id("rec-upload"), "click");
  const posts = sent(r);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].url, "/api/recovery/files");
  assert.equal(posts[0].body.parts[0][0], "file");
  assert.equal(posts[0].body.parts[0][2], "ok.bin");
  assert.equal(r.id("rec-file-note").textContent, "Uploaded ok.bin.");
  assert.ok(r.calls.some(function (c) { return c.method === "GET" && c.url === "/api/recovery/files"; }));
  assert.deepEqual(r.errors, []);
});

// The form may be saved only once it holds the unit's setting: before that it would turn things
// off, and its empty keys box would clear the stored keys.
test("page: recovery form cannot be saved before they are filled", async () => {
  const answers = { "/api/recovery": recCfg, "/api/recovery/files": recFiles, "/api/recovery/sftp-keys": recCfg };
  const r = await run("recovery-tftp", null, answers);
  const id = function (x) { return r.doc.getElementById(x); };
  const ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = async function (node, ev) {
    (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); });
    await ticks();
  };
  const buttons = function () { return [id("rec-form").querySelector("button[type=submit]")]; };
  // The setting has not come yet (the unit is slow to answer).
  const real = r.ctx.fetch;
  let release = null;
  r.ctx.fetch = function (url, opts) {
    if (String(url) === "/api/recovery" && !(opts && opts.method && opts.method !== "GET")) {
      return new Promise(function (resolve) { release = function () { resolve(real(url, opts)); }; });
    }
    return real(url, opts);
  };
  await fire(id("settings-open"), "click");
  assert.ok(release, "the setting was asked for");
  buttons().forEach(function (b) { assert.equal(b.disabled, true, "a submit button is enabled before the form is filled"); });
  await fire(id("rec-form"), "submit");
  assert.deepEqual(r.calls.filter(function (c) { return c.method !== "GET"; }), [], "a form was saved before it was filled");
  // The setting comes, the files do not yet: the forms are filled and may be saved.
  let releaseFiles = null;
  r.ctx.fetch = function (url, opts) {
    if (String(url) === "/api/recovery/files") return new Promise(function (resolve) { releaseFiles = function () { resolve(real(url, opts)); }; });
    return real(url, opts);
  };
  release();
  await ticks();
  assert.ok(releaseFiles, "the files were asked for");
  assert.equal(r.doc.getElementById("rec-form").elements.namedItem("rec_keys").value, "ssh-ed25519 AAAA a, b", "the keys are not shown while the files are asked for");
  buttons().forEach(function (b) { assert.equal(b.disabled, false, "a submit button stays disabled once the form is filled"); });
  await fire(id("rec-form"), "submit");
  const puts = r.calls.filter(function (c) { return c.method === "PUT"; });
  assert.equal(puts.length, 1);
  assert.equal(puts[0].url, "/api/recovery", "the stored keys were touched");
  releaseFiles();
  await ticks();
  assert.deepEqual(r.errors, []);
});

// The terminal's library is not part of the page (xterm.js is most of its bytes): the strip
// is drawn without it, and it is loaded when the first port opens, its style before the
// page's own, its scripts in order, each with the static files' version. The pane says so
// meanwhile, and connects once the scripts have run; a library that fails to load can be
// tried again from the pane.
test("page: the terminal's library is loaded when a port opens, not with the page", async () => {
  const tmpl = read("web/templates/console.html");
  for (const f of ["xterm.js", "xterm.css", "addon-fit.js", "termtools.js"]) assert.ok(tmpl.indexOf(f) < 0, "the page names " + f);
  assert.match(tmpl, /<script src="\/static\/first\.js\?v=\{\{\.Assets\}\}" async><\/script>/);
  assert.match(tmpl, /<body [^>]*data-assets="\{\{\.Assets\}\}"/);
  const r = await run("", [port1], undefined, { noTerm: true });
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  assert.deepEqual(r.errors, []);
  const head = r.doc.head;
  const url = function (k) { return k.tag === "script" ? k.src : k.href; };
  const added = function () { return head.kids.filter(function (k) { return (k.tag === "script" || k.tag === "link") && /xterm|addon-fit|termtools/.test(url(k)); }); };
  assert.ok(r.doc.querySelector("#strip .tile"), "the strip is drawn without the library");
  assert.deepEqual(added(), [], "nothing of the terminal's loaded with the page");
  fire(r.doc.querySelector("#strip .tile .open"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const files = added();
  assert.deepEqual(files.map(url), ["/static/term/vendor/xterm.css?v=0123456789abcdef",
    "/static/term/vendor/xterm.js?v=0123456789abcdef", "/static/term/vendor/addon-fit.js?v=0123456789abcdef", "/static/term/termtools.js?v=0123456789abcdef"]);
  assert.equal(files[0].rel, "stylesheet");
  files.slice(1).forEach(function (sc) { assert.equal(sc.async, false, sc.src + " runs in order"); });
  assert.equal(r.doc.querySelector("#panes .status").textContent, "loading the terminal…");
  assert.deepEqual(r.sockets, [], "no connection before the terminal is there");
  // the scripts arrive and run
  r.ctx.Terminal = ghost(); r.ctx.FitAddon = ghost(); r.ctx.SLCTerm = ghost();
  files.slice(1).forEach(function (sc) { sc.onload(); });
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.sockets, ["wss://unit/ws/port/1"], "connected once the terminal is there");
  assert.equal(r.doc.querySelector("#panes .status").textContent, "connecting…");
});

test("page: a terminal library that does not load can be tried again from the pane", async () => {
  const r = await run("", [port1], undefined, { noTerm: true });
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  const scripts = function () { return r.doc.head.kids.filter(function (k) { return k.tag === "script" && /xterm\.js/.test(k.src || ""); }); };
  fire(r.doc.querySelector("#strip .tile .open"), "click");
  await ticks();
  scripts()[0].onerror();
  await ticks();
  assert.deepEqual(r.errors, []);
  const st = r.doc.querySelector("#panes .status");
  assert.equal(st.textContent, "the terminal could not be loaded · try again");
  fire(st, "click");
  await ticks();
  assert.equal(scripts().length, 2, "loaded again");
  assert.equal(st.textContent, "loading the terminal…");
  assert.deepEqual(r.sockets, []);
});

// first.js asks for the ports as the page starts; console.js's first poll takes that answer
// rather than asking again.
test("page: the first poll takes first.js's answer", async () => {
  const count = function (r) { return r.requests.filter(function (u) { return u === "/api/ports"; }).length; };
  const plain = await run("", [port1]);
  const early = await run("", [port1], undefined, { firstPorts: [port1] });
  assert.deepEqual(early.errors, []);
  assert.ok(early.doc.querySelector("#strip .tile"), "the strip is drawn from it");
  assert.equal(count(early), count(plain) - 1);
});

// The strip's two views (the button beside the panes' views): full by default; compact shows
// the port's number or the system's ID alone, the details in the title; the choice is kept
// in the browser, and a click on a compact tile opens the port as before.
test("page: the strip's compact view, kept per browser", async () => {
  const tmpl = read("web/templates/console.html");
  const bar = /<div class="views" role="group" aria-label="View">([\s\S]*?)<\/div>/.exec(tmpl)[1];
  assert.match(bar, /<button type="button" class="view" id="strip-mode" aria-pressed="false" aria-controls="strip" aria-label="Compact port icons"/,
    "the button is on the views' bar");
  const kept = {};
  const store = { getItem(k) { return k in kept ? kept[k] : null; }, setItem(k, v) { kept[k] = String(v); }, removeItem(k) { delete kept[k]; } };
  const sys = Object.assign({}, port1, { n: 101, kind: "system", name: "core-sw", label: "core-sw", host: "10.0.0.2" });
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  let r = await run("", [port1, sys], undefined, { store });
  assert.deepEqual(r.errors, []);
  const btn = r.doc.getElementById("strip-mode");
  const strip = r.doc.getElementById("strip");
  assert.equal(strip.dataset.view, "full", "full by default");
  assert.equal(btn.getAttribute("aria-pressed"), "false");
  const tiles = r.doc.querySelectorAll("#strip .tile");
  assert.deepEqual(tiles.map(function (t) { return t.querySelector(".num").textContent; }), ["1", "NET-A"]);
  assert.match(tiles[1].querySelector(".open").title, /^NET-A · core-sw\n/, "the details are in the title");
  const views = function () { return r.doc.querySelectorAll(".view[data-view]").map(function (v) { return v.getAttribute("aria-pressed"); }).join(); };
  const before = views();
  fire(btn, "click");
  assert.equal(strip.dataset.view, "compact");
  assert.equal(btn.getAttribute("aria-pressed"), "true");
  assert.equal(btn.textContent, "▦");
  assert.equal(kept["con-ng.strip"], "compact");
  // the panes' views are not touched by it
  assert.equal(views(), before);
  // a click on a tile opens the port, as before
  fire(tiles[0].querySelector(".open"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.ok(r.doc.querySelector("#panes .pane"), "the port opened");
  // the next visit keeps it; a click goes back to full
  r = await run("", [port1, sys], undefined, { store });
  assert.equal(r.doc.getElementById("strip").dataset.view, "compact");
  assert.equal(r.doc.getElementById("strip-mode").getAttribute("aria-pressed"), "true");
  fire(r.doc.getElementById("strip-mode"), "click");
  assert.equal(r.doc.getElementById("strip").dataset.view, "full");
  assert.equal(kept["con-ng.strip"], "full");
  assert.deepEqual(r.errors, []);
});

// While the terminal's library loads: a second port shares the one load (one set of
// scripts) and both get their terminal; a port closed meanwhile gets none; View says it
// waits; Keys, watch and ⚙ work without it.
test("page: ports opened and closed while the terminal's library loads", async () => {
  const port2 = Object.assign({}, port1, { n: 2, name: "rtr-b", label: "rtr-b" });
  const port3 = Object.assign({}, port1, { n: 3, name: "rtr-c", label: "rtr-c" });
  const r = await run("", [port1, port2, port3], undefined, { noTerm: true });
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  const tiles = r.doc.querySelectorAll("#strip .tile");
  tiles.forEach(function (t) { fire(t.querySelector(".open"), "click"); });
  await ticks();
  assert.deepEqual(r.errors, []);
  const scripts = r.doc.head.kids.filter(function (k) { return k.tag === "script" && /\/static\/term\//.test(k.src || ""); });
  assert.equal(scripts.length, 3, "one set of scripts for three ports");
  assert.equal(r.doc.head.kids.filter(function (k) { return k.tag === "link" && /xterm\.css/.test(k.href || ""); }).length, 1);
  const panes = r.doc.querySelectorAll("#panes .pane");
  assert.equal(panes.length, 3);
  const btn = function (pane, text) { return pane.querySelectorAll(".pbtns button").filter(function (b) { return b.textContent === text; })[0]; };
  const view = btn(panes[0], "View ▾");
  assert.equal(view.disabled, true, "View waits for the terminal");
  // Keys, watch and the gear before the library
  fire(btn(panes[0], "👁"), "click");
  fire(btn(panes[0], "⚙"), "click");
  fire(btn(panes[0], "Keys ▾"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  // port 3 closed before the library arrives
  fire(btn(panes[2], "×"), "click");
  let made = 0;
  r.ctx.Terminal = function () { made++; return ghost(); };
  r.ctx.FitAddon = ghost(); r.ctx.SLCTerm = ghost();
  scripts.forEach(function (sc) { sc.onload(); });
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.equal(made, 2, "a terminal for each port still open");
  assert.deepEqual(r.sockets.sort(), ["wss://unit/ws/port/1", "wss://unit/ws/port/2"]);
  assert.equal(view.disabled, false, "View works once the terminal is there");
});

// A load that stalls is given up after 30 s, and can be tried again; a retry fetches only
// the scripts that did not arrive, and adds no second xterm.css.
test("page: a stalled terminal library times out; a retry fetches only what is missing", async () => {
  const r = await run("", [port1], undefined, { noTerm: true });
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  const scripts = function () { return r.doc.head.kids.filter(function (k) { return k.tag === "script" && /\/static\/term\//.test(k.src || ""); }); };
  const css = function () { return r.doc.head.kids.filter(function (k) { return k.tag === "link" && /xterm\.css/.test(k.href || ""); }).length; };
  const before = r.timers.length;
  fire(r.doc.querySelector("#strip .tile .open"), "click");
  await ticks();
  scripts()[0].onload(); // xterm.js arrives; the others stall
  const wait = r.timers.slice(before).filter(function (t) { return t.ms === 30000 && !t.every; });
  assert.equal(wait.length, 1, "a 30 s limit on the load");
  wait[0].f();
  await ticks();
  assert.deepEqual(r.errors, []);
  const st = r.doc.querySelector("#panes .status");
  assert.equal(st.textContent, "the terminal could not be loaded · try again");
  fire(st, "click");
  await ticks();
  assert.deepEqual(scripts().slice(3).map(function (k) { return k.src; }),
    ["/static/term/vendor/addon-fit.js?v=0123456789abcdef", "/static/term/termtools.js?v=0123456789abcdef"], "only the missing scripts again");
  assert.equal(css(), 1, "one xterm.css");
  r.ctx.Terminal = ghost(); r.ctx.FitAddon = ghost(); r.ctx.SLCTerm = ghost();
  scripts().slice(3).forEach(function (sc) { sc.onload(); });
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.sockets, ["wss://unit/ws/port/1"]);
});

// A strip view kept as something else is full; a browser whose storage throws still
// switches (for the page's life).
test("page: the strip's view with a bad kept value, and with a storage that throws", async () => {
  const odd = { getItem() { return "sideways"; }, setItem() { }, removeItem() { } };
  let r = await run("", [port1], undefined, { store: odd });
  assert.deepEqual(r.errors, []);
  assert.equal(r.doc.getElementById("strip").dataset.view, "full");
  const broken = { getItem() { throw new Error("denied"); }, setItem() { throw new Error("denied"); }, removeItem() { throw new Error("denied"); } };
  r = await run("", [port1], undefined, { store: broken });
  assert.equal(r.doc.getElementById("strip").dataset.view, "full");
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  fire(r.doc.getElementById("strip-mode"), "click");
  assert.equal(r.doc.getElementById("strip").dataset.view, "compact");
  assert.ok(r.doc.querySelector("#strip .tile"), "the strip is drawn");
  assert.deepEqual(r.errors, []);
});

// A start that is not good: said to everyone, held by an administrator.
test("page: a start that is not good", async () => {
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const bad = { uptime: "11m", start: { state: "restart", missing: "the SSH server", why: "", in: 40 } };
  const r = await run("", [], { "/api/status": bad });
  await ticks();
  const e = function (id) { return r.doc.getElementById(id); };
  assert.deepEqual(r.errors, []);
  assert.equal(e("start").hidden, false);
  assert.ok(e("start-text").textContent.indexOf("Missing: the SSH server. The unit restarts by itself in about 40 s") >= 0, e("start-text").textContent);
  assert.equal(e("start-hold").hidden, false);
  e("start-hold").listeners.click.forEach(function (f) { f({}); });
  await ticks();
  assert.ok(r.requests.indexOf("/api/power/hold") >= 0, "not asked for: " + r.requests);
  const good = await run("", [], { "/api/status": { uptime: "11m" } });
  await ticks();
  assert.equal(good.doc.getElementById("start").hidden, true);
});

// The front panel (owner, 2026-12-22): the banner of what it is doing, for everyone, and its
// two settings in Settings › Backup, saved as soon as one is changed.
test("page: front-panel", async () => {
  const held = { event: { action: "factory reset", state: "holding", text: "Factory reset in 3 s", left: 3, at: "2026-12-22T10:00:00Z" } };
  const r = await run("backup panel", [], { "/api/panel/event": held, "/api/panel": { factory_reset: false, reset_users: true } });
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  assert.deepEqual(r.errors, []);
  assert.ok(r.requests.indexOf("/api/panel/event") >= 0, "the banner is polled: " + r.requests);
  assert.ok(r.timers.some(function (t) { return t.every && t.ms === 3000; }), "every 3 s");
  const banner = r.doc.getElementById("fp-banner");
  assert.equal(banner.hidden, false);
  assert.equal(r.doc.getElementById("fp-banner-text").textContent, "Front panel: Factory reset in 3 s");
  // the settings: read when Settings opens on the tab Restart and reset, saved whole on a change
  assert.equal(r.calls.filter(function (c) { return c.url === "/api/panel"; }).length, 0, "not read before the tab opens");
  r.ctx.SLCSettings.open("power");
  await ticks();
  assert.deepEqual(r.errors, []);
  const fr = r.doc.getElementById("fp-factory-reset"), ru = r.doc.getElementById("fp-reset-users");
  assert.equal(fr.checked, false);
  assert.equal(ru.checked, true);
  ru.checked = false;
  fire(ru, "change");
  await ticks();
  const put = r.calls.filter(function (c) { return c.url === "/api/panel" && c.method === "PUT"; });
  assert.equal(put.length, 1);
  assert.deepEqual(JSON.parse(put[0].body), { factory_reset: false, reset_users: false, restart: true });
  assert.equal(r.doc.getElementById("fp-error").hidden, true);

  // The unit stops answering once the reset runs (con-reset stops the service, the unit
  // restarts, a users reset ends the session): the banner stays, saying so. A cancel is not
  // kept that way, and an answer of nothing going on clears it.
  const ans = { "/api/panel/event": { event: { action: "factory reset", state: "running",
    text: "Factory reset: restarting with factory settings. Do not power off." } } };
  const rr = await run("backup panel", [], ans);
  const poll3 = rr.timers.filter(function (t) { return t.every && t.ms === 3000; })[0];
  const shown = function () { return rr.doc.getElementById("fp-banner").hidden ? "" : rr.doc.getElementById("fp-banner-text").textContent; };
  assert.match(shown(), /restarting with factory settings/);
  for (const lost of ["__unreachable", { __status: 502, error: "x" }, { __status: 401 }]) {
    ans["/api/panel/event"] = lost;
    await poll3.f();
    await ticks();
    assert.match(shown(), /restarting with factory settings.*\(The unit is not answering: it may be restarting\.\)$/, JSON.stringify(lost));
  }
  ans["/api/panel/event"] = { event: null };
  await poll3.f();
  await ticks();
  assert.equal(shown(), "");
  ans["/api/panel/event"] = { event: { action: "reset users", state: "cancelled", text: "Released: reset users cancelled" } };
  await poll3.f();
  await ticks();
  assert.equal(shown(), "Front panel: Released: reset users cancelled");
  ans["/api/panel/event"] = "__unreachable";
  await poll3.f();
  await ticks();
  assert.equal(shown(), "", "a cancel kept while the unit does not answer");
  assert.deepEqual(rr.errors, []);

  // Nothing going on: no banner.
  const q = await run("backup panel", [], { "/api/panel/event": { event: null } });
  assert.deepEqual(q.errors, []);
  assert.equal(q.doc.getElementById("fp-banner").hidden, true);
  // A refused save says why and reads the settings again.
  const e = await run("backup panel", [], { "/api/panel": { __status: 403, error: "only an administrator may manage users" } });
  fire(e.doc.getElementById("settings-open"), "click");
  await ticks();
  fire(e.doc.getElementById("fp-factory-reset"), "change");
  await ticks();
  assert.deepEqual(e.errors, []);
  assert.equal(e.doc.getElementById("fp-error").hidden, false);
  assert.match(e.doc.getElementById("fp-error").textContent, /administrator/);

  // Not offered: neither the banner nor the settings, never asked.
  const o = await run("backup");
  assert.deepEqual(o.errors, []);
  assert.equal(o.doc.getElementById("fp-banner"), null);
  assert.equal(o.doc.getElementById("fp-factory-reset"), null);
  assert.deepEqual(o.requests.filter(function (u) { return /^\/api\/panel/.test(u); }), []);
});

// Users › Passwords: the password policy.
test("page: password policy: filled, saved whole, a bad number not sent", async () => {
  const policy = { min_length: 10, classes: 2, max_age_days: 90, history: 3, set: true };
  const bob = { name: "bob", role: "user", ports: null, watch: [], manage: [], keys: [], must_change: false, password_expired: true };
  const r = await run("password-policy", null, { "/api/password-policy": policy, "/api/users": [bob] });
  const ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = async function (n, ev) { (n.listeners[ev] || []).forEach(function (f) { f({ preventDefault() { }, target: n }); }); await ticks(); };
  await fire(r.doc.getElementById("users-open"), "click");
  assert.deepEqual(r.errors, []);
  assert.ok(r.doc.getElementById("users-list").textContent.indexOf("password expired") >= 0);
  const form = r.doc.getElementById("policy-form");
  const field = function (k) { return form.elements.namedItem(k); };
  assert.equal(String(field("max_age_days").value), "90");
  field("history").value = "99";
  await fire(form, "submit");
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "PUT"; }), []);
  assert.equal(r.doc.getElementById("policy-error").textContent, "The recent passwords refused: a whole number, 0 to 10.");
  field("history").value = "5";
  await fire(form, "submit");
  const put = r.calls.filter(function (c) { return c.method === "PUT"; });
  assert.deepEqual(put.map(function (c) { return [c.url, JSON.parse(c.body)]; }), [["/api/password-policy", { min_length: 10, classes: 2, max_age_days: 90, history: 5 }]]);
});

test("page: a user with the name of one of the unit's own accounts: said, with what to do", async () => {
  const user = function (name, more) { return Object.assign({ name: name, role: "admin", ports: null, watch: [], manage: [], keys: [], must_change: false }, more); };
  const r = await run("network", null, { "/api/users": [user("alice"), user("uplink", { left_out: true })] });
  (r.doc.getElementById("users-open").listeners.click || []).forEach(function (f) { f({ preventDefault() { } }); });
  for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); });
  assert.deepEqual(r.errors, []);
  const text = r.doc.getElementById("users-list").textContent;
  assert.equal(text.split("web UI only").length, 2);
  assert.ok(text.indexOf("web UI only") > text.indexOf("uplink"));
  assert.match(text, /no login by SSH or at the serial console\. Make a user with another name in its place, then delete this one\./);
});

test("page: password policy not offered: no tab, no request", async () => {
  const r = await run("network");
  assert.equal(r.doc.querySelector("#users [data-tab=policy]"), null);
  assert.deepEqual(r.requests.filter(function (u) { return /password-policy/.test(u); }), []);
});

// Settings › Backup: copies on a server.
const offboxCfg = { schedule: "daily", at: "02:30", weekday: 0, method: "sftp", host: "192.0.2.7", port: 22, user: "store", dir: "units",
  host_key: "ssh-ed25519 AAAA", keep: 14, fingerprint: "SHA256:abc", password_set: true, public_key: "", running: false,
  last_try: 0, last_ok: 0, error: "", copies: 0, left_out: ["one thing", "another"] };

test("page: off-box backup: the setting, the host key accepted by a person, no secret sent back", async () => {
  const url = "/api/backup/offbox";
  const answers = { [url]: offboxCfg, [url + "/hostkey"]: { host_key: "ecdsa-sha2-nistp384 BBBB", fingerprint: "SHA256:new" }, "/api/panel": { factory_reset: true, reset_users: false } };
  const r = await run("backup offbox-backup panel", null, answers);
  const ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
  const id = function (x) { return r.doc.getElementById(x); };
  const fire = async function (n, ev) { (n.listeners[ev] || []).forEach(function (f) { f({ preventDefault() { }, target: n }); }); await ticks(); };
  await fire(id("settings-open"), "click");
  r.doc.querySelectorAll("#setup [data-tab=backup]").forEach(function (b) { fire(b, "click"); });
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.equal(id("ob-leftout").textContent, "one thing; another.");
  assert.equal(id("ob-pw-state").textContent, "(one is set)");
  assert.equal(id("ob-last").textContent, "No copy has been sent yet.");
  assert.deepEqual([id("ob-at").hidden, id("ob-day").hidden], [false, true], "daily: a time, no day");
  const field = function (k) { return id("ob-form").elements.namedItem(k); };
  // another server: its key is asked for again
  field("host").value = "192.0.2.8";
  await fire(field("host"), "change");
  assert.equal(id("ob-hostkey").textContent, "none accepted");
  await fire(id("ob-fetch"), "click"); // confirm() says no
  assert.equal(id("ob-hostkey").textContent, "none accepted");
  r.ctx.confirm = function () { return true; };
  await fire(id("ob-fetch"), "click");
  const put = r.calls.filter(function (c) { return c.method === "PUT"; });
  assert.deepEqual(put.map(function (c) { return [c.url, JSON.parse(c.body)]; }), [[url, { schedule: "daily", at: "02:30", weekday: 0,
    method: "sftp", host: "192.0.2.8", port: 22, user: "store", dir: "units", host_key: "ecdsa-sha2-nistp384 BBBB", keep: 14 }]], "an accepted key is kept at once");
  // Save sends a password typed as well; one refused is said, and stays typed
  field("schedule").value = "off";
  await fire(field("schedule"), "change");
  assert.deepEqual([id("ob-at").hidden, id("ob-day").hidden], [true, true]);
  answers[url + "/password"] = { __status: 400, error: "too long" };
  field("ob_password").value = "word";
  await fire(id("ob-form"), "submit");
  assert.equal(id("ob-error").textContent, "Saved, but not the password: too long");
  assert.equal(field("ob_password").value, "word");
  answers[url + "/password"] = offboxCfg;
  r.calls.length = 0;
  await fire(id("ob-form"), "submit");
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "PUT"; }).map(function (c) { return c.url; }), [url, url + "/password"]);
  assert.equal(id("ob-state").textContent, "Saved, with the password.");
  assert.equal(field("ob_password").value, "");
});

test("offboxLast", () => {
  const L = require("../../webterm/term/logic.js");
  const say = (o) => L.offboxLast(Object.assign({ running: false, last_try: 0, last_ok: 0, error: "", copies: 0 }, o), String);
  assert.equal(say({ running: true }), "Sending a copy...");
  assert.equal(say({ last_try: 5, last_ok: 5, copies: 1 }), "Sent 5; 1 copy there.");
  assert.equal(say({ last_try: 9, last_ok: 5, copies: 2, error: "no route." }), "The last try, 9, failed: no route. The last copy that arrived: 5; 2 copies there.");
  assert.equal(say({ last_try: 9, error: "no route" }), "The last try, 9, failed: no route");
  assert.equal(say({ last_try: 9, last_ok: 9, copies: 3, error: "x" }), "Sent 9, but older copies could not be removed: x");
});

// Settings › Update: the images to the bank not running, then the restart.
test("page: update: both images with their sums, the restart only when both are written", async () => {
  const sum = "ab".repeat(32), sys = "ef".repeat(32);
  const st = { running: 2, target: 1, next: 2, version: "con-ng 1", kernel: null, rootfs: null, ready: false, last: { busy: false, kind: "", size: 0, sent: 0, text: "", error: "" } };
  const w = { bank: 1, sha256: sum, size: 5, at: 1 };
  const answers = { "/api/update": st, ["/api/update/kernel?sha256=" + sum + "&with=" + sys]: Object.assign({}, st, { kernel: w }),
    ["/api/update/rootfs?sha256=" + sys + "&with=" + sum]: Object.assign({}, st, { kernel: w, rootfs: w, ready: true }), "/api/update/restart": { bank: 1, text: "x" } };
  const r = await run("update", null, answers);
  const ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
  const id = function (x) { return r.doc.getElementById(x); };
  const fire = async function (n, ev) { (n.listeners[ev] || []).forEach(function (f) { f({ preventDefault() { }, target: n }); }); await ticks(); };
  await fire(id("settings-open"), "click");
  assert.deepEqual(r.errors, []);
  assert.equal(id("up-state").textContent, "Running con-ng 1 from bank 2. An update is written to bank 1.");
  assert.equal(id("up-restart").disabled, true);
  const field = function (k) { return id("up-form").elements.namedItem(k); };
  field("kernel").files = [{ name: "uImage" }];
  field("rootfs").files = [{ name: "system.squashfs" }];
  field("kernel_sha256").value = sum.toUpperCase() + " ";
  field("rootfs_sha256").value = "abcd";
  r.ctx.confirm = function () { return true; };
  const sentNow = function () { return r.calls.filter(function (c) { return c.method !== "GET"; }).map(function (c) { return c.method + " " + c.url; }); };
  await fire(id("up-form"), "submit");
  assert.deepEqual(sentNow(), [], "a bad sum is not sent");
  assert.match(id("up-error").textContent, /system\.squashfs/);
  field("rootfs").files = [];
  field("rootfs_sha256").value = "";
  await fire(id("up-form"), "submit");
  assert.deepEqual(sentNow(), [], "one image alone needs the other's sum too");
  assert.match(id("up-error").textContent, /system/);
  field("rootfs").files = [{ name: "system.squashfs" }];
  field("rootfs_sha256").value = sys;
  await fire(id("up-form"), "submit");
  assert.deepEqual(sentNow(), ["PUT /api/update/kernel?sha256=" + sum + "&with=" + sys, "PUT /api/update/rootfs?sha256=" + sys + "&with=" + sum]);
  assert.equal(id("up-restart").disabled, false);
  assert.equal(id("up-rootfs-state").textContent, "(written to bank 1, SHA-256 abababababab...)");
  await fire(id("up-restart"), "click");
  assert.equal(sentNow()[2], "POST /api/update/restart");
  // Joined network sockets, and a system there that runs one alone: a second yes.
  answers["/api/update/restart"] = { __status: 409, error: "It runs eth0 alone.", one_socket: true };
  answers["/api/update/restart?one_socket=1"] = { bank: 1, text: "x" };
  id("up-restart").disabled = false;
  await fire(id("up-restart"), "click");
  assert.deepEqual(sentNow().slice(3), ["POST /api/update/restart", "POST /api/update/restart?one_socket=1"]);
  assert.match(id("up-note").textContent, /restarting into bank 1/);
  assert.deepEqual(r.errors, []);
});

test("page: update: a refused kernel stops there", async () => {
  const sum = "cd".repeat(32);
  const st = { running: 1, target: 2, next: 1, version: "v", kernel: null, rootfs: null, ready: false, last: { busy: false } };
  const r = await run("update", null, { "/api/update": st, ["/api/update/kernel?sha256=" + sum + "&with=" + sum]: { __status: 400, error: "REFUSED: no" } });
  const ticks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
  const id = function (x) { return r.doc.getElementById(x); };
  const fire = async function (n, ev) { (n.listeners[ev] || []).forEach(function (f) { f({ preventDefault() { }, target: n }); }); await ticks(); };
  await fire(id("settings-open"), "click");
  ["kernel", "rootfs"].forEach(function (k) {
    id("up-form").elements.namedItem(k).files = [{ name: k }];
    id("up-form").elements.namedItem(k + "_sha256").value = sum;
  });
  r.ctx.confirm = function () { return true; };
  await fire(id("up-form"), "submit");
  assert.equal(r.calls.filter(function (c) { return c.method === "PUT"; }).length, 1);
  assert.equal(id("up-error").textContent, "kernel: REFUSED: no");
  assert.equal(id("up-write").disabled, false);
});

// Settings › Update on a unit whose flash holds one image: sent, checked, then written.
test("page: update-image: sent with its sum, the write asked with who is on the ports", async () => {
  const sum = "ab".repeat(32);
  const st = { busy: "", looking: false, restarting: false, size: 0, sent: 0, booted: "flash", flash: "con-ng", flash_version: "con-ng 1",
    second: "con-ng 1", previous: "", trial: false, confirmed: true, drive: true, ready: null, error: "" };
  const checking = Object.assign({}, st, { busy: "check" });
  const ready = Object.assign({}, st, { ready: { version: "con-ng 2", sha256: sum, size: 5, where: "drive" } });
  const answers = { "/api/update/image": st, ["/api/update/image?sha256=" + sum]: checking,
    "/api/update/image/write": Object.assign({}, ready, { busy: "write" }) };
  const r = await run("update-image", null, answers);
  const ticks = async function () { for (let i = 0; i < 12; i++) await new Promise(function (x) { setImmediate(x); }); };
  const id = function (x) { return r.doc.getElementById("fw-" + x); };
  const fire = async function (n, ev) { (n.listeners[ev] || []).forEach(function (f) { f({ preventDefault() { }, target: n }); }); await ticks(); };
  const sentNow = function () { return r.calls.filter(function (c) { return c.method !== "GET"; }).map(function (c) { return c.method + " " + c.url; }); };
  await fire(r.doc.getElementById("settings-open"), "click");
  assert.deepEqual(r.errors, []);
  assert.equal(id("state").textContent, "Running con-ng 1 from the flash.");
  assert.equal(id("write").disabled, true);
  assert.equal(id("try").hidden, true);
  const field = function (k) { return id("form").elements.namedItem(k); };
  const file = function (b) { return { name: "image.bin", size: 5, slice: function () { return { arrayBuffer: async function () { return new Uint8Array(b).buffer; } }; } }; };
  field("image").files = [file([0x68, 0x73, 0x71, 0x73])];
  field("image_sha256").value = "abcd";
  await fire(id("form"), "submit");
  assert.match(id("error").textContent, /64 hexadecimal digits/);
  field("image_sha256").value = " " + sum.toUpperCase();
  await fire(id("form"), "submit");
  assert.match(id("error").textContent, /system image for the SLC/);
  assert.deepEqual(sentNow(), []);
  field("image").files = [file([0x45, 0x3d, 0xcd, 0x28])];
  await fire(id("form"), "submit");
  assert.deepEqual(sentNow(), ["PUT /api/update/image?sha256=" + sum]);
  assert.match(id("note").textContent, /The unit checks it/);
  assert.equal(id("write").disabled, true);
  answers["/api/update/image"] = ready;
  r.timers[r.timers.length - 1].f(); await ticks();
  assert.match(id("ready").textContent, /^Ready: con-ng 2/);
  assert.equal(id("write").disabled, false);
  assert.equal(id("try").hidden, false);
  let asked = "";
  r.ctx.confirm = function (t) { asked = t; return false; };
  await fire(id("write"), "click");
  assert.match(asked, /Every session ends/);
  assert.equal(sentNow().length, 1, "not agreed to: not written");
  r.ctx.confirm = function () { return true; };
  await fire(id("write"), "click");
  assert.equal(sentNow()[1], "POST /api/update/image/write");
  assert.equal(r.calls.filter(function (c) { return c.method === "POST"; })[0].body, JSON.stringify({ sha256: sum }));
  assert.equal(id("send").disabled, true);
  answers["/api/update/image"] = "__unreachable";
  r.timers[r.timers.length - 1].f(); await ticks();
  assert.match(id("note").textContent, /does not answer while it writes/);
  assert.deepEqual(r.errors, []);
});

// On an ACM7000 the image goes to the volume that does not run, and the way back is there.
test("page: update-copies: written to the other volume, then the restart, or back", async () => {
  const sum = "ab".repeat(32);
  const st = { busy: "", looking: false, restarting: false, size: 0, sent: 0, booted: "flash", flash: "con-ng", flash_version: "con-ng 1",
    confirmed: true, refuse: "", volume: 3, target: 5, next: 3, ready: null, error: "" };
  const ready = Object.assign({}, st, { ready: { version: "con-ng 2", sha256: sum, size: 5, where: "flash" } });
  const answers = { "/api/update/image": st, ["/api/update/image?sha256=" + sum]: ready, "/api/update/back": { bank: 5, why: "" },
    "/api/update/restart?back=1": { __status: 400, error: "volume 5 holds no whole con-ng" }, "/api/update/image/write": Object.assign({}, ready, { restarting: true }) };
  const r = await run("update-image update-copies", null, answers);
  const ticks = async function () { for (let i = 0; i < 16; i++) await new Promise(function (x) { setImmediate(x); }); };
  const id = function (x) { return r.doc.getElementById("fw-" + x); };
  const fire = async function (n, ev) { (n.listeners[ev] || []).forEach(function (f) { f({ preventDefault() { }, target: n }); }); await ticks(); };
  const sentNow = function () { return r.calls.filter(function (c) { return c.method !== "GET"; }).map(function (c) { return c.method + " " + c.url; }); };
  let asked = [];
  r.ctx.confirm = function (t) { asked.push(t); return true; };
  await fire(r.doc.getElementById("settings-open"), "click");
  assert.deepEqual(r.errors, []);
  assert.equal(id("state").textContent, "Running con-ng 1 from volume 3 of the flash.");
  assert.equal(id("send").textContent, "Send and write to volume 5");
  assert.equal(id("write").textContent, "Restart into volume 5");
  assert.equal(id("write").disabled, true);
  assert.equal(id("back").hidden, false);
  assert.equal(id("back-go").hidden, false);
  await fire(id("back-go"), "click");
  assert.match(asked[0], /the system that was there before in volume 5/);
  assert.deepEqual(sentNow(), ["POST /api/update/restart?back=1"]);
  assert.equal(id("error").textContent, "volume 5 holds no whole con-ng");
  id("form").elements.namedItem("image").files = [{ name: "acm7000-flash.img", size: 5, slice: function () { return { arrayBuffer: async function () { return new Uint8Array([0x45, 0x3d, 0xcd, 0x28]).buffer; } }; } }];
  id("form").elements.namedItem("image_sha256").value = sum;
  await fire(id("form"), "submit");
  assert.match(asked[1], /^Write to volume 5\? What is there now is replaced/);
  assert.match(id("ready").textContent, /^Written to volume 5/);
  assert.equal(id("back").hidden, true);
  assert.equal(id("try").hidden, true);
  assert.equal(id("write").disabled, false);
  // a system that does not know that the network sockets are joined: refused, until a second yes
  const write = answers["/api/update/image/write"];
  answers["/api/update/image/write"] = { __status: 409, error: "It runs eth0 alone.", one_socket: true };
  answers["/api/update/image/write?one_socket=1"] = write;
  await fire(id("write"), "click");
  assert.match(asked[2], /^Restart into con-ng 2 in volume 5\?/);
  assert.match(asked[3], /^It runs eth0 alone\. Restart all the same\?$/);
  assert.deepEqual(sentNow().slice(2), ["POST /api/update/image/write", "POST /api/update/image/write?one_socket=1"]);
  assert.match(id("note").textContent, /restarting/);
  answers["/api/update/image"] = "__unreachable";
  r.timers[r.timers.length - 1].f(); await ticks();
  assert.match(id("note").textContent, /which volume runs/);
  assert.equal(id("send").disabled, true);
  assert.deepEqual(r.errors, []);
});

test("page: update-image: a refused image says why, a flash in doubt is said", async () => {
  const sum = "cd".repeat(32);
  const st = { busy: "", booted: "flash", confirmed: true, flash: "unsure", flash_version: "", drive: false, second: "", previous: "", ready: null, error: "the flash did not keep what was written" };
  const r = await run("update-image", null, { "/api/update/image": st, ["/api/update/image?sha256=" + sum]: { __status: 507, error: "there is no room for the image" } });
  const ticks = async function () { for (let i = 0; i < 12; i++) await new Promise(function (x) { setImmediate(x); }); };
  const id = function (x) { return r.doc.getElementById("fw-" + x); };
  const fire = async function (n, ev) { (n.listeners[ev] || []).forEach(function (f) { f({ preventDefault() { }, target: n }); }); await ticks(); };
  await fire(r.doc.getElementById("settings-open"), "click");
  assert.match(id("doubt").textContent, /Do not restart/);
  assert.equal(id("error").textContent, "the flash did not keep what was written");
  id("form").elements.namedItem("image").files = [{ name: "image.bin", size: 5 }];
  id("form").elements.namedItem("image_sha256").value = sum;
  await fire(id("form"), "submit");
  assert.equal(id("error").textContent, "image.bin: there is no room for the image");
  assert.equal(id("send").disabled, false);
  assert.deepEqual(r.errors, []);
});

// The Opengear's front panel is its Erase button: the banner says the first press too, the
// fieldset has the factory reset alone in the button's words, and a save keeps the other
// setting as the unit has it.
test("page: front-panel, the Erase button", async () => {
  const armed = { event: { action: "factory reset", state: "armed", text: "Erase button pressed", left: 30, at: "2026-12-23T10:00:00Z" } };
  const r = await run("backup erase-button panel", [], { "/api/panel/event": armed, "/api/panel": { factory_reset: true, reset_users: false } });
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  assert.deepEqual(r.errors, []);
  assert.equal(r.doc.getElementById("fp-banner").hidden, false);
  assert.equal(r.doc.getElementById("fp-banner-text").textContent, "Erase button pressed", "the Opengear has no front panel");
  assert.equal(r.doc.getElementById("fp-reset-users"), null, "the button has no reset of the users");
  const needs = function (doc) { return doc.getElementById("power").all().map(function (n) { return n.dataset && n.dataset.needs; })
    .filter(function (n) { return /erase-button/.test(n || ""); }); };
  assert.equal(r.doc.querySelector("#backup #fp-factory-reset"), null, "not with the backup");
  assert.deepEqual(needs(r.doc), ["erase-button", "erase-button", "erase-button", "erase-button"], "the button's words, not the SLC's");
  assert.ok(read("web/templates/console.html").indexOf('<legend><span data-needs="!erase-button">Front panel</span><span data-needs="erase-button">Erase button</span></legend>') >= 0, "the box's title");
  assert.ok(read("web/templates/console.html").indexOf('id="fp-factory-reset"> <span data-needs="!erase-button">Front panel</span>' +
    '<span data-needs="erase-button">Erase button</span>: factory reset allowed ') >= 0, "the setting's name");
  r.ctx.SLCSettings.open("power");
  await ticks();
  const fr = r.doc.getElementById("fp-factory-reset");
  assert.equal(fr.checked, true);
  fr.checked = false;
  fire(fr, "change");
  await ticks();
  const put = r.calls.filter(function (c) { return c.url === "/api/panel" && c.method === "PUT"; });
  assert.equal(put.length, 1);
  assert.deepEqual(JSON.parse(put[0].body), { factory_reset: false, reset_users: false });
  assert.deepEqual(r.errors, []);
  // the SLC's page has its own words only
  const s = await run("backup panel", [], {});
  assert.deepEqual(needs(s.doc), ["!erase-button", "!erase-button", "!erase-button", "!erase-button", "!erase-button", "!erase-button"]);
});

test("page: a port's output to syslog: shown, saved, and the lines not sent said", async () => {
  const p = Object.assign({}, port1, { syslog: true, syslog_dropped: 12 });
  const r = await run("port-syslog", [p]);
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  fire(r.doc.querySelector("#strip .tile").querySelector(".gear"), "click");
  await ticks();
  assert.deepEqual(r.errors, []);
  const form = r.doc.getElementById("settings");
  assert.equal(form.elements.namedItem("syslog").checked, true);
  assert.match(r.doc.getElementById("syslog-dropped").textContent, /^12 lines were not sent/);
  form.elements.namedItem("syslog").checked = false;
  r.calls.length = 0;
  fire(form, "submit");
  await ticks();
  assert.deepEqual(r.errors, []);
  assert.equal(JSON.parse(r.calls.filter(function (c) { return c.method === "PUT"; })[0].body).syslog, false);
});

// The outside password check: a unit's warning about its setting is shown; a word of rights
// from the servers only where the unit takes them.
test("page: the AAA warning, and rights only where they are offered", async () => {
  const set = { mode: "tacacs", servers: ["a:300"], timeout_s: 3, transport: "tls", secret_set: false,
    tls: { cas: [], cert: "", names: [], expires: "", pending: false } };
  const rights = { on: false, admin: false, level: "use", ports: "", except: ["admin"] };
  for (const [more, text, hidden] of [[{ warning: "the last server" }, "Warning: the last server.", true], [{}, "", true], [{ rights }, "", false]]) {
    const r = await run("aaa", [], { "/api/aaa": Object.assign({}, set, more) });
    (r.doc.getElementById("users-open").listeners.click || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: {} }); });
    for (let i = 0; i < 10; i++) await new Promise(function (f) { setImmediate(f); });
    assert.deepEqual(r.errors, []);
    assert.equal(r.doc.getElementById("aaa-state").textContent, text);
    assert.equal(r.doc.getElementById("aaa-rights-word").hidden, hidden);
    assert.equal(r.doc.getElementById("aaa-rights").hidden, hidden);
  }
});

// LDAP: only where it is offered; the form, a save that asks, the test's steps, the directory now.
const aaaOff = { mode: "off", servers: [], timeout_s: 3, transport: "", secret_set: false, own: "", own_void: "",
  tls: { cas: ["CN=ca"], cert: "", names: [], expires: "", pending: false },
  ldap: { kind: "", encryption: "ldaps", account: "", password_set: false, base: "", filter: "", group: "", keys: false, key_field: "sshPublicKey", keep_hours: 24 } };
const ldapOff = { on: false, servers: [], refused: "", round_ago_s: -1, round_in_s: -1, fetching: false, in_doubt: [], left_out: [], people: [] };
const twoUsers = ["ann", "bob"].map(function (n) {
  return { name: n, role: n === "ann" ? "admin" : "user", ports: null, watch: [], manage: [], keys: [], systems: {}, must_change: false };
});

test("page: LDAP is nowhere without its offer", async () => {
  const set = Object.assign({}, aaaOff);
  delete set.ldap; delete set.own;
  const r = await run("aaa", [], { "/api/aaa": set, "/api/users": twoUsers });
  send(r.doc.getElementById("users-open"), "click");
  await settle();
  assert.deepEqual(r.errors, []);
  for (const id of ["ldap-state", "ldap-fields", "aaa-own", "ldap-test", "ldap-kind", "ldap-ca"]) assert.equal(r.doc.querySelector("#" + id), null, id);
  assert.equal(r.doc.querySelectorAll("#aaa-form select")[0].querySelectorAll("option").length, 3);
  assert.match(read("web/templates/console.html"), /<button data-tab="aaa" data-needs="aaa">Login servers<\/button>/, "one name on every unit");
  assert.equal(r.calls.filter(function (c) { return c.url === "/api/aaa/ldap"; }).length, 0);
});

test("page: LDAP switched on: ready-made values, the choice asked for, the body, a save without a test", async () => {
  const answers = { "/api/aaa": aaaOff, "/api/aaa/ldap": ldapOff, "/api/users": twoUsers };
  const r = await run("aaa ldap", [], answers);
  const form = r.doc.getElementById("aaa-form"), f = function (n) { return form.elements.namedItem(n); };
  send(r.doc.getElementById("users-open"), "click");
  await settle();
  f("mode").value = "ldap";
  send(f("mode"), "change");
  assert.equal(f("ldap_filter").value, "(&(objectCategory=person)(objectClass=user)(sAMAccountName={user}))");
  f("ldap_kind").value = "ipa";
  send(f("ldap_kind"), "change");
  assert.equal(f("ldap_key_field").value, "ipaSshPubKey");
  f("ldap_filter").value = "(uid={user})"; // one's own stays
  f("ldap_kind").value = "openldap";
  send(f("ldap_kind"), "change");
  assert.equal(f("ldap_filter").value, "(uid={user})");
  for (const [id, hidden] of [["aaa-tls", false], ["ldap-fields", false], ["aaa-unit-cert", true], ["aaa-ca-actions", true], ["aaa-secret", true], ["aaa-transport", true], ["aaa-own", false]]) {
    assert.equal(r.doc.getElementById(id).hidden, hidden, id);
  }
  f("servers").value = "ldap.example.org:636";
  f("ldap_account").value = " cn=a "; f("ldap_password").value = " p "; f("ldap_base").value = "dc=a"; f("ca").value = "PEM";
  assert.deepEqual(f("own").querySelectorAll("option").map(function (o) { return o.value; }), ["?", "", "ann"]);
  r.calls.length = 0;
  send(form, "submit");
  await settle();
  assert.equal(r.calls.length, 0, "saved without the choice");
  assert.match(r.doc.getElementById("aaa-state").textContent, /^Choose who always/);
  f("own").value = "ann";
  const asked = [];
  let yes = false;
  r.ctx.confirm = function (t) { asked.push(t); return yes; };
  answers["/api/aaa"] = Object.assign({ __status: 409, error: "No test.", untested: true }, aaaOff);
  send(form, "submit");
  await settle();
  const puts = function () { return r.calls.filter(function (c) { return c.method === "PUT"; }).map(function (c) { return JSON.parse(c.body); }); };
  assert.equal(puts().length, 1);
  const b = puts()[0];
  assert.deepEqual(b.ldap, { kind: "openldap", encryption: "ldaps", account: "cn=a", password: " p ", base: "dc=a", filter: "(uid={user})", group: "", keys: false, key_field: "sshPublicKey", keep_hours: 24 });
  assert.deepEqual([b.mode, b.ca, b.own, b.secret, b.transport, b.untested], ["ldap", "PEM", { name: "ann" }, "", "", undefined]);
  assert.match(asked[0], /^No test\.\n\nSave all the same\?/);
  yes = true;
  send(form, "submit");
  await settle();
  assert.equal(puts()[2].untested, true);
  assert.deepEqual(r.errors, []);
});

test("page: LDAP in force: the test's steps, the state, the users, Forget and really gone", async () => {
  const on = Object.assign({}, aaaOff, { mode: "ldap", servers: ["a:636"], own: "ann", own_void: "no longer an administrator",
    ldap: Object.assign({}, aaaOff.ldap, { kind: "ad", account: "cn=a", password_set: true, base: "dc=a", filter: "(uid={user})", keys: true }) });
  const now = Object.assign({}, ldapOff, { on: true, servers: [{ server: "a:636", down: true, down_s: 200 }], round_ago_s: 300, in_doubt: ["bob"],
    people: [{ name: "bob", keys: ["ssh-ed25519 SHA256:abc"], refused: 2, why: "not found in the directory", out: false, doubt: true }] });
  const r = await run("aaa ldap", [], { "/api/aaa": on, "/api/aaa/ldap": now, "/api/users": twoUsers,
    "/api/aaa/test": { reached: true, ok: true, counts: false, drops: 2, server: "a:636", message: "", rights: "", steps: [{ mark: "+", text: "ann: found once" }, { mark: "-", text: "x" }, { mark: "", text: "y" }] } });
  r.ctx.confirm = function () { return true; };
  r.ctx.setTimeout = function () { };
  send(r.doc.getElementById("users-open"), "click");
  await settle();
  assert.deepEqual(r.errors, []);
  const form = r.doc.getElementById("aaa-form");
  assert.equal(form.elements.namedItem("own").value, "ann");
  assert.equal(form.elements.namedItem("ldap_password").value, "");
  assert.match(r.doc.getElementById("aaa-own-void").textContent, /^ann does not always .*no longer an administrator/);
  assert.equal(r.doc.getElementById("ldap-now").textContent, "a:636: no answer for 3 min. All users asked for 5 min ago. Suddenly gone from the directory, or without keys: bob. Their SSH keys stay for up to 24 hours, unless they are really gone.");
  const rows = r.doc.querySelectorAll("#users-list tr");
  assert.match(rows[1].textContent, /LDAP: 1 key, 2 refused; in doubt; not found in the directory/);
  assert.doesNotMatch(rows[0].textContent, /LDAP|Forget/);
  send(r.doc.getElementById("aaa-test"), "click");
  await settle();
  assert.deepEqual(r.doc.querySelectorAll("#ldap-steps li").map(function (x) { return x.textContent; }), ["✓ ann: found once", "✕ x", "– y",
    "– This user is no administrator of this unit: saving needs a test with one.",
    "– Saving this setting takes away the SSH keys kept for 2 people: it looks for other people or keys. They are fetched again."]);
  r.calls.length = 0;
  send(r.doc.querySelectorAll("#users-list button").filter(function (b) { return b.textContent === "Forget"; })[0], "click");
  send(r.doc.getElementById("ldap-gone"), "click");
  send(r.doc.getElementById("ldap-fetch"), "click");
  await settle();
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "POST"; }).map(function (c) { return JSON.parse(c.body); }),
    [{ do: "forget", user: "bob", names: [] }, { do: "gone", user: "", names: ["bob"] }, { do: "fetch", user: "", names: [] }]);
  // Somebody the directory shut out: Forget asks first.
  now.people[0].out = true;
  send(r.doc.getElementById("ldap-fetch"), "click");
  await settle();
  r.calls.length = 0;
  let asked = "";
  r.ctx.confirm = function (t) { asked = t; return false; };
  send(r.doc.querySelectorAll("#users-list button").filter(function (b) { return b.textContent === "Forget"; })[0], "click");
  await settle();
  assert.match(asked, /own password on the unit works while no server answers/);
  assert.equal(r.calls.length, 0);
  assert.deepEqual(r.errors, []);
});

// USB consoles: a group of their own between the serial ports and the systems, with the
// adapters that are no port yet; Settings › USB consoles sets them up, gives them an
// unplugged port's settings and forgets ports.
const usbPort = function (n, more) {
  return Object.assign({}, port1, { n: n, kind: "usb", usb: { what: "Cisco console", present: true, by: "serial", cable: false }, name: "", label: "Cisco console",
    ssh_off: false, ssh_port: 3000 + n, alerts: [] }, more);
};
const usbView = function () {
  return { max: 16, ignored: 2,
    ports: [{ n: 201, label: "USB-1", name: "core-sw", what: "Cisco console", cable: false, present: true, by: "serial", state: "open", off: false, vendor: "05a6", product: "0009", serial: "ABC123", path: "1-1.2", iface: "00" },
      { n: 202, label: "USB-2", name: "edge", what: "FTDI cable", cable: true, present: false, by: "socket", state: "unplugged", off: false, vendor: "0403", product: "6001", serial: "", path: "1-1.4", iface: "00" }],
    new: [{ key: "1-1.3:00@9", what: "CP210x (Check Point or Cisco?)", cable: false, by: "serial", unsteady: false, vendor: "10c4", product: "ea60", serial: "0042AB", path: "1-1.3", iface: "00" }] };
};
const settle = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
const send = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };

test("page: the compact strip marks Telnet T and what is not encrypted !, and nothing else", async () => {
  const sys = function (n, protocol) { return Object.assign({}, port1, { n: n, kind: "system", host: "h", name: "s" + n, label: "s" + n, alerts: [], protocol: protocol }); };
  const r = await run("systems", [Object.assign({}, port1, { kind: "serial" }), sys(101, "telnet"), sys(102, "vnc"), sys(103, "tcp"), sys(104, "ssh")], {});
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.doc.getElementById("strip").querySelectorAll(".way").map(function (w) { return w.dataset.short; }), ["", "T", "", "!", ""]);
});

test("page: usb-consoles in the strip and in a port's settings", async () => {
  const sys = Object.assign({}, port1, { n: 101, kind: "system", host: "h", name: "lab", label: "lab", alerts: [] });
  const ports = [Object.assign({}, port1, { kind: "serial" }), usbPort(201, { name: "core-sw", label: "core-sw" }),
    usbPort(202, { state: "unplugged", dsr: false, idle_s: -1, usb: { what: "FTDI cable", present: false, by: "socket", cable: true } }), sys];
  const r = await run("usb-consoles findspeed systems", ports, { "/api/usb-consoles": usbView() });
  assert.deepEqual(r.errors, []);
  const strip = r.doc.getElementById("strip");
  assert.deepEqual(strip.children.map(function (x) { return x.tag === "h2" ? "[" + x.textContent + "]" : x.querySelector(".num").textContent; }),
    ["1", "[USB consoles]", "USB-1", "USB-2", "new", "[Systems]", "NET-A"]);
  // compact: no heads, one run of tiles, the systems before the USB consoles; and back
  const inStrip = function () { return strip.children.map(function (x) { return x.tag === "h2" ? "[" + x.textContent + "]" : x.querySelector(".num").textContent; }); };
  send(r.doc.getElementById("strip-mode"), "click");
  assert.deepEqual(inStrip(), ["1", "NET-A", "USB-1", "USB-2", "new"]);
  assert.match(strip.querySelectorAll(".tile")[2].querySelector(".open").title, /^USB-1 · core-sw\n/, "drawn at once");
  send(r.doc.getElementById("strip-mode"), "click");
  assert.deepEqual(inStrip(), ["1", "[USB consoles]", "USB-1", "USB-2", "new", "[Systems]", "NET-A"]);
  const tiles = strip.querySelectorAll(".tile");
  assert.match(tiles[1].querySelector(".open").title, /^USB-1 · core-sw\n[^]*Cisco console, recognized by its serial number/);
  assert.match(tiles[2].querySelector(".open").title, /unplugged[^]*recognized by socket/);
  assert.ok(tiles[2].className.indexOf("st-away") >= 0, tiles[2].className);
  assert.equal(tiles[1].querySelector(".gear").title, "Settings of USB-1");
  send(tiles[1].querySelector(".open"), "click");
  await settle();
  assert.equal(typeof r.keys[0].brk, "function", "a USB console has a break");
  const speed = r.doc.querySelectorAll("#panes .pane .pbtns button").filter(function (b) { return b.textContent === "Speed?"; })[0];
  assert.equal(speed.hidden, false);
  send(tiles[2].querySelector(".gear"), "click");
  await settle();
  assert.equal(r.doc.getElementById("panel-title").textContent, "USB-2 · Cisco console");
  assert.match(r.doc.getElementById("panel-usb").textContent, /recognized by socket.*A cable: its name and rights go with the cable/);
  assert.equal(r.doc.getElementById("settings").elements.namedItem("name").placeholder, "FTDI cable");
  send(tiles[0].querySelector(".gear"), "click");
  assert.equal(r.doc.getElementById("panel-usb").hidden, true, "a serial port's settings speak of USB");
  assert.deepEqual(r.errors, []);
});

test("page: usb-consoles tab", async () => {
  const answers = { "/api/usb-consoles": usbView(), "/api/usb-consoles/202/adapter": usbView().ports[1] };
  const r = await run("network usb-consoles", [port1], answers);
  const asked = [];
  r.ctx.confirm = function (t) { asked.push(t); return true; };
  r.ctx.SLCSettings.open("usb");
  await settle();
  assert.deepEqual(r.errors, []);
  const box = r.doc.querySelector("#usb-new .usbnew");
  assert.match(box.textContent, /10c4:ea60, serial number 0042AB, socket 1-1\.3/);
  assert.match(box.textContent, /Name and rights go with the adapter: if it is a cable, they go with the cable\./);
  assert.match(r.doc.getElementById("usb-ignored").textContent, /^2 more/);
  const sel = box.querySelector("select"), name = box.querySelector("input"), go = box.querySelector("button");
  assert.deepEqual(sel.querySelectorAll("option").map(function (o) { return o.textContent; }), ["set up as a new port", "use the settings of USB-2 edge (unplugged)"]);
  assert.equal(sel.value, "0");
  r.calls.length = 0;
  name.value = "a b";
  send(go, "click");
  await settle();
  assert.equal(r.calls.length, 0, "a bad name was sent");
  name.value = "fw1";
  answers["/api/usb-consoles"].label = "USB-3"; // the stand-in's answer to the POST too
  send(go, "click");
  await settle();
  assert.deepEqual([r.calls[0].method, r.calls[0].url, JSON.parse(r.calls[0].body)], ["POST", "/api/usb-consoles", { key: "1-1.3:00@9", name: "fw1" }]);
  assert.match(r.doc.getElementById("usb-done").textContent, /^It is USB-3/);

  r.calls.length = 0;
  const again = r.doc.querySelector("#usb-new .usbnew");
  again.querySelector("select").value = "202";
  send(again.querySelector("select"), "change");
  assert.equal(again.querySelector("input").hidden, true, "a name asked for a port that has one");
  send(again.querySelector("button"), "click");
  await settle();
  assert.match(asked[0], /USB-2 \(edge\).*rights and the log/);
  assert.deepEqual([r.calls[0].method, r.calls[0].url, r.calls[0].body], ["PUT", "/api/usb-consoles/202/adapter", '{"key":"1-1.3:00@9"}']);

  const rows = r.doc.querySelectorAll("#usb-ports tr");
  assert.equal(rows.length, 2);
  assert.match(rows[1].textContent, /USB-2edgeFTDI cablerecognized by socket 1-1\.4.*go with the cable.*unplugged/);
  assert.equal(rows[0].querySelector("button").disabled, true, "a port in use can be forgotten");
  assert.equal(rows[1].querySelector("button").disabled, false);
  r.calls.length = 0;
  send(rows[1].querySelector("button"), "click");
  await settle();
  assert.deepEqual([r.calls[0].method, r.calls[0].url], ["DELETE", "/api/usb-consoles/202"]);
  assert.deepEqual(r.errors, []);
});

// A unit that had joined its mothership before its USB consoles could be shown there asks once,
// beside them; joining asks too, with neither answer chosen; a unit without USB has none of it.
test("page: usb-consoles on mothership", async () => {
  const answers = { "/api/usb-consoles": usbView(), "/api/mothership/policy": { set: {}, switches: { usb: false }, usb_ask: true },
    "/api/mothership/usb": { set: {}, switches: { usb: true } }, "/api/mothership/join": { message: "joined" }, "/api/mothership": { configured: false } };
  const r = await run("network mothership usb-consoles", [port1], answers);
  r.ctx.SLCSettings.open("usb");
  await settle();
  const ask = r.doc.getElementById("usb-mship");
  assert.equal(ask.hidden, false, "not asked");
  r.calls.length = 0;
  send(r.doc.getElementById("usb-mship-yes"), "click");
  await settle();
  assert.deepEqual([r.calls[0].method, r.calls[0].url, r.calls[0].body], ["PUT", "/api/mothership/usb", '{"on":true}']);
  assert.equal(ask.hidden, true, "asked again");
  const form = { "mship-address": "192.0.2.10", "mship-name": "u", "mship-code": "c", "mship-fingerprint": "ab" };
  Object.keys(form).forEach(function (k) { r.doc.getElementById(k).value = form[k]; });
  const radios = r.doc.querySelectorAll("#mship-join input").filter(function (x) { return x.attrs.name === "mship-usb"; });
  assert.deepEqual(radios.map(function (x) { return [x.attrs.value, !!x.checked]; }), [["yes", false], ["no", false]]);
  r.calls.length = 0;
  send(r.doc.getElementById("mship-join"), "submit");
  await settle();
  assert.equal(r.calls.length, 0, "joined without an answer");
  assert.match(r.doc.getElementById("mship-error").textContent, /yes or no/);
  radios[1].checked = true;
  send(r.doc.getElementById("mship-join"), "submit");
  await settle();
  assert.equal(JSON.parse(r.calls[0].body).usb, false);
  assert.deepEqual(r.errors, []);

  const o = await run("network mothership", [port1], { "/api/mothership/join": { message: "joined" }, "/api/mothership": { configured: false } });
  assert.equal(o.doc.getElementById("mship-usb"), null);
  Object.keys(form).forEach(function (k) { o.doc.getElementById(k).value = form[k]; });
  o.calls.length = 0;
  send(o.doc.getElementById("mship-join"), "submit");
  await settle();
  assert.equal("usb" in JSON.parse(o.calls[0].body), false);
});

test("page: usb-consoles all remembered, one refused", async () => {
  const v = usbView();
  v.new[0].unsteady = true;
  v.max = 2;
  const answers = { "/api/usb-consoles": v, "/api/usb-consoles/202/adapter": { __status: 409, error: "that adapter is not there any more: look again" } };
  const r = await run("usb-consoles", [port1], answers);
  r.ctx.confirm = function () { return true; };
  r.ctx.SLCSettings.open("usb");
  await settle();
  const box = r.doc.querySelector("#usb-new .usbnew");
  assert.deepEqual(box.querySelectorAll("option").map(function (o) { return o.textContent; }), ["use the settings of USB-2 edge (unplugged)"]);
  assert.equal(box.querySelector("select").value, "202");
  assert.match(box.textContent, /comes and goes/);
  send(box.querySelector("button"), "click");
  await settle();
  const e = r.doc.getElementById("usb-error");
  assert.equal(e.hidden, false);
  assert.match(e.textContent, /not there any more/);
  assert.equal(r.doc.getElementById("usb-done").hidden, true);
  v.ports.pop();
  v.max = 1;
  answers["/api/usb-consoles"] = v;
  send(r.doc.getElementById("usb-again"), "click");
  await settle();
  assert.match(r.doc.getElementById("usb-new").textContent, /1 USB consoles are remembered: forget one below first/);
  assert.deepEqual(r.errors, []);
});

test("page: a restore's choices for the USB consoles", async () => {
  const r = await restoring("backup systems usb-consoles", ["usb_rights"], ["Not restored: 3 USB consoles"], { "/api/usb-consoles": usbView() });
  assert.deepEqual(r.boxes.map(function (b) { return b.getAttribute("name"); }), ["systems_settings", "systems_rights", "usb_settings", "usb_rights"]);
  assert.deepEqual(r.urls, ["/api/settings/restore?usb_rights=1"]);
  assert.deepEqual(r.said, ["Restored, but:\n\nNot restored: 3 USB consoles"]);
});

test("page: no usb-consoles offered: no tab, no words, never asked", async () => {
  const r = await run("network systems aaa", [port1], {});
  assert.deepEqual(r.errors, []);
  assert.equal(r.doc.getElementById("usb"), null);
  assert.equal(r.doc.getElementById("panel-usb"), null);
  assert.ok(!r.requests.some(function (u) { return /usb/.test(u); }), "asked: " + r.requests);
  assert.equal(r.doc.body.textContent.indexOf("USB console"), -1);
  send(r.doc.querySelector("#strip .gear"), "click");
  assert.deepEqual(r.errors, []);
});

test("page: usb-consoles in the users' rights", async () => {
  const vic = { name: "vic", role: "user", ports: [1], watch: [], manage: [], keys: [], must_change: false, systems: { "201": "use", "101": "watch" } };
  const sys = Object.assign({}, port1, { n: 101, kind: "system", host: "h", name: "lab", label: "lab", alerts: [] });
  const r = await run("usb-consoles", [Object.assign({}, port1, { kind: "serial" }), usbPort(201, { name: "core-sw", label: "core-sw" }), sys], { "/api/users": [vic] });
  send(r.doc.getElementById("users-open"), "click");
  await settle();
  const row = r.doc.querySelectorAll("#users-list tr")[0];
  assert.ok(row.textContent.indexOf("1 · USB consoles USB-1 core-sw use · systems NET-A lab watch") >= 0, row.textContent);
  send(row.querySelector("button"), "click");
  await settle();
  const box = r.doc.getElementById("user-systems");
  assert.equal(box.querySelector("legend").textContent, "USB consoles and systems");
  box.querySelectorAll("select")[0].value = "manage";
  r.calls.length = 0;
  send(r.doc.getElementById("user-form"), "submit");
  await settle();
  assert.deepEqual(JSON.parse(r.calls.filter(function (c) { return c.method === "PUT"; })[0].body).systems, { "101": "watch", "201": "manage" });
  assert.deepEqual(r.errors, []);
});

// Settings › Power: the restart asked with who is on the ports, the unit away and back; the
// shutdown only once its name is typed; a refusal said.
test("page: power", async () => {
  const st = { name: "unit-7", state: "", action: "", error: "" };
  const answers = { "/api/power": st, "/api/ports": [Object.assign({}, port1, { attached: [{ user: "bob", via: "ssh" }] })] };
  const r = await run("power panel", null, answers);
  const ticks = async function () { for (let i = 0; i < 12; i++) await new Promise(function (x) { setImmediate(x); }); };
  const id = function (x) { return r.doc.getElementById("pw-" + x); };
  const fire = async function (n, ev) { (n.listeners[ev] || []).forEach(function (f) { f({ preventDefault() { }, target: n }); }); await ticks(); };
  const next = async function (a) { answers["/api/power"] = a; r.timers[r.timers.length - 1].f(); await ticks(); };
  const posts = function () { return r.calls.filter(function (c) { return c.method === "POST"; }).map(function (c) { return c.url + " " + c.body; }); };
  await fire(r.doc.getElementById("settings-open"), "click");
  assert.equal(id("name").textContent, "unit-7");
  assert.equal(id("shutdown").disabled, true);
  let asked = "";
  r.ctx.confirm = function (t) { asked = t; return false; };
  await fire(id("restart"), "click");
  assert.match(asked, /^Restart unit-7\?[^]*1: bob \(ssh\)/);
  assert.deepEqual(posts(), [], "not agreed to: not asked for");
  assert.equal(id("restart").disabled, false);
  r.ctx.confirm = function () { return true; };
  answers["/api/power"] = { name: "unit-7", state: "asked", action: "restart", error: "" };
  // refused by the unit's root half
  await fire(id("restart"), "click");
  assert.deepEqual(posts(), ['/api/power {"action":"restart"}']);
  assert.equal(id("restart").disabled, true);
  await next({ name: "unit-7", state: "refused", action: "restart", error: "an update is being written; wait until it has ended" });
  assert.equal(id("error").textContent, "Not done: an update is being written; wait until it has ended.");
  assert.equal(id("note").hidden, true);
  assert.equal(id("restart").disabled, false);
  // done: away, then back
  answers["/api/power"] = { name: "unit-7", state: "asked", action: "restart", error: "" };
  await fire(id("restart"), "click");
  assert.match(id("note").textContent, /^Asked for/);
  await next({ name: "unit-7", state: "going", action: "restart", error: "" });
  assert.match(id("note").textContent, /restarting/);
  await next("__unreachable");
  await next({ __status: 502 });
  assert.match(id("note").textContent, /says when it is back/);
  await next({ __status: 401 });
  assert.equal(id("note").textContent, "The unit is back. Log in again.");
  // the shutdown: its name
  id("typed").value = "unit-8"; await fire(id("typed"), "input");
  assert.equal(id("shutdown").disabled, true);
  id("typed").value = "unit-7"; await fire(id("typed"), "input");
  assert.equal(id("shutdown").disabled, false);
  answers["/api/power"] = { name: "unit-7", state: "asked", action: "shutdown", error: "" };
  await fire(id("shutdown"), "click");
  assert.equal(posts().pop(), '/api/power {"action":"shutdown","name":"unit-7"}');
  await next("__unreachable");
  assert.match(id("note").textContent, /serial console and its front panel say when it is safe to unplug/);
  assert.deepEqual(r.errors, []);
});

test("page: power: not offered, no tab and nothing asked", async () => {
  const r = await run("backup", null, {});
  assert.equal(r.doc.getElementById("pw-restart"), null);
  assert.ok(r.requests.indexOf("/api/power") < 0);
});

// The Neighbours tab (static/neighbours.js, which console.js asks for where it is offered).
const neighNet = { wanted: { hostname: "unit-7", eth0: { mode: "dhcp" }, eth1: { mode: "off" }, neighbours: { eth0: { send_lldp: true }, eth1: { off: true } } },
  good: null, trial: null, undone: false, addresses: { eth0: [], eth1: [] } };
const neighHostile = "<img src=x onerror=alert(1)>";
const neighHeard = { state: "on", why: "", more: { eth0: 3 }, neighbours: [
  { on: "eth0", protocol: "CDP", mac: "00:1b:54:aa:bb:01", name: neighHostile, port: "GigabitEthernet0/7", model: "cisco WS-C2960", system: neighHostile, addresses: ["192.0.2.2"], vlan: 253, age: 150, left: 30 }] };

const neighTicks = async function () { for (let i = 0; i < 8; i++) await new Promise(function (x) { setImmediate(x); }); };
const neighFire = function (n, ev) { (n.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: n }); }); };
const neighBox = function (r, n) { return r.doc.querySelector("[name=neigh_" + n + "]"); };

async function neighOpen(answers, opts) {
  const r = await run("network neighbours", null, answers, opts);
  neighFire(r.doc.getElementById("settings-open"), "click");
  await neighTicks();
  neighFire(r.doc.querySelector("[data-tab=neighbours]"), "click");
  await neighTicks();
  assert.deepEqual(r.errors, []);
  return r;
}

test("neighbours: not offered, its script is not asked for and there is no tab", async () => {
  const r = await run("network");
  assert.deepEqual(r.scripts.filter(function (s) { return /neighbours/.test(s); }), []);
  assert.equal(r.doc.getElementById("neighbours"), null);
});

for (const late of [false, true]) test("neighbours: shown as text, with the settings in force" + (late ? " (its script late)" : ""), async () => {
  const r = await neighOpen({ "/api/network": neighNet, "/api/neighbours": neighHeard }, { lateScripts: late });
  assert.equal(r.doc.getElementById("neighbours").hidden, false);
  const cells = r.doc.querySelectorAll("#neighbours td").map(function (c) { return c.textContent; });
  assert.deepEqual(cells, ["eth0", neighHostile + "cisco WS-C2960 · 192.0.2.2", "GigabitEthernet0/7", "253", "CDP, 2 min ago"]);
  assert.deepEqual(r.doc.querySelectorAll("#neighbours img"), []);
  assert.match(r.doc.getElementById("neighbours").textContent, /eth0 has more neighbours than are kept/);
  assert.deepEqual(["eth0_listen", "eth0_lldp", "eth0_cdp", "eth1_listen", "eth1_lldp", "eth1_cdp", "version"].map(function (n) { return neighBox(r, n).checked; }),
    [true, true, false, false, false, false, false]);
});

test("neighbours: the page lists all that a frame says", async () => {
  const r = await neighOpen({ "/api/network": neighNet, "/api/neighbours": neighHeard });
  const said = r.doc.getElementById("neighbours").textContent;
  [/unit's name/, /model/, /con-ng/, /end device/, /port's name/, /MAC address/, /IPv4 and IPv6/, /never the other port's/, /exact software version/]
    .forEach(function (w) { assert.match(said, w); });
});

test("neighbours: sent with the network's settings", async () => {
  const r = await neighOpen({ "/api/network": neighNet, "/api/neighbours": neighHeard });
  neighBox(r, "eth0_lldp").checked = false;
  neighBox(r, "eth1_cdp").checked = true;
  neighFire(r.doc.getElementById("net-form"), "submit");
  await neighTicks();
  const put = r.calls.filter(function (c) { return c.method === "PUT"; })[0];
  assert.deepEqual(JSON.parse(put.body).neighbours, { send_version: false,
    eth0: { off: false, send_lldp: false, send_cdp: false }, eth1: { off: true, send_lldp: false, send_cdp: true } });
});

// A unit with too little memory to listen (the Opengear IM4248) only sends: no list, nothing of
// listening, and what an SLC's backup said of that goes back as it came.
test("neighbours: a unit that only sends", async () => {
  const r = await run("network neighbours-send", null, { "/api/network": neighNet });
  neighFire(r.doc.getElementById("settings-open"), "click");
  await neighTicks();
  neighFire(r.doc.querySelector("[data-tab=neighbours]"), "click");
  await neighTicks();
  assert.deepEqual(r.errors, []);
  assert.equal(r.doc.getElementById("neighbours").hidden, false);
  const said = r.doc.getElementById("neighbours").textContent;
  assert.match(said, /There is no list of neighbours: this unit has too little memory to listen for them, so it only sends\. The switch's own list shows this unit/);
  [/unit's name/, /model/, /con-ng/, /end device/, /port's name/, /MAC address/, /IPv4 and IPv6/, /never the other port's/, /exact software version/, /every 60 seconds/, /Off unless set/]
    .forEach(function (w) { assert.match(said, w); });
  assert.doesNotMatch(said, /Listen|hears|30 seconds|No neighbour heard/);
  assert.deepEqual(r.doc.querySelectorAll("#neighbours table"), []);
  assert.ok(r.requests.indexOf("/api/neighbours") < 0);
  assert.deepEqual(["eth0_listen", "eth1_listen"].map(function (n) { return neighBox(r, n); }), [null, null]);
  assert.deepEqual(["eth0_lldp", "eth0_cdp", "eth1_lldp", "eth1_cdp", "version"].map(function (n) { return neighBox(r, n).checked; }), [true, false, false, false, false]);
  neighBox(r, "eth1_cdp").checked = true;
  neighFire(r.doc.getElementById("net-form"), "submit");
  await neighTicks();
  const put = r.calls.filter(function (c) { return c.method === "PUT"; })[0];
  assert.deepEqual(JSON.parse(put.body).neighbours, { send_version: false,
    eth0: { off: false, send_lldp: true, send_cdp: false }, eth1: { off: true, send_lldp: false, send_cdp: true } });
});

// The Routes tab: the settings' static routes as rows, sent with the network's settings.
const routeNet = { wanted: { hostname: "unit-7", eth0: { mode: "dhcp" }, eth1: { mode: "dhcp" }, routes: [{ to: "198.51.100.0/24", via: "192.0.2.254", dev: "eth1" }] },
  good: null, trial: null, undone: false, addresses: { eth0: [], eth1: [] } };
async function routesOpen(net) {
  const r = await run("network", null, { "/api/network": net });
  neighFire(r.doc.getElementById("settings-open"), "click");
  await neighTicks();
  // (the stand-in's selects take the value set, whatever their options)
  r.rows = function () { return r.doc.querySelectorAll("#routes-list .lrow"); };
  r.cell = function (k, c) { return r.rows()[k].querySelector("[data-col=" + c + "]"); };
  r.send = async function () {
    neighFire(r.doc.getElementById("net-form"), "submit");
    await neighTicks();
    const put = r.calls.filter(function (c) { return c.method === "PUT"; })[0];
    return put && JSON.parse(put.body).routes;
  };
  assert.deepEqual(r.errors, []);
  return r;
}

test("routes: shown, changed, one added and one removed", async () => {
  const r = await routesOpen(routeNet);
  assert.equal(r.rows().length, 1);
  assert.deepEqual(["to", "via", "dev"].map(function (c) { return r.cell(0, c).value; }), ["198.51.100.0/24", "192.0.2.254", "eth1"]);
  neighFire(r.doc.getElementById("routes-add"), "click");
  assert.equal(r.rows().length, 2);
  r.cell(1, "to").value = "2001:db8:1::/48";
  r.cell(1, "via").value = "fe80::1";
  neighFire(r.rows()[0].querySelector("button"), "click");
  assert.equal(r.rows().length, 1);
  assert.deepEqual(await r.send(), [{ to: "2001:db8:1::/48", via: "fe80::1", dev: "eth0" }]);
});

test("routes: none set, an empty list is sent; half a row is said and nothing sent", async () => {
  const none = JSON.parse(JSON.stringify(routeNet));
  delete none.wanted.routes;
  let r = await routesOpen(none);
  assert.deepEqual(await r.send(), []);
  r = await routesOpen(routeNet);
  r.cell(0, "via").value = "";
  assert.equal(await r.send(), undefined);
  assert.match(r.doc.getElementById("net-error").textContent, /needs a gateway/);
});

test("routes: sixteen at most", async () => {
  const full = JSON.parse(JSON.stringify(routeNet));
  full.wanted.routes = Array.from({ length: 16 }, function (_, k) { return { to: "198.51." + k + ".0/24", via: "192.0.2.254", dev: "eth0" }; });
  const r = await routesOpen(full);
  assert.equal(r.rows().length, 16);
  assert.equal(r.doc.getElementById("routes-add").disabled, true);
  neighFire(r.rows()[3].querySelector("button"), "click");
  assert.equal(r.doc.getElementById("routes-add").disabled, false);
});

// The two network sockets used as one, where the unit offers it.
const joinNet = { wanted: { hostname: "unit-7", eth0: { mode: "dhcp" }, eth1: { mode: "static", address: "192.168.250.1/24" }, joined: "failover" },
  good: null, trial: { id: "ab", seconds_left: 200 }, undone: false, addresses: { eth0: [], eth1: [] },
  joining: { mode: "failover", joined: true, busy: false, doubt: "eth1: no link.",
    sockets: [{ name: "eth0", used: true, link: true, text: "the gateway 192.0.2.1 answers", good: true }, { name: "eth1", link: false, text: "no link" }] } };

test("joined sockets: not there without the offer, and not sent", async () => {
  const r = await routesOpenWith("network", joinNet);
  assert.equal(r.doc.getElementById("joined-now"), null);
  neighFire(r.doc.getElementById("net-form"), "submit");
  await neighTicks();
  const put = r.calls.filter(function (c) { return c.method === "PUT"; })[0];
  assert.equal("joined" in JSON.parse(put.body), false);
});

test("joined sockets: shown, eth1 greyed and still sent, and the second yes", async () => {
  const r = await routesOpenWith("network joined", joinNet);
  const id = function (i) { return r.doc.getElementById(i); };
  const choice = id("net-form").querySelector("[name=joined]"), addr = id("net-form").querySelector("[name=eth1_address]");
  assert.equal(choice.value, "failover");
  assert.equal(addr.disabled, true);
  assert.equal(id("eth1-joined").hidden, false);
  assert.deepEqual(id("joined-now").children.map(function (e) { return e.textContent; }), ["eth0 (in use): the gateway 192.0.2.1 answers", "eth1: no link"]);
  assert.match(id("trial-text").textContent, /unless confirmed\. eth0 \(in use\): the gateway 192\.0\.2\.1 answers\. eth1: no link\.$/);
  r.answers["/api/network/confirm"] = { __status: 409, error: "eth1: no link.", one_socket: true };
  neighFire(id("trial-confirm"), "click");
  await neighTicks();
  assert.match(id("trial-text").textContent, /no link\. Press Confirm again/);
  r.answers["/api/network/confirm"] = { confirmed: "ab" };
  neighFire(id("trial-confirm"), "click");
  await neighTicks();
  const sent = r.calls.filter(function (c) { return c.method === "POST"; }).map(function (c) { return JSON.parse(c.body); });
  assert.deepEqual(sent, [{ id: "ab" }, { id: "ab", one_socket: true }]);
  neighFire(id("net-form"), "submit");
  await neighTicks();
  // Another device at the gateway's address: learnt after a question, and as it was shown.
  const learn = id("router-learn"), asked = [];
  assert.equal(learn.hidden, true);
  const other = { ip: "192.0.2.1", mac: "02:00:00:00:00:bb", by: "eth1", question: "192.0.2.1 is 02:00:00:00:00:bb, on eth1." };
  r.answers["/api/network"] = Object.assign({}, joinNet, { joining: Object.assign({}, joinNet.joining, { router: other }) });
  neighFire(r.doc.getElementById("settings-open"), "click");
  await neighTicks();
  assert.equal(learn.hidden, false);
  r.answers["/api/network/router"] = { asked: "x" };
  for (const yes of [false, true]) {
    r.ctx.confirm = function (t) { asked.push(t); return yes; };
    neighFire(learn, "click");
    await neighTicks();
  }
  assert.deepEqual(asked, Array(2).fill("192.0.2.1 is 02:00:00:00:00:bb, on eth1. Learn it as the router?"));
  assert.deepEqual(r.calls.filter(function (c) { return c.url === "/api/network/router"; }).map(function (c) { return JSON.parse(c.body); }), [{ ip: other.ip, mac: other.mac, by: other.by }]);
  assert.match(id("net-note").textContent, /^Asked for/);
  let body = JSON.parse(r.calls.filter(function (c) { return c.method === "PUT"; })[0].body);
  assert.equal(body.joined, "failover");
  assert.equal(body.eth1.address, "192.168.250.1/24");
  choice.value = "";
  neighFire(choice, "change");
  assert.equal(addr.disabled, false);
  assert.equal(id("joined-before").hidden, true);
});
async function routesOpenWith(offers, net) {
  const answers = { "/api/network": net };
  const r = await run(offers, null, answers);
  r.answers = answers;
  neighFire(r.doc.getElementById("settings-open"), "click");
  await neighTicks();
  assert.deepEqual(r.errors, []);
  return r;
}
// Systems reached through a TCP port of the unit: the form, the certificate, the tile, the line.
const proxyTicks = async function () { for (let i = 0; i < 14; i++) await new Promise(function (x) { setImmediate(x); }); };
const proxyFire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node, currentTarget: node }); }); };
const proxyPort = function (n, more) {
  return Object.assign({}, port1, { n, kind: "system", host: "192.0.2.31", name: "s" + n, label: "s" + n, ssh_off: true, ssh_port: 3000 + n, alerts: [], access: "manage", state: "idle" }, more);
};
const proxyView = function (n, more) {
  return Object.assign({ n, name: "s" + n, host: "192.0.2.31", tcp_port: 443, username: "", ssh_off: true, ssh_port: 3099, log_off: false, idle_min: 0, algorithms: {}, password_set: false,
    needs_credentials: false, host_key_fingerprint: "", protocol: "web-oldtls", present: "both" }, more);
};

test("page: proxied-form", async () => {
  const views = [proxyView(103), proxyView(104, { protocol: "web-tcp", present: undefined, ssh_port: 3300, tcp_port: 80 }), proxyView(105, { protocol: "tcp", present: undefined, tcp_port: 9100 }),
    proxyView(106, { protocol: "ssh", present: undefined, tcp_port: 22, username: "netops", host_key_fingerprint: "SHA256:x" })];
  const answers = { "/api/systems": views, "/api/systems/catalogue": [], "/api/system-keys": { keys: [], job: null } };
  const r = await run("systems telnet proxy alerts", [port1].concat(views.map(function (v) { return proxyPort(v.n, { protocol: v.protocol }); })), answers);
  r.ctx.location.hostname = "unit.example";
  const id = function (x) { return r.doc.getElementById(x); }, form = id("sys-form"), f = function (n) { return form.elements.namedItem(n); };
  const edit = async function (i) { proxyFire(r.doc.querySelectorAll("#sys-list tr")[i].querySelector("button"), "click"); await proxyTicks(); };
  const shown = function () { return form.querySelectorAll("[data-tab]").filter(function (b) { return !b.hidden; }).map(function (b) { return b.dataset.tab; }).join(" "); };
  const choose = function (type) { f("sys_type").value = type; proxyFire(f("sys_type"), "change"); };
  proxyFire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await proxyTicks();
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.doc.querySelectorAll("#sys-list tr").map(function (tr) { return tr.querySelectorAll("td").slice(2, 5).map(function (td) { return td.textContent; }); }),
    [["insecure", "Pop-out and port 3099", "certificate not accepted"], ["not encrypted", "Pop-out 3300", "ready"], ["not encrypted", "Port 3099", "ready"], ["SSH", "HTML5", "ready"]]);
  // The owner's word (2026-12-24, 2026-12-28): what always opens in con-ng is shown as a ticked box that cannot be changed.
  const always = function (of) { return new RegExp('<div class="' + of + '"[^>]*>\\n<label class="check"><input type="checkbox" checked disabled> <span>HTML5 '); };
  assert.match(read("web/templates/console.html"), always("by-terminal"));
  assert.match(read("web/templates/console.html"), always("by-screen"));
  // Old SSL/TLS: marked, with the certificate's sub-tab alone, and nothing of a login.
  assert.equal(shown(), "sys-cert");
  assert.deepEqual([id("sys-oldtls").hidden, id("sys-plain").hidden, id("sys-conn").hidden, form.querySelector(".by-ssh").hidden, form.querySelector(".by-terminal").hidden, form.querySelector(".by-proxy").hidden],
    [false, true, false, true, true, false]);
  assert.match(read("web/templates/console.html"), /id="sys-oldtls" hidden><b>Old encryption\.<\/b> From you to con-ng is always modern TLS\. From con-ng to the device, others on that network may be able to read or change the traffic\./);
  assert.equal(id("sys-proxy-at").textContent, "https://unit.example:3099/");
  assert.equal(f("sys_proxy_port").disabled, false);
  // A link: con-ng chooses the port, which cannot be typed.
  await edit(1);
  assert.deepEqual([id("sys-plain").hidden, f("sys_proxy_port").disabled, f("sys_proxy_port").value, id("sys-tabs").hidden], [false, true, "3300", true]);
  // A port, no page: no presentation to choose.
  await edit(2);
  assert.deepEqual([form.querySelectorAll(".by-web").every(function (e) { return e.hidden; }), f("sys_proxy_port").disabled, id("sys-proxy-at").textContent], [true, false, "With TLS: unit.example:3099"]);
  // An SSH system about to become one: what it loses; back again, all of SSH's.
  await edit(3);
  assert.equal(id("sys-was-ssh").hidden, true);
  choose("web-tls");
  assert.deepEqual([id("sys-was-ssh").hidden, id("sys-oldtls").hidden, f("sys_tcp_port").value, f("sys_ssh_port").disabled, shown()], [false, true, "443", true, "sys-cert"]);
  choose("ssh");
  assert.deepEqual([id("sys-was-ssh").hidden, f("sys_tcp_port").value, f("sys_ssh_port").disabled, id("sys-tabs").hidden, form.querySelector(".by-terminal").hidden], [true, "22", false, false, false]);
  assert.equal(shown(), "sys-login sys-logs sys-hostkeys sys-algos");
  // Saved as it is.
  await edit(0);
  f("sys_open_min").value = "15";
  r.calls.length = 0;
  proxyFire(form, "submit");
  await proxyTicks();
  const put = r.calls.filter(function (c) { return c.method !== "GET"; });
  assert.deepEqual(put.map(function (c) { return c.method + " " + c.url; }), ["PUT /api/systems/103"]);
  assert.deepEqual(JSON.parse(put[0].body), { name: "s103", host: "192.0.2.31", tcp_port: 443, protocol: "web-oldtls", open_min: 15, ssh_off: true, present: "both", ssh_port: 3099 });
  assert.deepEqual(r.errors, []);
});

test("page: proxied-not-offered", async () => {
  const v = proxyView(103);
  const r = await run("systems telnet", [port1, proxyPort(103, { protocol: "web-oldtls" })], { "/api/systems": [v], "/api/systems/catalogue": [], "/api/system-keys": { keys: [], job: null } });
  proxyFire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await proxyTicks();
  assert.deepEqual(r.errors, []);
  const values = r.doc.getElementById("sys-form").elements.namedItem("sys_type").querySelectorAll("option").map(function (o) { return o.value; });
  assert.deepEqual(values, ["ssh", "telnet", "web-oldtls"], "nothing offered; the one there said as it is");
  assert.match(r.doc.querySelectorAll("#sys-list tr")[0].textContent, /left out of this unit/);
  assert.equal(r.doc.getElementById("openings"), null);
  proxyFire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".open"), "click"); // nothing, and no error
  await proxyTicks();
  assert.deepEqual(r.errors, []);
});

// The certificate accepted is the one that was shown, with its strength and where: all of it is sent.
test("page: proxied-certificate", async () => {
  const v = proxyView(103), sha = "ab".repeat(48), place = { host: "192.0.2.31", port: 443, tls: "old" };
  const shownCert = { sha384: sha, tls: "1.0", cipher: "AES256-SHA", subject: "CN=<img src=x>", issuer: "CN=x", from: "2009-01-01", until: "2019-01-01", key: "RSA 1024 bits" };
  const answers = { "/api/systems": [v], "/api/systems/catalogue": [], "/api/system-keys": { keys: [], job: null },
    "/api/systems/103/cert/fetch": { place, shown: shownCert, accepted: null, same: false },
    "/api/systems/103/cert/accept": proxyView(103, { cert: { sha384: sha, tls: "1.0", at: "2026-12-25" } }) };
  const r = await run("systems proxy", [port1, proxyPort(103, { protocol: "web-oldtls" })], answers);
  const id = function (x) { return r.doc.getElementById(x); };
  proxyFire(r.doc.querySelectorAll("#strip .tile")[1].querySelector(".gear"), "click");
  await proxyTicks();
  assert.equal(id("sys-connect").textContent, "First connection");
  r.calls.length = 0;
  proxyFire(id("sys-connect"), "click");
  await proxyTicks();
  assert.deepEqual(r.errors, []);
  assert.match(id("sys-steps").textContent, /CN=<img src=x>.*it has ended.*1024 bits: small.*TLS 1\.0, AES256-SHA: old.*SHA-384 abab.*only if it is the device's own/s);
  assert.equal(id("sys-steps").querySelectorAll("img").length, 0);
  assert.deepEqual([id("sys-accept").hidden, id("sys-accept").textContent], [false, "Accept this certificate"]);
  proxyFire(id("sys-accept"), "click");
  await proxyTicks();
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "POST"; }).map(function (c) { return [c.url, JSON.parse(c.body)]; }),
    [["/api/systems/103/cert/fetch", {}], ["/api/systems/103/cert/accept", { sha384: sha, tls: "1.0", place }]]);
  assert.match(id("sys-cert-now").textContent, /accepted 2026-12-25 with TLS 1\.0/);
  assert.match(id("sys-conn-state").textContent, /Works/);
  // Another one at the device: beside the accepted one, not taken by itself.
  answers["/api/systems"] = [answers["/api/systems/103/cert/accept"]];
  answers["/api/systems/103/cert/fetch"] = { place, shown: Object.assign({}, shownCert, { sha384: "cd".repeat(48) }), accepted: { sha384: sha, tls: "1.0", at: "2026-12-25" }, same: false };
  proxyFire(id("sys-connect"), "click");
  await proxyTicks();
  assert.match(id("sys-steps").textContent, /not the certificate accepted before \(SHA-384 abab/);
  assert.equal(id("sys-accept").hidden, false);
  // The form opened for something else: that answer is no longer to be accepted here.
  proxyFire(id("sys-add"), "click");
  assert.equal(id("sys-accept").hidden, true);
  r.calls.length = 0;
  proxyFire(id("sys-accept"), "click");
  await proxyTicks();
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "POST"; }), []);
  assert.deepEqual(r.errors, []);
});

test("page: proxied-open", async () => {
  const state = { open: true, port: 3099, web: true, present: "both", until_s: 3600, addresses: ["192.0.2.7"], connections: 2, all: 2, in: 1, out: 1, refused: [], failure: "", failure_s: 0, others: 0 };
  const ports = [port1, proxyPort(103, { protocol: "web-oldtls", present: "both", ssh_port: 3099 }), proxyPort(104, { protocol: "web-tls", present: "link" })];
  const answers = { "/api/ports/103/open": state };
  const kept = {};
  const r = await run("systems proxy", ports, answers, { store: { getItem: function (k) { return k in kept ? kept[k] : null; }, setItem: function (k, v) { kept[k] = v; }, removeItem: function (k) { delete kept[k]; } } });
  r.ctx.location.hostname = "unit.example";
  const opened = [];
  r.ctx.window = { open(...a) { opened.push(a); } };
  const tile = function (i) { return r.doc.querySelectorAll("#strip .tile")[i].querySelector(".open"); }, box = r.doc.getElementById("openings");
  assert.deepEqual(r.doc.querySelectorAll("#strip .tile").map(function (t) { return t.querySelector(".way").textContent; }), ["", "insecure", "Web page"]);
  // A link: a tab of its own, which cannot reach back; no terminal, nothing asked here.
  r.calls.length = 0;
  proxyFire(tile(2), "click");
  await proxyTicks();
  assert.deepEqual(opened, [["/open/104", "_blank", "noopener,noreferrer"]]);
  const noted = function (n) { const k = "con-ng.opening." + n, at = kept[k]; delete kept[k]; return Date.now() - at < 5000; };
  assert.ok(noted(104), "the click is noted for the link's page");
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "POST"; }), []);
  assert.equal(r.doc.querySelectorAll("#panes .pane").length, 0);
  // A port, or both: opened here, and its line says where and for whom.
  proxyFire(tile(1), "click");
  await proxyTicks();
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "POST"; }).map(function (c) { return c.url; }), ["/api/ports/103/open"]);
  assert.equal(box.hidden, false);
  assert.match(box.textContent, /NET-C s103insecurehttps:\/\/unit\.example:3099\/Copyopen until .* for 192\.0\.2\.7 · 2 connections/);
  const link = box.querySelector("a");
  assert.deepEqual([link.href, link.target, link.rel], ["/open/103", "_blank", "noopener noreferrer"]);
  assert.equal(noted(103), false);
  for (const kind of ["click", "auxclick"]) {
    proxyFire(link, kind);
    assert.ok(noted(103), kind);
  }
  const button = function (text) { return box.querySelectorAll("button").filter(function (b) { return b.textContent === text; })[0]; };
  // A refused address is asked about; the answer names it.
  answers["/api/ports/103/open"] = Object.assign({}, state, { refused: [{ address: "2001:db8::7", ago_s: 3 }], others: 1 });
  answers["/api/ports/103/open/allow"] = state;
  proxyFire(button("Open longer"), "click");
  await proxyTicks();
  assert.match(box.textContent, /A connection from 2001:db8::7 was refused just now\. Is it yours\?/);
  assert.ok(button("Close for 1 other too"));
  r.calls.length = 0;
  proxyFire(button("Yes, let it in"), "click");
  await proxyTicks();
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "POST"; }).map(function (c) { return [c.url, c.body]; }), [["/api/ports/103/open/allow", '{"address":"2001:db8::7"}']]);
  // Closed.
  r.calls.length = 0;
  answers["/api/ports/103/open"] = Object.assign({}, state, { open: false });
  proxyFire(button("Close"), "click");
  await proxyTicks();
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "DELETE"; }).map(function (c) { return c.url; }), ["/api/ports/103/open"]);
  assert.equal(box.hidden, true);
  // Refused: said, with a way to try again.
  answers["/api/ports/103/open"] = { __status: 409, error: "TCP port 3099 is used by port 5" };
  proxyFire(tile(1), "click");
  await proxyTicks();
  assert.match(box.textContent, /TCP port 3099 is used by port 5/);
  assert.deepEqual(r.errors, []);
});

// open.js, the pop-out link's page: on only after the unit's good answer, to this page's own name.
test("page: open", async () => {
  const good = { open: true, web: true, port: 3099, refused: [], failure: "" };
  const store = function (m) {
    return { getItem: function (k) { return k in m ? m[k] : null; }, setItem: function (k, v) { m[k] = String(v); }, removeItem: function (k) { delete m[k]; }, m };
  };
  const click = function () { return store({ "con-ng.opening.103": String(Date.now()) }); };
  const load = async function (hostname, answers, notes) {
    const nodes = {}, gone = [], calls = [], timers = [];
    const ctx = { localStorage: notes || click(), Date, setTimeout: function (f, ms) { timers.push([f, ms]); },
      document: { getElementById: function (x) { return nodes[x] = nodes[x] || { dataset: { n: "103", label: "NET-C" }, hidden: true, textContent: "" }; } },
      location: { hostname, replace: function (u) { gone.push(u); } }, JSON,
      fetch: async function (url, o) { calls.push(o.method + " " + url + " " + (o.body || "")); const a = answers[url];
        return { ok: !a.__status, status: a.__status || 200, json: async function () { return a; } }; } };
    vm.createContext(ctx);
    vm.runInContext(read("webterm/term/logic.js"), ctx);
    vm.runInContext(read("web/static/open.js"), ctx);
    await proxyTicks();
    return { nodes, gone, calls, timers };
  };
  const at = "/api/ports/103/open";
  assert.deepEqual((await load("unit.example", { [at]: good })).gone, ["https://unit.example:3099/"]);
  assert.deepEqual((await load("[2001:db8::1]", { [at]: good })).gone, ["https://[2001:db8::1]:3099/"]);
  // By itself only after a click in con-ng's own page, a moment ago, for this system, and once. Any
  // page can send a tab here; it cannot write that note.
  const now = Date.now(), used = click();
  await load("unit.example", { [at]: good }, used);
  assert.deepEqual(used.m, {});
  for (const m of [{}, used.m, { "con-ng.opening.104": String(now) }, { "con-ng.opening.103": String(now - 61000) }, { "con-ng.opening.103": String(now + 60000) }, { "con-ng.opening.103": "x" }]) {
    const r = await load("unit.example", { [at]: good }, store(m)), b = r.nodes["opening-again"];
    assert.deepEqual([r.gone, r.calls], [[], []]);
    assert.deepEqual([b.hidden, b.disabled, b.textContent, r.timers[0][1]], [false, true, "Open NET-C", 1000]);
    assert.match(r.nodes["opening-text"].textContent, /only if you asked for it yourself/);
    r.timers[0][0]();
    assert.equal(b.disabled, false);
    await b.onclick();
    assert.deepEqual(r.gone, ["https://unit.example:3099/"]);
  }
  // Refused, or without its port: it stays, says why, and can be tried again.
  for (const [bad, why] of [[{ __status: 409, error: "the device shows another certificate" }, /another certificate/], [{ __status: 403, error: "only someone who may use" }, /may use/],
    [Object.assign({}, good, { open: false, failure: "the time is up" }), /time is up/], [Object.assign({}, good, { port: 0 }), /could not/], [Object.assign({}, good, { web: false }), /could not/]]) {
    const r = await load("unit.example", { [at]: bad });
    assert.deepEqual(r.gone, []);
    assert.match(r.nodes["opening-text"].textContent, why);
    assert.equal(r.nodes["opening-again"].hidden, false);
  }
  assert.deepEqual((await load("unit.example", { [at]: { __status: 401 } })).gone, ["/login"]);
  // Turned away a moment ago from another address: asked first.
  const r = await load("unit.example", { [at]: Object.assign({}, good, { refused: [{ address: "192.0.2.9", ago_s: 2 }] }), [at + "/allow"]: good });
  assert.deepEqual(r.gone, []);
  assert.match(r.nodes["opening-asks"].textContent, /192\.0\.2\.9 was refused/);
  await r.nodes["opening-allow"].onclick();
  assert.equal(r.calls[1], "POST " + at + '/allow {"address":"192.0.2.9"}');
  assert.deepEqual(r.gone, ["https://unit.example:3099/"]);
});

// The alert snapshots: from the alert's popup, in the port's log view, and their setting.
const snap = { id: "000123-9f3c2a10", port: 1, at: "2026-12-25T03:41:07Z", alert: "the device sent: <b>panic", bytes: 300 };
const settled = async function () { for (let i = 0; i < 10; i++) await new Promise(function (x) { setImmediate(x); }); };
const press = async function (n, ev) { (n.listeners[ev || "click"] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: n }); }); await settled(); };

test("page: snapshots: what happened, from the alert and in the port's log", async () => {
  const p = Object.assign({}, port1, { alert: { count: 1, last: "the device sent: <b>panic", at: "2026-12-25T03:41:07Z", snapshot: snap.id } });
  const path1 = "/api/ports/1/snapshots/" + snap.id;
  const r = await run("snapshots alerts", [p], { "/api/snapshots": { reading: false, slow: false, snapshots: [snap, Object.assign({}, snap, { id: "000100-00000000", port: 2 })] },
    "/api/ports/1/logs": { storage: true, enabled: true, days: [{ day: "2026-12-25", bytes: 100 }] } });
  let made = [];
  const popup = function () {
    made = [];
    r.ctx.SLCKeys = { close() { }, head() { }, button(t) { const b = r.doc.createElement("button"); b.textContent = t; made.push(b); return b; },
      popup(a, f) { const m = r.doc.createElement("div"); f(m); popup.text = m.textContent; } };
  };
  popup();
  await press(r.doc.getElementById("alerts"));
  assert.deepEqual(r.errors, []);
  const view = made.filter(function (b) { return b.textContent === "Show what happened"; })[0];
  assert.ok(view, made.map(function (b) { return b.textContent; }).join());
  await press(view);
  const sel = r.doc.getElementById("logs-day"), pre = r.doc.getElementById("logs-text"), dl = r.doc.getElementById("logs-download");
  assert.equal(sel.value, "s:" + snap.id);
  assert.ok(r.requests.indexOf(path1) >= 0, r.requests.join());
  assert.equal(sel.children.length, 2, "its days and its own snapshots, not port 2's");
  const box = r.doc.getElementById("logs-snap"), del = r.doc.getElementById("logs-delete");
  assert.equal(box.hidden, false);
  assert.equal(del.hidden, p.access !== "manage");
  assert.equal(r.doc.getElementById("logs-q").disabled, true, "Find is for a day's log");
  assert.equal(dl.href, path1 + "?download=1");
  assert.equal(pre.kids.length, 0, "text only");
  // loaded again while it is recorded; deleted only when the person is sure
  const asked = r.requests.filter(function (u) { return u === path1; }).length;
  await press(r.doc.getElementById("logs-again"));
  assert.equal(r.requests.filter(function (u) { return u === path1; }).length, asked + 1);
  const deletes = function () { return r.calls.filter(function (c) { return c.method === "DELETE"; }).map(function (c) { return c.url; }); };
  await press(del);
  assert.deepEqual(deletes(), []);
  r.ctx.confirm = function () { return true; };
  await press(del);
  assert.deepEqual(deletes(), [path1]);
  assert.deepEqual(r.errors, []);
  sel.value = "2026-12-25";
  await press(sel, "change");
  assert.equal(box.hidden, true);
  // none: why, and no button
  p.alert = { count: 1, last: "x", at: "2026-12-25T03:41:07Z", snapshot: "none", why: "the port's log is off" };
  const q = await run("snapshots alerts", [p], {});
  r.ctx = q.ctx; r.doc = q.doc;
  popup();
  await press(q.doc.getElementById("alerts"));
  assert.ok(made.every(function (b) { return b.textContent !== "Show what happened"; }));
  assert.match(popup.text, /No snapshot: the port's log is off\./);
});

test("page: snapshots not offered: no tab, no words, never asked", async () => {
  const r = await run("alerts network", [Object.assign({}, port1, { alert: { count: 1, last: "x", at: "2026-12-25T03:41:07Z" } })], { "/api/ports/1/logs": { storage: true, enabled: true, days: [] } });
  assert.equal(r.doc.getElementById("automation"), null);
  assert.equal(r.doc.querySelector("[data-tab=automation]"), null);
  assert.deepEqual(r.requests.filter(function (u) { return /snapshots|automation/.test(u); }), []);
  assert.deepEqual(r.errors, []);
});

test("page: automation: the setting shown, a bad number not sent, saved whole", async () => {
  const st = { on: true, lines: 200, seconds: 60, keep: 100, where: "memory", reading: false, slow: false, count: 0, bytes: 0, most: 2 << 20, after: 217088 };
  const r = await run("snapshots network", [port1], { "/api/automation": { snapshots: st } });
  const tab = r.doc.querySelector("#setup [data-tab=automation]");
  assert.equal(tab.textContent, "Snapshots");
  await press(r.doc.querySelector("#setup [data-tab=alerts]"));
  const form = r.doc.getElementById("auto-form"), field = function (k) { return form.elements.namedItem(k); };
  assert.equal(r.doc.getElementById("auto-name").textContent, "Incident Snapshots");
  assert.equal(field("snap_on").checked, true);
  assert.equal(String(field("snap_lines").value), "200");
  assert.match(r.doc.getElementById("auto-state").textContent, /in memory only: a restart loses them/);
  assert.match(r.doc.getElementById("auto-reach").textContent, /115200 about 19 s/);
  assert.match(read("web/templates/console.html"), /They hold what the device showed, also passwords it echoed\. They are not removed by age/);
  field("snap_keep").value = "9";
  await press(form, "submit");
  assert.equal(r.doc.getElementById("auto-error").textContent, "The snapshots kept: a whole number, 10 to 200.");
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "PUT"; }), []);
  field("snap_keep").value = "50";
  field("snap_on").checked = false;
  await press(form, "submit");
  assert.deepEqual(r.calls.filter(function (c) { return c.method === "PUT"; }).map(function (c) { return [c.url, JSON.parse(c.body)]; }),
    [["/api/automation", { snapshots: { on: false, lines: 200, seconds: 60, keep: 50 } }]]);
  assert.deepEqual(r.errors, []);
});

// The UPS tab (internal/ups).
const upsView = function (o) {
  return Object.assign({ entries: [{ server: "192.0.2.9", port: 3493, name: "ups", link: "tls", cert: "", user: "m", clear_password: false, feeds: true,
    now: { n: 1, name: "ups", state: "silent", text: "<b>does not answer", charge: -1, runtime: -1, notes: [] }, maker: "", model: "", low_at: -1, password_set: true, password_lost: "", login: "", offers_tls: false }],
    alerts: { battery: true, mains: true, low: true, replace: true, overload: true, silent: true, answers: true }, alert_percent: 30, alert_minutes: 10,
    shutdown: true, percent: 0, minutes: 0, wait: 120, again: false, down: { on: true, phase: "wait", left: 90, stopped: false, refused: "", silent: false }, starts: 0 }, o);
};

test("page: UPS not offered: no tab, never asked", async () => {
  const r = await run("network", [port1], {});
  assert.equal(r.doc.getElementById("ups"), null);
  assert.equal(r.doc.querySelector("[data-tab=ups]"), null);
  assert.deepEqual(r.requests.filter(function (u) { return /\/ups/.test(u); }), []);
});

test("page: UPS: shown, a shutdown stopped, a certificate accepted, saved whole with its password apart", async () => {
  const cert = { fingerprint: "ab".repeat(48), subject: "nas", until: "2036-01-01", key: "RSA 2048" };
  const r = await run("ups network", [port1], { "/api/ups": upsView(), "/api/ups/shutdown/stop": upsView({ down: { on: true, phase: "", left: 0, stopped: true, refused: "", silent: false } }),
    "/api/ups/1/test": { error: "not accepted yet", encrypted: false, certificate: cert, accepted: false, text: "", login: "", names: [], maker: "", model: "", low_at: -1 },
    "/api/ups/1/accept": upsView(), "/api/ups/1/password": upsView() });
  const id = function (x) { return r.doc.getElementById(x); }, form = id("ups-form"), field = function (k) { return form.elements.namedItem(k); };
  const sent = function () { return r.calls.filter(function (c) { return c.method !== "GET"; }).map(function (c) { return [c.method, c.url, c.body ? JSON.parse(c.body) : null]; }); };
  await press(r.doc.querySelector("#setup [data-tab=ups]"));
  assert.deepEqual(r.errors, []);
  assert.match(id("ups-down-text").textContent, /^Safe shutdown in 90 s/);
  assert.equal(id("ups-stop").hidden, false);
  assert.equal(id("ups-allow").hidden, true);
  assert.match(id("ups-state-1").textContent, /<b>does not answer/);
  assert.equal(id("ups-state-1").kids.length, 0, "text only");
  assert.equal(field("u1_on").checked, true);
  assert.equal(field("u2_on").checked, false);
  assert.equal(id("ups-try-2").disabled, true);
  assert.equal(field("u1_password").value, "");
  assert.match(id("ups-pw-1").textContent, /one is set/);
  assert.match(id("ups-after").textContent, /someone must unplug/);
  await press(id("ups-stop"));
  assert.equal(id("ups-stop").hidden, true);
  assert.equal(id("ups-allow").hidden, false);
  await press(id("ups-try-1"));
  assert.match(id("ups-test-1").textContent, /abababab abababab/);
  assert.equal(id("ups-accept-1").hidden, false);
  await press(id("ups-accept-1"));
  assert.equal(id("ups-accept-1").hidden, true);
  field("wait").value = "5";
  await press(form, "submit");
  assert.match(id("ups-error").textContent, /The wait before the shutdown/);
  field("wait").value = "60";
  field("u1_password").value = "secret";
  await press(form, "submit");
  const all = sent();
  assert.deepEqual(all.slice(0, 3), [["POST", "/api/ups/shutdown/stop", null], ["POST", "/api/ups/1/test", null], ["POST", "/api/ups/1/accept", { fingerprint: cert.fingerprint }]]);
  assert.equal(all.length, 5);
  assert.equal(all[3][1], "/api/ups");
  assert.equal(all[3][2].wait, 60);
  assert.equal(all[3][2].entries.length, 1);
  assert.doesNotMatch(JSON.stringify(all[3][2]), /secret/);
  assert.deepEqual(all[4], ["PUT", "/api/ups/1/password", { password: "secret" }]);
  assert.equal(field("u1_password").value, "");
  assert.deepEqual(r.errors, []);
});

test("page: port 1 as the unit's own console: asked first, saved, and only on a unit that offers it", async () => {
  const ticks = async function () { for (let i = 0; i < 5; i++) await new Promise(function (x) { setImmediate(x); }); };
  const fire = function (node, ev) { (node.listeners[ev] || []).forEach(function (f) { f({ stopPropagation() { }, preventDefault() { }, target: node }); }); };
  const ans = { "/api/port1": { console: false, now: false, ram: false }, "/api/panel": {} };
  const r = await run("erase-button panel port1-console", [], ans);
  const box = r.doc.getElementById("p1-console"), state = r.doc.getElementById("p1-state");
  const puts = function () { return r.calls.filter(function (c) { return c.url === "/api/port1" && c.method === "PUT"; }); };
  r.ctx.SLCSettings.open("power");
  await ticks();
  assert.equal(box.checked, false);
  assert.equal(state.textContent, "Now port 1 is a device port.");
  let asked = "";
  r.ctx.confirm = function (t) { asked = t; return false; };
  box.checked = true;
  fire(box, "change");
  await ticks();
  assert.match(asked, /login prompt as typed input/);
  assert.equal(box.checked, false, "not confirmed");
  assert.equal(puts().length, 0);
  r.ctx.confirm = function () { return true; };
  ans["/api/port1"] = { console: true, now: false, ram: false };
  box.checked = true;
  fire(box, "change");
  await ticks();
  assert.deepEqual(JSON.parse(puts()[0].body), { console: true });
  assert.equal(state.textContent, "Now port 1 is a device port; from the next restart of the unit on it is the unit's own console.");
  asked = "";
  r.ctx.confirm = function (t) { asked = t; return true; };
  ans["/api/port1"] = { __status: 500, error: "no room" };
  box.checked = false;
  fire(box, "change");
  await ticks();
  assert.equal(asked, "", "turning it off asks nothing");
  assert.equal(box.checked, true, "not saved: as it was");
  assert.equal(r.doc.getElementById("p1-error").textContent, "no room");
  assert.deepEqual(r.errors, []);
  const s = await run("backup panel", [], {});
  assert.equal(s.doc.getElementById("p1-console"), null, "an SLC has no such setting");
  s.ctx.SLCSettings.open("power");
  await ticks();
  assert.equal(s.requests.indexOf("/api/port1"), -1);
});
