// SPDX-License-Identifier: GPL-2.0-only
// Tests of the page's logic (static/logic.js), run with: node --test
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../../webterm/term/logic.js");

function port(over) {
  return Object.assign({ n: 1, name: "", label: "port 1", off: false, state: "open", line: "9600 8N1",
    settings: { baud: 9600, data_bits: 8, parity: "N", stop_bits: 1, rtscts: false },
    cts: false, dsr: false, attached: [], bytes_in: 0, bytes_out: 0, idle_s: -1, ssh_off: false, ssh_port: 3001, log_off: false, alerts: [] }, over);
}

test("mark: a system held after a refused login says so, the time in its text", () => {
  const p = port({ n: 101, kind: "system", label: "core", state: "error: the login was refused: an administrator tests the connection in Settings › Systems",
    refused: "2026-12-14T09:30:00Z" });
  const m = L.mark(p);
  assert.equal(m.glyph, "✕");
  assert.equal(m.cls, "bad");
  assert.match(m.text, /^login refused at .+/);
  assert.ok(m.text.includes("2026") || m.text.includes("14"), m.text);
  assert.match(L.tileTitle(p), /\nlogin refused at /);
  // Off wins; a port without the mark is as before.
  assert.equal(L.mark(Object.assign({}, p, { off: true })).cls, "off");
  assert.equal(L.mark(port({ state: "error: x" })).text, "error: x");
  const note = L.refusedNote("2026-12-14T09:30:00Z");
  assert.match(note, /^The login was refused at .+: nothing is tried until an administrator tests the connection in Settings › Systems, or the system's password, key, address or user name changes\.$/);
});

test("mark: each row of the table", () => {
  assert.equal(L.mark(port({ off: true, state: "off" })).glyph, "⁄");
  assert.equal(L.mark(port({ state: "error: no such device" })).glyph, "✕");
  assert.equal(L.mark(port({ dsr: true })).glyph, "●");
  assert.equal(L.mark(port({ idle_s: 30 })).glyph, "●");
  assert.equal(L.mark(port({ idle_s: 900 })).glyph, "●");
  assert.equal(L.mark(port({ idle_s: 901 })).glyph, "○");
  assert.equal(L.mark(port({})).glyph, "○");
  assert.equal(L.mark(port({ state: "not open yet" })).glyph, "○");
});

test("mark: the order between the rows", () => {
  // Off before failed before seen: the first that holds is shown.
  assert.equal(L.mark(port({ off: true, state: "error: x", dsr: true })).cls, "off");
  assert.equal(L.mark(port({ state: "error: x", dsr: true, idle_s: 1 })).cls, "bad");
  assert.equal(L.mark(port({ dsr: true })).cls, "up");
  assert.equal(L.mark(port({})).cls, "idle");
});

test("active: traffic since the last poll", () => {
  const a = port({ bytes_in: 10, bytes_out: 2 });
  assert.equal(L.active(undefined, a), false);
  assert.equal(L.active(a, port({ bytes_in: 10, bytes_out: 2 })), false);
  assert.equal(L.active(a, port({ bytes_in: 11, bytes_out: 2 })), true);
  assert.equal(L.active(a, port({ bytes_in: 10, bytes_out: 3 })), true);
});

test("placePanes: into an empty slot, already there, replacing the least recently used in place", () => {
  assert.deepEqual(L.placePanes([], [], 2, 5), [5, null]);
  assert.deepEqual(L.placePanes([5, null], [5], 2, 7), [5, 7]);
  assert.deepEqual(L.placePanes([5, 7], [7, 5], 2, 5), [5, 7]);
  // 5 used less recently than 7: 9 takes 5's place, 7 stays where it is.
  assert.deepEqual(L.placePanes([5, 7], [7, 5], 2, 9), [9, 7]);
  assert.deepEqual(L.placePanes([5, 7, 1, 2], [2, 1, 5, 7], 4, 3), [5, 3, 1, 2]);
  assert.deepEqual(L.placePanes([4], [4], 1, 6), [6]);
});

test("fitPanes: a view getting smaller keeps the most recent, a larger one fills from the tabs", () => {
  assert.deepEqual(L.fitPanes([5, 7, 1, 2], [2, 1, 5, 7], 2), [1, 2]);
  assert.deepEqual(L.fitPanes([5, 7, 1, 2], [7, 2, 1, 5], 1), [7]);
  assert.deepEqual(L.fitPanes([5], [5, 3, 8], 4), [5, 3, 8, null]);
  assert.deepEqual(L.fitPanes([5, 3], [3, 5], 2), [5, 3]);
});

test("validName: the server's rule", () => {
  for (const ok of ["", "rtr-a.lab_1", "A", "x".repeat(32)]) assert.equal(L.validName(ok), true, ok);
  for (const bad of ["a b", "<b>", 'x"y', "x".repeat(33), "é"]) assert.equal(L.validName(bad), false, bad);
});

test("tileTitle: says the state, the line, who and when", () => {
  const t = L.tileTitle(port({ n: 3, label: "rtr-a", dsr: true, idle_s: 75,
    attached: [{ user: "bob", via: "ssh" }, { user: "amy", via: "web" }] }));
  assert.match(t, /^Port 3 · rtr-a/);
  assert.match(t, /9600 8N1/);
  assert.match(t, /bob \(ssh\), amy \(web\)/);
  assert.match(t, /1 min ago/);
  assert.match(L.tileTitle(port({ off: true, state: "off" })), /turned off/);
  assert.match(L.tileTitle(port({ off: true, console: true, state: "the unit's own console" })), /\nthe unit's own console\n/);
  assert.match(L.tileTitle(port({})), /nobody/);
});

test("ago: short human times", () => {
  assert.equal(L.ago(-1), "never");
  assert.equal(L.ago(5), "5 s ago");
  assert.equal(L.ago(75), "1 min ago");
  assert.equal(L.ago(7300), "2 h ago");
  assert.equal(L.ago(200000), "2 d ago");
});

test("form and settings: one from the other", () => {
  const p = port({ n: 1, name: "sw", settings: { baud: 115200, data_bits: 7, parity: "E", stop_bits: 2, rtscts: true } });
  const f = L.formFromPort(p);
  assert.deepEqual(f, { name: "sw", on: true, baud: "115200", data_bits: "7", parity: "E", stop_bits: "2", flow: "rtscts",
    ssh: true, ssh_port: "3001", log: true, alerts: "", idle: "0", device: "" });
  assert.deepEqual(L.configFromForm(f, 1), { name: "sw", off: false,
    line: { baud: 115200, data_bits: 7, parity: "E", stop_bits: 2, rtscts: true }, ssh_off: false, ssh_port: 0, log_off: false, alerts: [],
    idle_min: 0, device: "" });
  assert.equal(L.formFromPort(port({ device: "juniper" })).device, "juniper");
  assert.equal(L.configFromForm(Object.assign({}, f, { device: "arista" }), 1).device, "arista");
  assert.equal(L.formFromPort(port({ idle_min: 30 })).idle, "30");
  assert.equal(L.configFromForm(Object.assign({}, f, { idle: "45" }), 1).idle_min, 45);
  assert.equal(L.configFromForm(Object.assign({}, f, { idle: "" }), 1).idle_min, 0);
  assert.deepEqual(L.configFromForm(Object.assign({}, f, { alerts: "%SYS-2-, Traceback ," }), 1).alerts, ["%SYS-2-", "Traceback"]);
  assert.equal(L.formFromPort(port({ alerts: ["%SYS-2-", "reload"] })).alerts, "%SYS-2-, reload");
  assert.equal(L.configFromForm(Object.assign({}, f, { log: false }), 1).log_off, true);
  assert.equal(L.formFromPort(port({ log_off: true })).log, false);
  // The output to syslog: only from and to a unit that has the setting.
  assert.equal("syslog" in L.configFromForm(f, 1), false);
  [true, false].forEach((on) => {
    const g = L.formFromPort(port({ syslog: on }));
    assert.equal(g.syslog, on);
    assert.equal(L.configFromForm(g, 1).syslog, on);
  });
  assert.equal(L.configFromForm(Object.assign({}, f, { on: false, flow: "none" }), 1).off, true);
  assert.equal(L.configFromForm(Object.assign({}, f, { flow: "none" }), 1).line.rtscts, false);
  // SSH: the default TCP port is kept as "the default", another is kept as it is.
  assert.equal(L.configFromForm(Object.assign({}, f, { ssh_port: "3099" }), 1).ssh_port, 3099);
  assert.equal(L.configFromForm(Object.assign({}, f, { ssh: false }), 1).ssh_off, true);
  assert.equal(L.formFromPort(port({ ssh_off: true, ssh_port: 3001 })).ssh, false);
});

test("tileTitle: the port's tags while the unit is enrolled, nothing of tags otherwise", () => {
  const fw = { id: 7, name: "firewall", color: "#c0392b", ink: "#ffffff", comment: "" };
  const dmz = { id: 9, name: "dmz", color: "#f1c40f", ink: "#000000", comment: "" };
  assert.match(L.tileTitle(port({ tags: [dmz, fw] })), /\nTags: dmz, firewall$/);
  assert.doesNotMatch(L.tileTitle(port({ tags: [] })), /Tags/);
  assert.doesNotMatch(L.tileTitle(port({})), /Tags/);
});

test("tagPick: every tag, those the port carries ticked", () => {
  const all = [{ id: 11, name: "a", color: "#000000", ink: "#ffffff", comment: "c" }, { id: 7, name: "b", color: "#ffffff", ink: "#000000", comment: "" }];
  assert.deepEqual(L.tagPick(all, [{ id: 7 }]).map(function (t) { return [t.id, t.on]; }), [[11, false], [7, true]]);
  assert.equal(L.tagPick(all, undefined).filter(function (t) { return t.on; }).length, 0);
  assert.equal(L.tagPick(all, [])[0].comment, "c");
});

test("tagsOf: a port's tag ids as the table's tags, in their order; ids the table lacks left out", () => {
  const table = L.tagIndex([{ id: 7, name: "firewall" }, { id: 9, name: "dmz" }]);
  assert.deepEqual(L.tagsOf([9, 7], table).map(function (t) { return t.name; }), ["dmz", "firewall"]);
  assert.deepEqual(L.tagsOf([9, 404], table).map(function (t) { return t.id; }), [9]);
  assert.equal(L.tagsOf(undefined, table), undefined); // not enrolled: still nothing of tags
  assert.deepEqual(L.tagsOf([], {}), []);
});

test("tagsKey: changes with what is drawn", () => {
  const t = { id: 7, name: "firewall", color: "#c0392b", ink: "#ffffff", comment: "" };
  assert.equal(L.tagsKey([t]), L.tagsKey([Object.assign({}, t)]));
  assert.notEqual(L.tagsKey([t]), L.tagsKey([Object.assign({}, t, { name: "fw" })]));
  assert.notEqual(L.tagsKey([t]), L.tagsKey([Object.assign({}, t, { color: "#000000" })]));
  assert.equal(L.tagsKey(undefined), L.tagsKey([]));
});

test("tileTitle: says where SSH is", () => {
  assert.match(L.tileTitle(port({ n: 5, ssh_port: 3005 })), /SSH on 3005/);
  assert.match(L.tileTitle(port({ ssh_off: true })), /SSH off/);
});

test("portsText: all, none, runs", () => {
  assert.equal(L.portsText(null), "all");
  assert.equal(L.portsText([]), "none");
  assert.equal(L.portsText([1, 2, 3, 5]), "1-3, 5");
  assert.equal(L.portsText([4]), "4");
  assert.equal(L.portsText([1, 2, 4, 5, 6, 9]), "1-2, 4-6, 9");
});

test("parsePorts: lists and runs, within the count", () => {
  assert.deepEqual(L.parsePorts("1-3, 5", 16), { ports: [1, 2, 3, 5] });
  assert.deepEqual(L.parsePorts(" 7 ,2 2", 16).error !== undefined, true);
  assert.deepEqual(L.parsePorts("16", 16), { ports: [16] });
  assert.deepEqual(L.parsePorts("", 16), { ports: [] });
  assert.deepEqual(L.parsePorts("3,1,3", 16), { ports: [1, 3] });
  for (const bad of ["0", "17", "1-", "5-3", "x", "1;2", "1.5"]) assert.ok(L.parsePorts(bad, 16).error, bad);
});

test("keysFromText: one key a line, no blanks or comments", () => {
  assert.deepEqual(L.keysFromText("  ssh-ed25519 AAA a@b \n\n# old\nssh-ed25519 BBB\n"), ["ssh-ed25519 AAA a@b", "ssh-ed25519 BBB"]);
  assert.deepEqual(L.keysFromText(""), []);
});

test("systemsBody: the levels chosen, by number; none left out; an administrator none", () => {
  const picks = [{ n: 101, level: "use" }, { n: 102, level: "" }, { n: 105, level: "watch" }, { n: 116, level: "manage" }];
  assert.deepEqual(L.systemsBody(picks, "user"), { "101": "use", "105": "watch", "116": "manage" });
  assert.deepEqual(L.systemsBody(picks, "admin"), {});
  assert.deepEqual(L.systemsBody([], "user"), {});
});

test("systemsText: a user's systems by label and name, in number order; a system no longer defined by its label", () => {
  const systems = [{ n: 101, name: "core-sw" }, { n: 103, name: "old-rtr" }];
  assert.equal(L.systemsText({ "103": "watch", "101": "use" }, systems), "NET-A core-sw use, NET-C old-rtr watch");
  assert.equal(L.systemsText({ "102": "manage" }, systems), "NET-B manage");
  assert.equal(L.systemsText({}, systems), "");
  assert.equal(L.systemsText(undefined, systems), "");
});

test("userBody: adding and changing", () => {
  const f = { name: "bob", password: "long enough", again: "long enough", role: "user", all: false,
    ports: "1-2", keys: "ssh-ed25519 AAA" };
  assert.deepEqual(L.userBody(f, true, 16), { body: { name: "bob", password: "long enough", role: "user",
    ports: [1, 2], watch: [], manage: [], keys: ["ssh-ed25519 AAA"] } });
  assert.deepEqual(L.userBody(Object.assign({}, f, { ports: "", watch: "3-4", manage: "6" }), true, 16).body,
    { name: "bob", password: "long enough", role: "user", ports: [], watch: [3, 4], manage: [6], keys: ["ssh-ed25519 AAA"] });
  // No port named at all: all ports. "none" is none on purpose, as a stored empty list is shown.
  const ports = function (more) { return L.userBody(Object.assign({}, f, more), true, 16).body.ports; };
  assert.equal(ports({ ports: "" }), null);
  assert.equal(ports({ ports: " ", watch: "", manage: " " }), null);
  assert.deepEqual(ports({ ports: "none" }), []);
  assert.deepEqual(ports({ ports: " None " }), []);
  assert.deepEqual(ports({ ports: "", watch: "none" }), []);
  assert.deepEqual(L.parsePorts(L.portsText([]), 16), { ports: [] });
  assert.ok(L.userBody(Object.assign({}, f, { ports: "none, 3" }), true, 16).error);
  assert.ok(L.userBody(Object.assign({}, f, { watch: "77" }), true, 16).error);
  assert.ok(L.userBody(Object.assign({}, f, { manage: "x" }), true, 16).error);
  assert.ok(L.userBody(Object.assign({}, f, { again: "other" }), true, 16).error);
  assert.ok(L.userBody(Object.assign({}, f, { password: "short", again: "short" }), true, 16).error);
  assert.ok(L.userBody(Object.assign({}, f, { name: "Bob!" }), true, 16).error);
  assert.ok(L.userBody(Object.assign({}, f, { ports: "99" }), true, 16).error);
  // Changing: no password means the password stays; all ports is null; an administrator's
  // ports are all.
  assert.deepEqual(L.userBody(Object.assign({}, f, { password: "", again: "", all: true }), false, 16),
    { body: { role: "user", ports: null, watch: [], manage: [], keys: ["ssh-ed25519 AAA"] } });
  assert.deepEqual(L.userBody(Object.assign({}, f, { password: "", again: "", role: "admin" }), false, 16),
    { body: { role: "admin", ports: null, watch: [], manage: [], keys: ["ssh-ed25519 AAA"] } });
  assert.deepEqual(L.userBody(Object.assign({}, f, { password: "new one!", again: "new one!" }), false, 16).body.password, "new one!");
});

test("validUser: the server's rule for user names", () => {
  for (const ok of ["bob", "_x", "a-b_9"]) assert.equal(L.validUser(ok), true, ok);
  for (const bad of ["", "Bob", "9a", "a b", "x".repeat(33)]) assert.equal(L.validUser(bad), false, bad);
});

test("netBody: the form as the API takes it", () => {
  const f = { hostname: " core-rack ", eth0_mode: "static", eth0_address: "192.0.2.10/24", eth0_gateway: "192.0.2.1",
    eth1_mode: "off", eth1_address: "", eth1_gateway: "", dns: "203.0.113.31, 1.1.1.1", ntp: "203.0.113.31, pool.ntp.org" };
  assert.deepEqual(L.netBody(f), { body: { hostname: "core-rack",
    eth0: { mode: "static", address: "192.0.2.10/24", gateway: "192.0.2.1" }, eth1: { mode: "off" },
    dns: ["203.0.113.31", "1.1.1.1"], ntp: ["203.0.113.31", "pool.ntp.org"], syslog: "", rollback_minutes: 2 } });
  assert.equal(L.netBody(Object.assign({}, f, { rollback_minutes: "6" })).body.rollback_minutes, 6);
  assert.ok(L.netBody(Object.assign({}, f, { rollback_minutes: "3" })).error, "3 minutes");
  assert.ok(L.netBody(Object.assign({}, f, { rollback_minutes: "12" })).error, "12 minutes");
  assert.deepEqual(L.netBody(Object.assign({}, f, { ntp: "" })).body.ntp, []);
  assert.deepEqual(L.netBody(Object.assign({}, f, { eth0_mode: "dhcp", dns: "" })).body.eth0, { mode: "dhcp" });
  assert.deepEqual(L.netBody(Object.assign({}, f, { dns: "" })).body.dns, []);
  assert.ok(L.netBody(Object.assign({}, f, { eth0_mode: "off" })).error, "both off");
  assert.ok(L.netBody(Object.assign({}, f, { eth0_address: "192.0.2.10" })).error, "no prefix");
  assert.ok(L.netBody(Object.assign({}, f, { hostname: "" })).error, "no host name");
});

test("netForm: the settings as the form shows them", () => {
  const f = L.netForm({ hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "static", address: "1.2.3.4/24", gateway: "" }, dns: null,
    ntp: ["203.0.113.31"] });
  assert.deepEqual(f, { hostname: "x", eth0_mode: "dhcp", eth0_address: "", eth0_gateway: "", eth1_mode: "static",
    eth1_address: "1.2.3.4/24", eth1_gateway: "", dns: "", ntp: "203.0.113.31",
    eth0_v6: "", eth0_v6_address: "", eth0_v6_gateway: "", eth1_v6: "", eth1_v6_address: "", eth1_v6_gateway: "", syslog: "", rollback_minutes: "2",
    eth0_accept_ra: true, eth1_accept_ra: false });
  assert.equal(L.netForm({ hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "off" }, rollback_minutes: 8 }).rollback_minutes, "8");
});

test("whereNext: the address to open after a change", () => {
  // eth0 fixed to a new address: go there; else stay.
  assert.equal(L.whereNext({ eth0: { mode: "static", address: "203.0.113.50/24" } }, "192.0.2.10"), "203.0.113.50");
  assert.equal(L.whereNext({ eth0: { mode: "static", address: "192.0.2.10/24" } }, "192.0.2.10"), "");
  assert.equal(L.whereNext({ eth0: { mode: "dhcp" } }, "192.0.2.10"), "");
});

test("clock: minutes and seconds", () => {
  assert.equal(L.clock(120), "2:00");
  assert.equal(L.clock(65), "1:05");
  assert.equal(L.clock(0), "0:00");
});

test("sizeText: bytes for people", () => {
  assert.equal(L.sizeText(0), "0 B");
  assert.equal(L.sizeText(900), "900 B");
  assert.equal(L.sizeText(2048), "2 KB");
  assert.equal(L.sizeText(5 * 1024 * 1024), "5.0 MB");
});

test("IPv6 in the network form", () => {
  const f = L.netForm({ hostname: "x", eth0: { mode: "dhcp", v6: "static", v6_address: "2001:db8::10/64", v6_gateway: "fe80::1" },
    eth1: { mode: "off" }, dns: ["2001:db8::53"], ntp: [] });
  assert.equal(f.eth0_v6, "static");
  assert.equal(f.eth0_v6_address, "2001:db8::10/64");
  assert.equal(f.eth0_v6_gateway, "fe80::1");
  assert.equal(f.eth1_v6, "", "not set: follows IPv4");
  const b = L.netBody(f).body;
  assert.deepEqual(b.eth0, { mode: "dhcp", accept_ra: true, v6: "static", v6_address: "2001:db8::10/64", v6_gateway: "fe80::1" });
  assert.deepEqual(b.eth1, { mode: "off", accept_ra: false });
  assert.deepEqual(b.dns, ["2001:db8::53"]);
  assert.ok(L.netBody(Object.assign({}, f, { eth0_v6_address: "2001:db8::10" })).error, "no prefix");
  // IPv6 alone keeps a socket on.
  assert.ok(!L.netBody(Object.assign({}, f, { eth0_mode: "off" })).error);
  assert.ok(L.netBody(Object.assign({}, f, { eth0_mode: "off", eth0_v6: "off" })).error);
});

test("net-form-accept-ra: on for eth0 and off for eth1 unless set, sent only where the page has the box", () => {
  const f = L.netForm({ hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "static", address: "192.168.250.1/24" } });
  assert.equal(f.eth0_accept_ra, true);
  assert.equal(f.eth1_accept_ra, false);
  const set = L.netForm({ hostname: "x", eth0: { mode: "dhcp", accept_ra: false }, eth1: { mode: "off", accept_ra: true } });
  assert.equal(set.eth0_accept_ra, false);
  assert.equal(set.eth1_accept_ra, true);
  // Nothing said and IPv6 "auto" (settings from before the box): on.
  const older = L.netForm({ hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "dhcp", v6: "auto" } });
  assert.equal(older.eth1_accept_ra, true);
  // Sent for every mode: a socket with IPv4 off may still run IPv6.
  const body = L.netBody(set).body;
  assert.deepEqual(body.eth0, { mode: "dhcp", accept_ra: false });
  assert.deepEqual(body.eth1, { mode: "off", accept_ra: true });
  const more = ["eth0_accept_ra", "eth1_accept_ra"];
  const read = L.netRead(function (k) { return set[k]; }, more);
  assert.equal(read.eth1_accept_ra, true);
  const without = L.netRead(function (k) { return set[k]; });
  assert.equal("eth0_accept_ra" in without, false, "not asked where the page lacks it");
  assert.equal("accept_ra" in L.netBody(without).body.eth0, false);
  const html = require("fs").readFileSync(__dirname + "/../templates/console.html", "utf8");
  for (const e of ["eth0", "eth1"]) {
    assert.ok(html.includes('<div data-needs="accept-ra"><label class="check"><input type="checkbox" name="' + e + '_accept_ra">'), e + " box");
  }
  assert.ok(html.includes("Off on a port where you plug in a laptop that shares its connection, so the unit does not route through it"));
  assert.equal(html.split('<option value="">as IPv4: off when IPv4 is off, else automatic</option>').length, 3);
});

test("net-form-accept-ra: IPv6 automatic is refused with advertisements off", () => {
  const text = "IPv6 auto needs router advertisements: turn them on, or choose static or off";
  const f = L.netForm({ hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "static", address: "192.168.250.1/24", v6: "auto", accept_ra: false } });
  assert.equal(L.netBody(f).error, text);
  assert.equal(L.netBody(f).tab, "eth1");
  assert.ok(L.netBody(Object.assign({}, f, { eth1_accept_ra: true })).body);
  for (const v6 of ["", "off"]) assert.ok(L.netBody(Object.assign({}, f, { eth1_v6: v6 })).body, "IPv6 " + v6);
  const fixed = Object.assign({}, f, { eth1_v6: "static", eth1_v6_address: "2001:db8::1/64" });
  assert.ok(L.netBody(fixed).body);
});

test("hostText: the unit's name, unless it is just the default", () => {
  assert.equal(L.hostText("con-ng"), "");
  assert.equal(L.hostText("con-ng"), "");
  assert.equal(L.hostText("core-rack"), "core-rack");
});

test("the syslog server in the network form", () => {
  const f = L.netForm({ hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "off" }, syslog: "203.0.113.31:1514" });
  assert.equal(f.syslog, "203.0.113.31:1514");
  assert.equal(L.netBody(Object.assign({}, f, { syslog: " logs.lab " })).body.syslog, "logs.lab");
  assert.equal(L.netBody(Object.assign({}, f, { syslog: "" })).body.syslog, "");
});

test("views: one, two side by side, two top and bottom, four", () => {
  assert.equal(L.paneCount("1"), 1);
  assert.equal(L.paneCount("2"), 2);
  assert.equal(L.paneCount("2v"), 2);
  assert.equal(L.paneCount("4"), 4);
  // What the browser kept: a view by its name, or by the number an older page kept.
  assert.equal(L.viewOf("2v"), "2v");
  assert.equal(L.viewOf(2), "2");
  assert.equal(L.viewOf(4), "4");
  assert.equal(L.viewOf(3), "1");
  assert.equal(L.viewOf("x"), "1");
  assert.equal(L.viewOf(undefined), "1");
});

test("fkey: F1-F12 as xterm sends them, plain and with Shift, Alt, Ctrl", () => {
  assert.equal(L.fkey(1, ""), "\x1bOP");
  assert.equal(L.fkey(4, ""), "\x1bOS");
  assert.equal(L.fkey(5, ""), "\x1b[15~");
  assert.equal(L.fkey(6, ""), "\x1b[17~");
  assert.equal(L.fkey(10, ""), "\x1b[21~");
  assert.equal(L.fkey(11, ""), "\x1b[23~");
  assert.equal(L.fkey(12, ""), "\x1b[24~");
  assert.equal(L.fkey(1, "alt"), "\x1b[1;3P");
  assert.equal(L.fkey(2, "shift"), "\x1b[1;2Q");
  assert.equal(L.fkey(4, "ctrl"), "\x1b[1;5S");
  assert.equal(L.fkey(5, "alt"), "\x1b[15;3~");
  assert.equal(L.fkey(12, "ctrl"), "\x1b[24;5~");
  assert.equal(L.fkey(13, ""), null);
});

test("parseSend: escapes, hex, control letters, plain text", () => {
  assert.deepEqual(L.parseSend("\\e[15;3~"), { bytes: "\x1b[15;3~" });
  assert.deepEqual(L.parseSend("^C"), { bytes: "\x03" });
  assert.deepEqual(L.parseSend("^[^@^?"), { bytes: "\x1b\x00\x7f" });
  assert.deepEqual(L.parseSend("ls -l\\r"), { bytes: "ls -l\r" });
  assert.deepEqual(L.parseSend("\\x1b\\x5B\\n\\t\\\\\\^"), { bytes: "\x1b[\n\t\\^" });
  assert.ok(L.parseSend("\\xZZ").error);
  assert.ok(L.parseSend("\\q").error);
  assert.ok(L.parseSend("^1").error);
  assert.ok(L.parseSend("").error);
});

test("keyMenu: SysRq letters, the dangerous ones asked first; Anaconda's windows; F-keys", () => {
  const groups = L.keyMenu();
  const all = groups.flatMap((g) => g.items);
  const sysrq = (c) => all.find((i) => i.sysrq === c);
  assert.ok(sysrq("h") && !sysrq("h").confirm);
  for (const c of ["b", "c", "e", "i", "o"]) assert.ok(sysrq(c) && sysrq(c).confirm, "SysRq " + c + " is asked first");
  const shell = all.find((i) => i.label.includes("shell"));
  assert.equal(shell.seq, "\x022");
  assert.equal(all.filter((i) => /^(Shift-|Alt-|Ctrl-)?F\d+$/.test(i.label)).length, 48);
  assert.ok(all.find((i) => i.label === "Ctrl-C").seq === "\x03");
});

test("keyMenu: a plain break first (it left the terminal's header), then the control keys", () => {
  const groups = L.keyMenu();
  assert.match(groups[0].title, /^break$/i);
  assert.equal(groups[0].items.length, 1);
  assert.ok(groups[0].items[0].brk && !groups[0].items[0].confirm);
  assert.match(groups[1].title, /control keys/i);
});

test("keyMenu: hang up (DTR) under Break, asked first, only where the port has the line", () => {
  assert.equal(L.keyMenu().flatMap((g) => g.items).filter((i) => i.dtr).length, 0);
  assert.equal(L.keyMenu(true, true).flatMap((g) => g.items).filter((i) => i.dtr).length, 0);
  const items = L.keyMenu(false, true)[0].items;
  assert.equal(items.length, 2);
  assert.ok(items[0].brk && items[1].dtr && items[1].confirm);
  assert.equal(L.hasDTR({ n: 1, kind: "serial" }, false), true);
  assert.equal(L.hasDTR({ n: 201, kind: "usb", usb: { dtr: true } }, false), true);
  assert.equal(L.hasDTR({ n: 201, kind: "usb", usb: { dtr: false } }, false), false);
  assert.equal(L.hasDTR({ n: 102, kind: "system", protocol: "telnet" }, true), false);
  assert.equal(L.hasDTR(undefined, true), false);
});

test("keyMenu: common control keys (those the browser keeps too), Cisco's escapes, a break", () => {
  const groups = L.keyMenu();
  const all = groups.flatMap((g) => g.items);
  const by = (label) => all.find((i) => i.label === label);
  for (const [k, c] of [["Ctrl-W", 0x17], ["Ctrl-R", 0x12], ["Ctrl-N", 0x0e], ["Ctrl-T", 0x14], ["Ctrl-U", 0x15],
    ["Ctrl-A", 0x01], ["Ctrl-E", 0x05], ["Ctrl-L", 0x0c], ["Ctrl-K", 0x0b], ["Ctrl-P", 0x10]]) {
    assert.ok(by(k), k + " is in the menu");
    assert.equal(by(k).seq, String.fromCharCode(c), k);
  }
  const cisco = groups.find((g) => /cisco/i.test(g.title));
  assert.ok(cisco, "a Cisco group");
  assert.ok(cisco.items.find((i) => i.seq === "\x1e"), "Ctrl-Shift-6");
  assert.ok(cisco.items.find((i) => i.seq === "\x1ex"), "Ctrl-Shift-6 x");
  assert.ok(cisco.items.find((i) => i.brk), "a break (ROMMON)");
});

test("pasteLines: one Return per line, as typed; a last line without one is sent without", () => {
  assert.deepEqual(L.pasteLines("conf t\r\nhostname sw\nend\n"), ["conf t\r", "hostname sw\r", "end\r"]);
  assert.deepEqual(L.pasteLines("a\rb"), ["a\r", "b"]);
  assert.deepEqual(L.pasteLines("just this"), ["just this"]);
  assert.deepEqual(L.pasteLines("a\n\nb\n"), ["a\r", "\r", "b\r"]);
  assert.deepEqual(L.pasteLines(""), []);
});

test("sessionText: who, how, idle for how long", () => {
  assert.equal(L.sessionText({ user: "carol", via: "ssh", idle_s: 5 }), "carol (ssh), idle 5 s");
  assert.equal(L.sessionText({ user: "dave", via: "web", idle_s: 7300 }), "dave (web), idle 2 h");
});

test("speedText: what Find speed found", () => {
  assert.equal(L.speedText({ best: 115200, probes: [{ baud: 9600, readable: 0.1 }, { baud: 115200, readable: 1 }] }),
    "115200 reads as text (100%).");
  assert.equal(L.speedText({ best: 0, probes: [{ baud: 9600, bytes: 0, readable: 0 }] }),
    "No speed gave readable text: is the device on, and does it answer a Return?");
});

test("addAlerts: the texts added to the field, none twice, at most 16", () => {
  assert.deepEqual(L.addAlerts("%SYS-2-, reload", ["reload", "Traceback"]), { text: "%SYS-2-, reload, Traceback" });
  assert.deepEqual(L.addAlerts("", ["a", "b"]), { text: "a, b" });
  assert.deepEqual(L.addAlerts("A", ["a"]), { text: "A" }); // case ignored, as matching does
  const many = Array.from({ length: 15 }, (_, i) => "t" + i).join(", ");
  assert.ok(L.addAlerts(many, ["x", "y"]).error);
});

test("alertText: a port's pending alerts, for its mark", () => {
  assert.equal(L.alertText({ count: 0 }), "");
  assert.equal(L.alertText({ count: 1, last: "the device sent: Fatal trap 12" }), "1 alert: the device sent: Fatal trap 12");
  assert.equal(L.alertText({ count: 3, last: "port error: x" }), "3 alerts, the last: port error: x");
});

test("cryptoWarnings: who a choice would shut out", () => {
  const def = { tls12: false, tls_groups: ["SecP384r1MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768", "P-384", "P-256", "P-521"],
    tls_ciphers: ["AES-256-GCM", "AES-128-GCM"],
    ssh_kex: ["mlkem768x25519-sha256", "curve25519-sha256"], ssh_ciphers: ["aes256-ctr"], ssh_macs: ["hmac-sha2-256-etm@openssh.com"] };
  const me = { version: "TLS 1.3", group: "X25519MLKEM768", cipher: "AES-256-GCM", groups: ["X25519MLKEM768", "P-384", "P-256"], ciphers: ["AES-256-GCM", "AES-128-GCM"] };
  const only = Object.assign({}, me, { groups: ["X25519MLKEM768"], ciphers: ["AES-256-GCM"] }); // what it offered is not known
  assert.deepEqual(L.cryptoWarnings(def, me), []);
  assert.deepEqual(L.cryptoWarnings(Object.assign({}, def, { tls_ciphers: ["AES-256-GCM"] }), me), []);
  assert.deepEqual(L.cryptoWarnings(Object.assign({}, def, { tls_ciphers: [] }), me), ["TLS ciphers: at least one is needed."]);
  assert.deepEqual(L.cryptoWarnings(Object.assign({}, def, { tls_ciphers: ["AES-128-GCM"] }), me), []);
  assert.deepEqual(L.cryptoWarnings(Object.assign({}, def, { tls_ciphers: ["AES-128-GCM"] }), only), ["Web UI: this browser does not have this cipher (it has AES-256-GCM): the unit will refuse the change."]);
  const strong = Object.assign({}, def, { tls_groups: ["SecP384r1MLKEM1024", "P-384"] });
  assert.deepEqual(L.cryptoWarnings(strong, me), []);
  assert.deepEqual(L.cryptoWarnings(strong, only), ["Web UI: this browser has none of these groups (it has X25519MLKEM768): the unit will refuse the change."]);
  assert.deepEqual(L.cryptoWarnings(Object.assign({}, def, { tls_ciphers: ["AES-128-GCM"] }), { version: "", group: "", cipher: "", groups: [], ciphers: [] }), []);
  const pq = Object.assign({}, def, { tls_groups: ["SecP384r1MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768"],
    ssh_kex: ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"] });
  const w = L.cryptoWarnings(pq, me);
  assert.ok(w.some((x) => /browsers and tools without post-quantum/i.test(x)), w.join("|"));
  assert.ok(w.some((x) => /OpenSSH 9.0/.test(x)), w.join("|"));
  const noBrowser = Object.assign({}, pq, { tls_groups: ["SecP384r1MLKEM1024"] });
  assert.ok(L.cryptoWarnings(noBrowser, me).some((x) => /this browser/.test(x)));
  assert.ok(L.cryptoWarnings(Object.assign({}, def, { ssh_kex: ["mlkem768x25519-sha256"] }), me).some((x) => /OpenSSH 9.9/.test(x)));
  assert.ok(L.cryptoWarnings(Object.assign({}, def, { ssh_kex: [] }), me).some((x) => /at least one/.test(x)));
  assert.ok(L.cryptoWarnings(Object.assign({}, pq, { tls12: true }), me).some((x) => /TLS 1.2 has no post-quantum/.test(x)));
});

test("findLine: the next or previous match, case ignored, wrapping round", () => {
  const lines = ["Router> show ver", "Cisco IOS Software", "router uptime is 2 weeks", "Router>"];
  assert.deepEqual(L.findLine(lines, "router", -1, 1), { row: 0, col: 0 });
  assert.deepEqual(L.findLine(lines, "router", 0, 1), { row: 2, col: 0 });
  assert.deepEqual(L.findLine(lines, "router", 3, 1), { row: 0, col: 0 }, "wraps to the top");
  assert.deepEqual(L.findLine(lines, "router", 2, -1), { row: 0, col: 0 });
  assert.deepEqual(L.findLine(lines, "router", 0, -1), { row: 3, col: 0 }, "wraps to the bottom");
  assert.deepEqual(L.findLine(lines, "IOS", -1, 1), { row: 1, col: 6 });
  assert.equal(L.findLine(lines, "nowhere", -1, 1), null);
  assert.equal(L.findLine(lines, "", -1, 1), null);
});

test("fontStep: the terminal's text size, 9 to 28; 0 is the default", () => {
  assert.equal(L.fontStep(14, 1), 15);
  assert.equal(L.fontStep(28, 1), 28);
  assert.equal(L.fontStep(9, -1), 9);
  assert.equal(L.fontStep(20, 0), 14);
  assert.equal(L.fontStep(NaN, 1), 15);
});

test("scrollbackName: a file name for a port's scrollback", () => {
  const d = new Date(2026, 11, 4, 15, 7, 9);
  assert.equal(L.scrollbackName(3, "core sw/1", d), "port3-core-sw-1-20261204-150709.txt");
  assert.equal(L.scrollbackName(12, "", d), "port12-20261204-150709.txt");
  assert.equal(L.scrollbackName(101, "core-sw", d), "NET-A-core-sw-20261204-150709.txt", "a system: its label");
  assert.equal(L.scrollbackName("116", "", d), "NET-P-20261204-150709.txt", "the port page's data-port, a string");
  assert.equal(L.scrollbackName("d1:1", "", d), "portd1:1-20261204-150709.txt", "not a number: as it is");
});

test("themeNext: Auto, Light, Dark, round", () => {
  assert.equal(L.themeNext("auto"), "light");
  assert.equal(L.themeNext("light"), "dark");
  assert.equal(L.themeNext("dark"), "auto");
  assert.equal(L.themeNext("junk"), "light");
});

test("termThemes: each a whole xterm.js theme; the default first; unknown names give the default", () => {
  const keys = ["foreground", "background", "cursor", "selectionBackground", "black", "red", "green", "yellow", "blue",
    "magenta", "cyan", "white", "brightBlack", "brightRed", "brightGreen", "brightYellow", "brightBlue", "brightMagenta",
    "brightCyan", "brightWhite"];
  const names = L.termThemes.map((t) => t.key);
  assert.equal(names[0], "default");
  for (const k of ["green", "amber", "white", "paper", "solarized-dark", "solarized-light", "ocean", "novel"]) assert.ok(names.includes(k), k);
  for (const t of L.termThemes) {
    assert.ok(t.label, t.key);
    for (const k of keys) assert.match(t.theme[k], /^#[0-9a-f]{6}([0-9a-f]{2})?$/i, t.key + " " + k);
  }
  assert.equal(L.termTheme("green").theme.foreground.toLowerCase(), "#33ff33");
  assert.equal(L.termTheme("nonesuch").key, "default");
});

test("netRead: every field the form fills is read, the rollback time too", () => {
  const cfg = { hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "off" }, dns: ["1.1.1.1"], ntp: [], rollback_minutes: 6 };
  const filled = L.netForm(cfg);
  // The form loaded with 6 and saved unchanged sends 6.
  assert.equal(L.netBody(L.netRead(function (k) { return filled[k]; })).body.rollback_minutes, 6);
  // A time chosen in the menu reaches the body sent.
  const chosen = Object.assign({}, filled, { rollback_minutes: "8" });
  assert.equal(L.netBody(L.netRead(function (k) { return chosen[k]; })).body.rollback_minutes, 8);
  // Every field netForm fills is asked for.
  const asked = [];
  L.netRead(function (k) { asked.push(k); return ""; });
  assert.deepEqual(asked.sort(), Object.keys(filled).filter(function (k) { return !/_accept_ra$/.test(k); }).sort());
});

test("mothership tab: the enrolment, via Internet, and each link with its address", () => {
  const when = function (t) { return "at " + t; };
  assert.equal(L.mshipState({ configured: false, enrolled: true, held: "why" }), "Enrolled, but the link to mothership is stopped (why). Leave the mothership and join it again, or restart the unit to try the link once more.");
  assert.equal(L.mshipState({ configured: false }), "Not enrolled: this unit is not joined to a mothership.");
  assert.equal(L.mshipState({ configured: true, name: "rack-3" }), "Enrolled as rack-3.");
  assert.equal(L.mshipState({ configured: false, enrolled: true }), "Enrolled; the link to mothership is not running yet (it starts within seconds of a join).");
  assert.equal(L.mshipState({ configured: true, name: "rack-3", internet: true }),
    "Enrolled as rack-3, via Internet: this unit reaches mothership over the Internet.");
  const up = { mothership: "ms-a", address: "192.0.2.10:7022", connected: true, since: "t1" };
  assert.equal(L.mshipLink(up, true, when), "ms-a (192.0.2.10:7022): connected via Internet since at t1");
  assert.equal(L.mshipLink(up, false, when), "ms-a (192.0.2.10:7022): connected since at t1");
  // before any database the mothership's name is its address: given once
  assert.equal(L.mshipLink({ mothership: "192.0.2.10:7022", address: "192.0.2.10:7022", connected: false, error: "refused" }, true, when),
    "192.0.2.10:7022: not connected (refused)");
  // a status file of an older con-uplink, without the address
  assert.equal(L.mshipLink({ mothership: "ms-a", connected: false }, false, when), "ms-a: not connected");
});

test("mothership tab: the databases held, each with its hash's first 12 digits", () => {
  const h = "0123456789abcdef".repeat(6);
  assert.equal(L.mshipDB({ db_version: 7, db_generation: 1, db_hash: h }), "version 7, generation 1, hash 0123456789ab");
  // a database without a hash (from an older mothership), or none yet
  assert.equal(L.mshipDB({ db_version: 7, db_generation: 1 }), "version 7, generation 1");
  assert.equal(L.mshipDB({ db_version: 0, db_generation: 0 }), "none yet");
  assert.equal(L.mshipTags({ tags_version: 3, tags_hash: h }), "version 3, hash 0123456789ab");
  assert.equal(L.mshipTags({ tags_version: 0, tags_hash: h }), "version 0, hash 0123456789ab"); // no tag made yet
  assert.equal(L.mshipTags({ tags_version: 0 }), "none yet");
  assert.equal(L.mshipTags({}), "none yet"); // a status file of an older con-uplink
});

test("mothership join form: address, name, code, fingerprint and the box, trimmed; all four needed", () => {
  const form = { "mship-address": " 192.0.2.10 ", "mship-name": "rack-3", "mship-code": " Zq7c-code\n", "mship-fingerprint": "ab:cd ", "mship-internet": true };
  const get = function (k) { return form[k]; };
  assert.deepEqual(L.mshipJoin(get), { body: { address: "192.0.2.10", name: "rack-3", code: "Zq7c-code", fingerprint: "ab:cd", internet: true } });
  form["mship-internet"] = false;
  assert.equal(L.mshipJoin(get).body.internet, false);
  ["mship-address", "mship-name", "mship-code", "mship-fingerprint"].forEach(function (k) {
    const was = form[k];
    form[k] = "  ";
    assert.ok(L.mshipJoin(get).error, k + " empty: no error");
    form[k] = was;
  });
  // a unit with USB consoles asks for them: no answer is no join
  form["mship-usb"] = "";
  assert.match(L.mshipJoin(get).error, /USB consoles.*yes or no/);
  form["mship-usb"] = "yes";
  assert.equal(L.mshipJoin(get).body.usb, true);
  form["mship-usb"] = "no";
  assert.equal(L.mshipJoin(get).body.usb, false);
});

test("mothership policy: the form round-trips, unset values left to the defaults", () => {
  const set = { ports: "watch", shell: "", updates: "on", restore: "", admin: "off" };
  const form = L.mshipPolicyForm(set);
  assert.deepEqual(form, { "mship-pol-ports": "watch", "mship-pol-shell": "", "mship-pol-restore": "" });
  const same = { restart: false, take: "off" };
  assert.deepEqual(L.mshipPolicyRead(function (id) { return form[id]; }, { set: set }, same, same), set);
  // a policy with keys missing (an older answer): those are unset
  assert.deepEqual(L.mshipPolicyRead(function (id) { return L.mshipPolicyForm({ ports: "none" })[id]; }, { set: { ports: "none" } }, same, same),
    { ports: "none", shell: "", updates: "", restore: "", admin: "" });
  // what has one control with its switch follows the control, where that was changed
  const read = function (now) { const p = L.mshipPolicyRead(function (id) { return form[id]; }, { set: set }, same, Object.assign({}, same, now)); return [p.updates, p.admin]; };
  assert.deepEqual([read({ take: "once" }), read({ restart: true })], [["on", "off"], ["on", "on"]]);
  assert.equal(L.mshipPolicyRead(function () { return ""; }, null, { restart: true, take: "on" }, same).updates, "off");
  assert.deepEqual([L.mshipBoth(true, true, "restart"), L.mshipBoth(false, false, "restart")], [{ on: true, why: "" }, { on: false, why: "" }]);
  assert.match(L.mshipBoth(true, false, "updates").why, /^Off: the unit's policy allows it, but .* Choosing once or on here sets both\.$/);
  assert.match(L.mshipBoth(false, true, "restart").why, /^Off: it is turned on .* policy does not allow it\. A tick here sets both\.$/);
});

test("mothership policy: what is in force, over the Internet or not", () => {
  const d = { set: {}, effective: { ports: "use", shell: "on", updates: "off", restore: "off", admin: "off" },
    effective_internet: { ports: "use", shell: "off", updates: "off", restore: "off", admin: "off" } };
  assert.equal(L.mshipPolicyNote(d, false), "In force: ports use, updates off, administration off.");
  assert.equal(L.mshipPolicyNote(d, true), "In force (this unit reaches mothership over the Internet): ports use, updates off, administration off.");
  assert.equal(L.mshipPolicyNote(Object.assign({ error: "damaged" }, d), false),
    "The policy's file cannot be read (damaged): nothing is allowed until it is saved again. In force: ports use, updates off, administration off.");
  assert.equal(L.mshipPolicyNote(Object.assign({ unsaved: "no room" }, d), false),
    "NOT SAVED: no room. In force: ports use, updates off, administration off.");
});

test("net-form-both: the mode both keeps its address and no gateway is sent", () => {
  const f = L.netForm({ hostname: "x", eth0: { mode: "both", address: "192.168.0.1/24" }, eth1: { mode: "off" } });
  assert.equal(f.eth0_mode, "both");
  assert.equal(f.eth0_address, "192.168.0.1/24");
  const r = L.netBody(Object.assign({}, f, { eth0_gateway: "192.168.0.254" }));
  assert.deepEqual(r.body.eth0, { mode: "both", address: "192.168.0.1/24", accept_ra: true });
  assert.ok(L.netBody(Object.assign({}, f, { eth0_address: "192.168.0" })).error, "no prefix");
});

test("net-form-dhcp-server: the range is read, sent for a fixed socket only, and cleared", () => {
  const c = { hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "static", address: "192.168.250.1/24", dhcp_server: { from: "192.168.250.100", to: "192.168.250.199" } } };
  const f = L.netForm(c);
  assert.equal(f.eth1_dhcp_from, "192.168.250.100");
  assert.equal(f.eth1_dhcp_to, "192.168.250.199");
  assert.equal("eth0_dhcp_from" in f, false);
  assert.deepEqual(L.netBody(f).body.eth1, { mode: "static", address: "192.168.250.1/24", accept_ra: false, dhcp_server: { from: "192.168.250.100", to: "192.168.250.199" } });
  assert.equal("dhcp_server" in L.netBody(Object.assign({}, f, { eth1_dhcp_from: "", eth1_dhcp_to: "" })).body.eth1, false);
  assert.equal("dhcp_server" in L.netBody(Object.assign({}, f, { eth1_mode: "dhcp" })).body.eth1, false);
  assert.ok(L.netBody(Object.assign({}, f, { eth1_dhcp_to: "" })).error, "one end only");
  // netRead reads the DHCP server's fields too when the page has them, even if netForm left them out
  const more = ["eth0_dhcp_from", "eth0_dhcp_to", "eth1_dhcp_from", "eth1_dhcp_to"];
  const read = L.netRead(function (k) { return k.indexOf("eth1_dhcp") === 0 ? f[k] : ""; }, more);
  assert.equal(read.eth1_dhcp_to, "192.168.250.199");
  assert.equal(read.eth0_dhcp_from, "");
  assert.equal("eth1_dhcp_to" in L.netRead(function () { return ""; }), false, "not asked where the page lacks them");
});

test("net-form-accept-ra: on for eth0 and off for eth1 unless set, sent only where the page has the box", () => {
  const f = L.netForm({ hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "static", address: "192.168.250.1/24" } });
  assert.equal(f.eth0_accept_ra, true);
  assert.equal(f.eth1_accept_ra, false);
  // A file from before the setting with IPv6 "automatic" means advertisements on.
  const older = L.netForm({ hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "off", v6: "auto" } });
  assert.equal(older.eth1_accept_ra, true);
  assert.ok(L.netBody(older).body);
  const set = L.netForm({ hostname: "x", eth0: { mode: "dhcp", accept_ra: false }, eth1: { mode: "off", accept_ra: true } });
  assert.equal(set.eth0_accept_ra, false);
  assert.equal(set.eth1_accept_ra, true);
  // Sent for every mode: a socket with IPv4 off may still run IPv6.
  const body = L.netBody(set).body;
  assert.deepEqual(body.eth0, { mode: "dhcp", accept_ra: false });
  assert.deepEqual(body.eth1, { mode: "off", accept_ra: true });
  const more = ["eth0_accept_ra", "eth1_accept_ra"];
  const read = L.netRead(function (k) { return set[k]; }, more);
  assert.equal(read.eth1_accept_ra, true);
  const without = L.netRead(function (k) { return set[k]; });
  assert.equal("eth0_accept_ra" in without, false, "not asked where the page lacks it");
  assert.equal("accept_ra" in L.netBody(without).body.eth0, false);
  const html = require("fs").readFileSync(__dirname + "/../templates/console.html", "utf8");
  for (const e of ["eth0", "eth1"]) {
    assert.ok(html.includes('<div data-needs="accept-ra"><label class="check"><input type="checkbox" name="' + e + '_accept_ra">'), e + " box");
  }
  assert.ok(html.includes("Off on a port where you plug in a laptop that shares its connection, so the unit does not route through it"));
});

test("net-form-accept-ra: IPv6 automatic is refused with advertisements off", () => {
  const text = "IPv6 auto needs router advertisements: turn them on, or choose static or off";
  const f = L.netForm({ hostname: "x", eth0: { mode: "dhcp" }, eth1: { mode: "static", address: "192.168.250.1/24", v6: "auto", accept_ra: false } });
  assert.equal(L.netBody(f).error, text);
  assert.equal(L.netBody(f).tab, "eth1");
  assert.ok(L.netBody(Object.assign({}, f, { eth1_accept_ra: true })).body);
  for (const v6 of ["", "off"]) assert.ok(L.netBody(Object.assign({}, f, { eth1_v6: v6 })).body, "IPv6 " + v6);
  const fixed = Object.assign({}, f, { eth1_v6: "static", eth1_v6_address: "2001:db8::1/64" });
  assert.ok(L.netBody(fixed).body);
});

test("net-form template: IPv6 as IPv4 says what it is", () => {
  const html = require("fs").readFileSync(__dirname + "/../templates/console.html", "utf8");
  const option = '<option value="">as IPv4: off when IPv4 is off, else automatic</option>';
  assert.equal(html.split(option).length - 1, 2);
});

test("net-form template: the extensions carry data-needs, so a unit without them never shows them", () => {
  const html = require("fs").readFileSync(__dirname + "/../templates/console.html", "utf8");
  for (const e of ["eth0", "eth1"]) {
    assert.ok(html.includes('<option value="both" data-needs="net-both">DHCP and a fixed address</option>'), "both choice");
    assert.ok(new RegExp('<div class="row2 dhcpsrv" data-for="' + e + '" data-needs="dhcp-server">').test(html), e + " DHCP server fields");
  }
});

test("net-form template: the default time servers are named, on every unit", () => {
  const html = require("fs").readFileSync(__dirname + "/../templates/console.html", "utf8");
  assert.ok(html.includes('None: those DHCP offers, else 0, 1 and 2.pool.ntp.org.</p>'));
});

// A defined system (kind "system") has no break: its Keys menu has neither the break nor
// SysRq (a break, then a letter); the rest is the serial port's menu.
test("keyMenu: without a break (a system): no break, no SysRq, the rest as it was", () => {
  const all = L.keyMenu(), none = L.keyMenu(true);
  assert.equal(none.flatMap((g) => g.items).filter((i) => i.brk || i.sysrq).length, 0);
  assert.ok(none.every((g) => g.items.length > 0), "no empty group");
  assert.deepEqual(none.map((g) => g.title), all.map((g) => g.title).filter((t) => !/^break$|sysrq/i.test(t)));
  const cisco = none.find((g) => /cisco/i.test(g.title));
  assert.deepEqual(cisco.items.map((i) => i.label), all.find((g) => /cisco/i.test(g.title)).items.filter((i) => !i.brk).map((i) => i.label));
  assert.deepEqual(L.keyMenu(false), all);
});

test("lineOf: a serial port's line settings; a system's host, never a serial line", () => {
  assert.equal(L.lineOf(port({})), "9600 8N1");
  assert.equal(L.lineOf(port({ kind: "serial" })), "9600 8N1");
  const sys = port({ n: 101, kind: "system", host: "core-sw.example", label: "core-sw" });
  assert.equal(L.lineOf(sys), "core-sw.example");
  assert.doesNotMatch(L.tileTitle(sys), /8N1/);
  assert.match(L.tileTitle(sys), /^NET-A · core-sw\n.* · core-sw\.example\n/);
  assert.equal(L.lineOf(port({ kind: "system" })), "");
});

// The Systems form (Settings › Systems): a definition to the form's fields and back, and the
// credentials request, which says only what changes.
test("systemForm and systemBody", () => {
  const v = { n: 103, name: "core-sw", host: "sw.example", tcp_port: 2222, username: "netops", ssh_off: false, ssh_port: 0,
    log_off: true, idle_min: 5, alerts: ["%SYS-2-"], algorithms: { kex: ["diffie-hellman-group1-sha1"] }, key: "lab" };
  const f = L.systemForm(v);
  assert.deepEqual(f, { type: "ssh", name: "core-sw", host: "sw.example", tcp_port: "2222", username: "netops", ssh_port: "3103",
    log: false, idle: "5", alerts: "%SYS-2-", key: "lab" });
  const algos = { kex: ["diffie-hellman-group1-sha1"], ciphers: [], macs: [], hostkeys: [] };
  assert.deepEqual(L.systemBody(f, 103, algos), { body: { name: "core-sw", host: "sw.example", tcp_port: 2222, username: "netops",
    ssh_off: false, ssh_port: 0, log_off: true, idle_min: 5, alerts: ["%SYS-2-"], algorithms: algos, key: "lab" } });
  assert.equal(L.systemBody(Object.assign({}, f, { ssh_port: "4103" }), 103, algos).body.ssh_port, 4103);
  const off = L.systemBody(Object.assign({}, f, { ssh_port: "" }), 103, algos).body;
  assert.deepEqual([off.ssh_off, off.ssh_port], [true, 0], "empty: no port on this unit");
  assert.equal(L.systemForm(Object.assign({}, v, { ssh_off: true, ssh_port: 4103 })).ssh_port, "");
  assert.equal(L.systemBody(Object.assign({}, f, { key: "" }), 103, algos).body.key, "", "none: the key taken away");
  // A new system: SSH off, port 22, no key, nothing else said.
  assert.deepEqual(L.systemForm(null), { type: "ssh", name: "", host: "", tcp_port: "22", username: "", ssh_port: "", log: true, idle: "0", alerts: "", key: "" });
  assert.match(L.systemBody(Object.assign({}, f, { name: "" }), 103, algos).error, /name/);
  assert.match(L.systemBody(Object.assign({}, f, { name: "a b" }), 103, algos).error, /name/);
  assert.match(L.systemBody(Object.assign({}, f, { host: " " }), 103, algos).error, /address/);
  assert.match(L.systemBody(Object.assign({}, f, { username: "" }), 103, algos).error, /user name/);
});

// A system reached by Telnet: no user name, key or algorithms, and its port 23.
test("a system by Telnet: form, body, tile, break", () => {
  const v = { n: 102, name: "old-sw", host: "old.example", tcp_port: 23, username: "", ssh_off: true, algorithms: {},
    protocol: "telnet" };
  const f = L.systemForm(v);
  assert.equal(f.type, "telnet");
  const none = { kex: [], ciphers: [], macs: [], hostkeys: [] };
  const typed = Object.assign({}, f, { username: "left", key: "lab", tcp_port: "" });
  assert.deepEqual(L.systemBody(typed, 102, { kex: ["x"], ciphers: [], macs: [], hostkeys: [] }).body, { name: "old-sw", host: "old.example",
    tcp_port: 23, username: "", ssh_off: true, ssh_port: 0, log_off: false, idle_min: 0, alerts: [], algorithms: none, key: "", protocol: "telnet" });
  assert.equal(L.protocolOf({}), "ssh");
  assert.equal(L.protocolOf({ protocol: "newer" }), "", "a newer con-ng's");
  // A newer con-ng's word goes back as it is: the unit refuses it, and never makes it SSH in silence.
  const later = L.systemForm(Object.assign({}, v, { protocol: "newer" }));
  assert.equal(later.type, "newer");
  assert.equal(L.systemBody(later, 102, none).body.protocol, "newer");
  const p = { n: 102, kind: "system", host: "old.example", protocol: "telnet" };
  assert.equal(L.lineOf(p), "old.example · Telnet, not encrypted");
  assert.equal(L.lineOf({ n: 101, kind: "system", host: "sw.example" }), "sw.example");
  assert.equal(L.hasBreak(p, true), true);
  assert.equal(L.hasBreak({ n: 101, kind: "system" }, true), false);
  assert.equal(L.hasBreak(undefined, true), false);
  assert.equal(L.hasBreak({ n: 1 }, false), true);
  // The list's words.
  assert.equal(L.systemPresentation(v), "HTML5");
  assert.equal(L.systemPresentation({ n: 101, ssh_off: false }), "HTML5, port 3101");
  assert.equal(L.systemPresentation({ n: 101, ssh_port: 2201 }), "HTML5, port 2201");
  assert.equal(L.systemPresentation({ n: 101, protocol: "newer" }), "");
  assert.deepEqual([[v, true], [v, false], [{ protocol: "newer" }, true], [{}, true], [{ host_key_fingerprint: "x", login_refused: "t" }, true],
    [{ host_key_fingerprint: "x", needs_credentials: true }, true], [{ host_key_fingerprint: "x" }, true],
    [{ host_key_fingerprint: "x", needs_credentials: true, login_lost: "why" }, true], [{ host_key_fingerprint: "x", login_lost: "why" }, true]].map(function (c) { return L.systemState(c[0], c[1]); }),
  ["ready", "left out of this unit", "needs a newer con-ng", "host key not accepted", "login refused", "no login saved", "ready", "login cannot be read", "login cannot be read"]);
});

// The sub-tab a refusal belongs to: the services' texts, as they are.
test("systemErrorTab", () => {
  for (const [text, tab] of [["The user name is needed.", "sys-login"], ["the user name is needed", "sys-login"],
    ["The system was saved, but not its password: the password is too long (at most 1024 bytes)", "sys-login"],
    ["the key lab is not on this unit: make it or paste it under Keys", "sys-login"], ["idle time -1 minutes: 0 (never) to 1440", "sys-login"],
    ["TCP port 70000: 1 to 65535", ""], ["TCP port 22 is the unit's own SSH", ""],
    ["SSH to port 4 and NET-A would both be on TCP port 3004", ""],
    ['"3des-cbc" is chosen twice', "sys-algos"], ['"hmac-md5" is not an algorithm the client offers', "sys-algos"],
    ['"k" is chosen twice', "sys-algos"], ['"ssh-rsa" is chosen twice', "sys-algos"], ["ChaCha20 is not offered", "sys-algos"],
    ["an alert's text: 1 to 64 characters", "sys-logs"], ["the host key is not one OpenSSH key", "sys-hostkeys"],
    ['the host "-x" is not an address or a host name', ""], ["The name: 1 to 32 letters, digits, '.', '-' and '_'.", ""],
    ["the system's name: 1 to 32 letters", ""], ['systems NET-A and NET-B are both named "edge"', ""]]) {
    assert.equal(L.systemErrorTab(text), tab, text);
  }
});

// The connection's line and button: never a word that the saved values are the form's.
test("connState and connButton", () => {
  const v = { host_key_fingerprint: "SHA256:x" }, at = "22:31";
  const say = function (s) { return s.word + s.text; };
  assert.equal(say(L.connState(v, { ok: true, at: at }, false)), "Works tested 22:31, host key accepted.");
  assert.equal(say(L.connState(v, { ok: false, at: at, why: "no answer" }, false)), "Failed 22:31: no answer");
  assert.equal(say(L.connState({}, null, false)), "Host key not accepted: the unit does not connect yet.");
  assert.equal(say(L.connState(Object.assign({ login_refused: "x" }, v), null, false)), "Failed: the login was refused.");
  assert.match(say(L.connState(v, null, false)), /^Host key accepted\. Not tested/);
  assert.match(say(L.connState(v, { ok: true, at: at }, true)), /changes that are not saved/);
  assert.match(say(L.connState(null, null, true)), /^Not connected yet/);
  assert.deepEqual([L.connButton(v, false), L.connButton(v, true), L.connButton({}, false), L.connButton(null, true)],
    ["Test connection", "Save and test connection", "First connection", "Save and make first connection"]);
});

// The password alone goes to the secret route (a key is chosen by name in the definition).
test("secretBody", () => {
  assert.equal(L.secretBody({ password: "", pw_clear: false }), null);
  const shown = L.shownOf({ host: "h", username: "u", tcp_port: 22 }, "SHA256:x");
  assert.deepEqual(shown, { protocol: "ssh", host: "h", tcp_port: 22, user: "u", domain: "", sec: "", tls: "", pin: "SHA256:x" });
  assert.deepEqual(L.secretBody({ password: "pw", pw_clear: false }, shown), { password: "pw", for: shown });
  assert.deepEqual(L.shownOf({ protocol: "vnc", host: "h", tcp_port: 5900, screen: { user: "u", sec: "x509-vnc", tls: "new" } }, "ab"),
    { protocol: "vnc", host: "h", tcp_port: 5900, user: "u", domain: "", sec: "x509-vnc", tls: "new", pin: "ab" });
  assert.deepEqual(L.secretBody({ password: "pw", pw_clear: true }, shown), { password: "" });
});

// Keys (Settings › Systems): the Add key request, made or pasted; the types in words; the
// choice of a system's key, a key without its private half shown and marked, and not
// chosen; who uses a key.
test("keyBody, keyTypeText, keyChoices, usedByText", () => {
  assert.deepEqual(L.keyBody({ name: "lab", paste: false, type: "ecdsa-p384", private_key: "ignored" }), { body: { name: "lab", type: "ecdsa-p384" } });
  assert.deepEqual(L.keyBody({ name: "old", paste: true, type: "ecdsa-p384", private_key: "-----BEGIN X-----" }), { body: { name: "old", private_key: "-----BEGIN X-----" } });
  assert.match(L.keyBody({ name: "a b", paste: false, type: "ecdsa-p384" }).error, /name/);
  assert.match(L.keyBody({ name: "", paste: false, type: "ecdsa-p384" }).error, /name/);
  assert.match(L.keyBody({ name: "x", paste: true, private_key: "  " }).error, /Paste the private key/);
  assert.deepEqual(L.KEY_TYPES.map(function (t) { return t[1]; }), ["ECDSA P-384", "ECDSA P-521", "RSA 4096", "RSA 3072", "RSA 2048 (for older devices)"]);
  assert.equal(L.KEY_TYPES[0][0], "ecdsa-p384");
  assert.equal(L.keyTypeText({ type: "rsa-2048", public: "ssh-rsa AAAA x" }), "RSA 2048");
  assert.equal(L.keyTypeText({ type: "imported", public: "ssh-ed25519 AAAA x" }), "pasted (ssh-ed25519)");
  const keys = [{ name: "b", private: true }, { name: "a", private: false }, { name: "c", private: true }];
  assert.deepEqual(L.keyChoices(keys, ""), [{ value: "", text: "none", disabled: false, selected: true },
    { value: "a", text: "a (its private half is not on this unit)", disabled: true, selected: false },
    { value: "b", text: "b", disabled: false, selected: false }, { value: "c", text: "c", disabled: false, selected: false }]);
  // The system's own key, though not here: shown and kept, marked.
  assert.deepEqual(L.keyChoices(keys, "a")[1], { value: "a", text: "a (its private half is not on this unit)", disabled: false, selected: true });
  assert.deepEqual(L.keyChoices([], "gone"), [{ value: "", text: "none", disabled: false, selected: false },
    { value: "gone", text: "gone (not on this unit)", disabled: false, selected: true }]);
  // Named in another letter case: the key's own name is chosen (a name is found without
  // regard to case), never a choice the pull-down does not have.
  const chosen = L.keyChoices(keys, "B").filter(function (c) { return c.selected; });
  assert.deepEqual(chosen, [{ value: "b", text: "b", disabled: false, selected: true }]);
  assert.equal(L.usedByText([101, 103]), "NET-A, NET-C");
  const t0 = Date.parse("2026-12-14T11:00:00Z");
  assert.equal(L.runningFor("2026-12-14T11:00:00Z", t0 + 75000), "1:15");
  assert.equal(L.runningFor("2026-12-14T11:00:00Z", t0 + 5000), "0:05");
  assert.equal(L.runningFor("2026-12-14T11:00:00Z", t0 + 3723000), "1:02:03");
  assert.equal(L.runningFor("2026-12-14T11:00:00Z", t0 - 9000), "0:00", "another clock ahead");
  assert.equal(L.usedByText([]), "none");
});

// portLabel: what a person sees a port called by (E-23): a serial port's number, a defined
// system's NET-A to NET-P (101 to 116). The number stays in URLs, the JSON and the files.
test("portLabel: a serial port's number, a system's NET-A to NET-P", () => {
  assert.equal(L.portLabel(1, "serial"), "1");
  assert.equal(L.portLabel(3, "serial"), "3");
  assert.equal(L.portLabel(48, "serial"), "48");
  assert.equal(L.portLabel(3), "3", "no kind (the Opengear's JSON): its number");
  assert.equal(L.portLabel(101, "system"), "NET-A");
  assert.equal(L.portLabel(102, "system"), "NET-B");
  assert.equal(L.portLabel(116, "system"), "NET-P");
  assert.equal(L.portLabel(117, "system"), "117", "not a system's number");
  assert.equal(L.portLabel(100, "system"), "100");
  assert.equal(L.portLabel(101, "serial"), "101", "a serial port is its number, whatever it is");
  assert.equal(L.portLabel(101), "NET-A", "no kind: a system's number is a system");
  assert.equal(L.portLabel("101"), "NET-A", "the port page's data-port, a string");
  assert.equal(L.portLabel("3"), "3");
  assert.equal(L.portLabel("d1:1"), "d1:1", "not a number: as it is");
  const all = [];
  for (let n = 101; n <= 116; n++) all.push(L.portLabel(n, "system"));
  assert.equal(all.join(" "), "NET-A NET-B NET-C NET-D NET-E NET-F NET-G NET-H NET-I NET-J NET-K NET-L NET-M NET-N NET-O NET-P");
});

test("tileTitle: a system's title is headed by its label", () => {
  const t = L.tileTitle(port({ n: 101, kind: "system", label: "core-sw", name: "core-sw", host: "sw.example" }));
  assert.match(t, /^NET-A · core-sw\n/);
  assert.match(L.tileTitle(port({ n: 3, kind: "serial", label: "rtr" })), /^Port 3 · rtr\n/);
});

// The public key's three forms (E-30), from its one line: as it is; wrapped in lines of 64
// (only line breaks added); RFC 4716's SSH2 block, its lines as ssh-keygen -e writes them
// for the same key (testdata: ssh-keygen -e of the throwaway test keys; their Comment line,
// ssh-keygen's own, which named the converting user and host, replaced and not compared).
test("publicForms", () => {
  const fs = require("fs");
  const path = require("path");
  const made = path.join(__dirname, "../../systems/testdata/keys/made");
  for (const tb of ["ecdsa-384", "ecdsa-521", "rsa-2048", "rsa-4096"]) {
    const pub = fs.readFileSync(path.join(made, "throwaway-test-key-made-" + tb + ".pub"), "utf8").trim().split(/\s+/);
    const line = pub[0] + " " + pub[1] + " lab-key.1";
    const f = L.publicForms(line, "lab-key.1");
    assert.equal(f.oneLine, line);
    assert.equal(f.wrapped.replace(/\n/g, ""), line, tb + ": only line breaks added");
    f.wrapped.split("\n").forEach(function (l, i, all) { assert.ok(l.length === 64 || (i === all.length - 1 && l.length <= 64), tb + ": line " + i + " is " + l.length); });
    const want = fs.readFileSync(path.join(__dirname, "testdata", "ssh2-throwaway-test-key-made-" + tb + ".txt"), "utf8").trim().split("\n");
    const got = f.ssh2.split("\n");
    assert.equal(got.length, want.length, tb);
    assert.equal(got[1], 'Comment: "lab-key.1"');
    got.forEach(function (l, i) { if (i !== 1) assert.equal(l, want[i], tb + ": line " + i); });
    got.forEach(function (l) { assert.ok(l.length <= 72, "a line over 72 bytes: " + l); });
  }
  // A header longer than 72 bytes goes on with a backslash (RFC 4716 3.3); a quote in the
  // name is never there (names: letters, digits, '.', '-' and '_').
  const long = L.ssh2Header("Comment", '"' + "x".repeat(80) + '"');
  long.split("\n").forEach(function (l) { assert.ok(l.length <= 72, l); });
  assert.equal(long.split("\n").map(function (l) { return l.replace(/\\$/, ""); }).join(""), 'Comment: "' + "x".repeat(80) + '"');
});

test("compactLabel: the port's number, a defined system's ID, else its label or ?", () => {
  assert.equal(L.compactLabel(port({ n: 48 })), "48");
  assert.equal(L.compactLabel(port({ n: 1 })), "1");
  assert.equal(L.compactLabel(port({ n: 101, kind: "system", label: "core" })), "NET-A");
  assert.equal(L.compactLabel(port({ n: 116, kind: "system" })), "NET-P");
  // a serial port numbered as a system is still its number
  assert.equal(L.compactLabel(port({ n: 101, kind: "serial" })), "101");
  // fallbacks
  assert.equal(L.compactLabel(port({ n: undefined, label: "core" })), "core");
  assert.equal(L.compactLabel(port({ n: null, label: "" })), "?");
  assert.equal(L.compactLabel(port({ n: "x", label: "odd" })), "odd");
  assert.equal(L.compactLabel(null), "?");
});

test("stripMode: compact only when kept so; full by default", () => {
  assert.equal(L.stripMode("compact"), "compact");
  for (const v of ["full", null, undefined, "", "Compact", "1"]) assert.equal(L.stripMode(v), "full");
});

test("termFiles: xterm's style and scripts and the tools, in order, with the version", () => {
  assert.deepEqual(L.termFiles("3f2a9c0d1e4b5a67"), {
    css: ["/static/term/vendor/xterm.css?v=3f2a9c0d1e4b5a67"],
    js: ["/static/term/vendor/xterm.js?v=3f2a9c0d1e4b5a67", "/static/term/vendor/addon-fit.js?v=3f2a9c0d1e4b5a67",
      "/static/term/termtools.js?v=3f2a9c0d1e4b5a67"] });
  assert.equal(L.termFiles("").js[0], "/static/term/vendor/xterm.js?v=");
  assert.equal(L.termFiles(undefined).css[0], "/static/term/vendor/xterm.css?v=");
  assert.equal(L.termFiles("a b&c").js[2], "/static/term/termtools.js?v=a%20b%26c");
});

test("startText: a start that is not good, as the page says it", () => {
  assert.equal(L.startText(null), "");
  assert.equal(L.startText({ uptime: "7m" }), "");
  const st = (state, i, why) => ({ start: { state, missing: "the console service", why: why || "", in: i } });
  assert.equal(L.startText(st("restart", 50)), "This start of the unit is not good. Missing: the console service. The unit restarts by itself in about 50 s, to come back to its other system.");
  assert.ok(L.startText(st("restart", 0)).endsWith("The unit restarts by itself now, to come back to its other system."));
  assert.ok(L.startText(st("held", 0, "someone is on the serial console")).endsWith("The unit does not restart by itself now: someone is on the serial console."));
  assert.ok(L.startText(st("held", 3500, "an administrator holds it from the web page")).endsWith("holds it from the web page (for 58 min more)."));
  assert.ok(L.startText(st("stays", 0, "4 restarts have not helped")).endsWith("The unit stays as it is: 4 restarts have not helped."));
  assert.deepEqual([st("restart", 5), st("held", 0), st("held", 9), st("stays", 0), {}, null].map(L.startHolds), [true, true, false, false, false, false]);
});

test("panelBanner: the front panel's last event, as the page's banner says it", () => {
  assert.equal(L.panelBanner(null), "");
  assert.equal(L.panelBanner({}), "");
  assert.equal(L.panelBanner({ event: null }), "");
  assert.equal(L.panelBanner({ event: { action: "factory reset", state: "holding", text: "Factory reset in 3 s", left: 3 } }),
    "Front panel: Factory reset in 3 s");
  assert.equal(L.panelBanner({ event: { action: "factory reset", state: "running", text: "Factory reset: restarting with factory settings. Do not power off." } }),
    "Front panel: Factory reset: restarting with factory settings. Do not power off. This page loses the unit while it restarts.");
  assert.equal(L.panelBanner({ event: { action: "reset users", state: "running", text: "Reset users: every user removed" } }),
    "Front panel: Reset users: every user removed Every session ends: log in again as admin, password admin.");
  assert.equal(L.panelBanner({ event: { action: "reset users", state: "cancelled", text: "Released: reset users cancelled" } }),
    "Front panel: Released: reset users cancelled");
  assert.equal(L.panelBanner({ event: { state: "holding", text: "" } }), "");
});

test("panelBody: the two front panel settings, both always sent", () => {
  assert.deepEqual(L.panelBody(true, false), { factory_reset: true, reset_users: false });
  assert.deepEqual(L.panelBody(0, 1), { factory_reset: false, reset_users: true });
  assert.deepEqual(L.panelBody(true, true, false), { factory_reset: true, reset_users: true, restart: false }, "the restart where the page has a box for it");
});

test("panelBannerLost: the unit stopped answering: a reset under way stays said, the rest goes", () => {
  const running = { action: "factory reset", state: "running", text: "Factory reset: restarting with factory settings. Do not power off." };
  assert.equal(L.panelBannerLost(running),
    "Front panel: Factory reset: restarting with factory settings. Do not power off. This page loses the unit while it restarts. (The unit is not answering: it may be restarting.)");
  assert.equal(L.panelBannerLost({ action: "factory reset", state: "holding", text: "Factory reset in 2 s" }),
    "Front panel: Factory reset in 2 s (The unit is not answering: it may be restarting.)");
  assert.equal(L.panelBannerLost({ action: "factory reset", state: "release", text: "Let go" }),
    "Front panel: Let go (The unit is not answering: it may be restarting.)", "the Opengear's: the reset starts at the release");
  assert.equal(L.panelBannerLost({ action: "factory reset", state: "release", text: "Let go" }, true),
    "Let go (The unit is not answering: it may be restarting.)", "a unit with the Erase button has no front panel");
  assert.equal(L.panelBanner({ event: { action: "factory reset", state: "running", text: "Factory reset: restarting." } }, true),
    "Factory reset: restarting. This page loses the unit while it restarts.");
  ["cancelled", "refused", "done", "failed"].forEach(function (st) {
    assert.equal(L.panelBannerLost({ action: "reset users", state: st, text: "x" }), "", st);
  });
  assert.equal(L.panelBannerLost(null), "");
});

test("snmpBody: the traps' form; passwords only when given", () => {
  const f = { on: true, receivers: " 192.0.2.9\n[2001:db8::9]:1162, nms.example ", user: " con-ng ", start: true, login: true, auth: "", priv: "" };
  assert.deepEqual(L.snmpBody(f), { on: true, user: "con-ng", receivers: ["192.0.2.9", "[2001:db8::9]:1162", "nms.example"], events: ["start", "login"] });
  assert.equal(L.snmpBody({ auth: "only one" }).priv_password, "", "one alone goes, for the unit to refuse");
});

test("snmp texts: the keys, the counts, the last problem", () => {
  assert.equal(L.snmpKeysText({ keys_set: false }), "No passwords are set.");
  assert.match(L.snmpKeysText({ keys_set: true }), /not in a settings backup/);
  assert.equal(L.snmpStateText({ sent: 3, dropped: 1, error: "" }), "Since the service started: 3 sent, 1 dropped.");
  assert.match(L.snmpStateText({ sent: 0, dropped: 0, error: "no route" }), /Last problem: no route\.$/);
});

test("rightsBody: the login server's rights, as the form has them", () => {
  assert.deepEqual(L.rightsBody({ on: true, level: "manage", ports: " 1-4, 7 ", except: "admin, amy" }),
    { on: true, admin: false, level: "manage", ports: "1-4,7", except: ["admin", "amy"] });
  assert.deepEqual(L.rightsBody({}), { on: false, admin: false, level: "use", ports: "", except: [] });
});

test("aaaTestText: the answer, and the rights where there are some", () => {
  assert.equal(L.aaaTestText({ reached: false, message: "refused" }), "No server answered: refused");
  assert.equal(L.aaaTestText({ reached: true, ok: true, server: "s:49", message: "" }), "Accepted by s:49");
  assert.equal(L.aaaTestText({ reached: true, ok: true, server: "s:49", message: "hi", rights: "use 1-4" }), "Accepted by s:49: hi. Rights: use 1-4");
  assert.equal(L.aaaTestText({ reached: true, ok: false, server: "s:49", message: "", rights: "" }), "Refused by s:49");
  assert.equal(L.aaaTestText({ reached: true, ok: false, server: "s:300", message: "", handshake_ms: 2387 }),
    "Refused by s:300. TLS handshake: 2.4 s of this unit's work");
  assert.equal(L.aaaTestText({ reached: false, message: "refused", handshake_ms: 2900, warning: "the last" }),
    "No server answered: refused. TLS handshake: 2.9 s of this unit's work. Warning: the last.");
  assert.equal(L.aaaWarnText({}), "");
});

test("routesBody: the rows as the API takes them; an empty row is none, half a row is said", () => {
  const row = { to: " 198.51.100.0/24 ", via: "192.0.2.254", dev: "eth0" };
  assert.deepEqual(L.routesBody([row, { to: "", via: " ", dev: "eth0" }]), { routes: [{ to: "198.51.100.0/24", via: "192.0.2.254", dev: "eth0" }] });
  assert.deepEqual(L.routesBody([]), { routes: [] });
  assert.equal(L.routesBody([{ to: "198.51.100.0", via: "192.0.2.254", dev: "eth0" }]).error, "the route to 198.51.100.0: the network with its prefix, such as 198.51.100.0/24.");
  assert.equal(L.routesBody([{ to: "198.51.100.0/24", via: "", dev: "eth0" }]).error, "the route to 198.51.100.0/24 needs a gateway.");
  assert.equal(L.routesBody([{ to: "", via: "192.0.2.254", dev: "eth0" }]).error, "the route by 192.0.2.254 needs a network, such as 198.51.100.0/24.");
});

// Systems reached through a TCP port of the unit (docs/.../2026-12-24-tls-proxy...: B1, B2).
test("a system reached through a port: form and body", () => {
  const page = { n: 103, name: "old-web", host: "192.0.2.31", tcp_port: 443, protocol: "web-oldtls", present: "both", ssh_port: 3099, ssh_off: true, open_min: 30 };
  const f = L.systemForm(page);
  assert.deepEqual([f.type, f.present, f.proxy_port, f.open_min, f.ssh_port, f.username], ["web-oldtls", "both", "3099", "30", "", ""]);
  const algos = { kex: ["x"], ciphers: [], macs: [], hostkeys: [] };
  assert.deepEqual(L.systemBody(f, 103, algos).body,
    { name: "old-web", host: "192.0.2.31", tcp_port: 443, protocol: "web-oldtls", open_min: 30, ssh_off: true, present: "both", ssh_port: 3099 });
  // A link's port is con-ng's: none is sent; missing members are the defaults.
  const link = L.systemForm({ n: 104, name: "a", host: "h", tcp_port: 80, protocol: "web-tcp", ssh_port: 3300 });
  assert.deepEqual([link.present, link.open_min], ["link", "60"]);
  assert.equal("ssh_port" in L.systemBody(link, 104, algos).body, false);
  // No web page: no presentation, and a port that has to be given.
  const tcp = Object.assign({}, f, { type: "tcp", tcp_port: "9100", present: "link" });
  assert.equal("present" in L.systemBody(tcp, 103, algos).body, false);
  assert.equal(L.systemBody(tcp, 103, algos).body.ssh_port, 3099);
  assert.match(L.systemBody(Object.assign({}, tcp, { proxy_port: "" }), 103, algos).error, /port on this unit is needed/);
  assert.match(L.systemBody(Object.assign({}, tcp, { tcp_port: "" }), 103, algos).error, /Its port is needed/);
  assert.deepEqual(["web-tls", "web-oldtls", "web-tcp", "tls", "oldtls", "tcp", "telnet", "ssh"].map(L.defaultPort), ["443", "443", "80", "443", "443", "", "23", "22"]);
  // An SSH system made one: nothing of its login goes along.
  const was = L.systemForm({ n: 101, name: "a", host: "h", tcp_port: 22, username: "netops", key: "lab", alerts: ["x"], protocol: "ssh" });
  assert.deepEqual(Object.keys(L.systemBody(Object.assign(was, { type: "web-tls", present: "link", open_min: "60" }), 101, algos).body).sort(),
    ["host", "name", "open_min", "present", "protocol", "ssh_off", "tcp_port"]);
  assert.equal(L.systemErrorTab("the device's certificate is not the one that was shown", []), "sys-cert");
});

test("a system reached through a port: list, connection, tile", () => {
  const v = { n: 103, name: "w", host: "h", tcp_port: 443, ssh_off: true, ssh_port: 3099, protocol: "web-oldtls", cert: { sha384: "ab", tls: "1.0", at: "2026-12-24" } };
  assert.deepEqual([L.systemPresentation(v), L.systemPresentation(Object.assign({}, v, { present: "both" })), L.systemPresentation(Object.assign({}, v, { present: "port" })),
    L.systemPresentation(Object.assign({}, v, { protocol: "tcp" }))], ["Pop-out 3099", "Pop-out and port 3099", "Port 3099", "Port 3099"]);
  const w = function (more) { return Object.assign({}, v, more); };
  assert.deepEqual([[v, true], [v, false], [w({ cert: undefined }), true], [w({ cert_other: "cd" }), true], [w({ port_taken: "port 5" }), true], [w({ protocol: "tcp", cert: undefined }), true],
    [w({ cert: { sha384: "ab", tls: "1.0", via: "x" } }), true]].map(function (x) { return L.systemState(x[0], true, x[1]); }),
  ["ready", "left out of this unit", "certificate not accepted", "another certificate", "port used by port 5", "ready", "through mothership only"]);
  assert.equal(L.connState(w({ cert: undefined }), null, false).word, "Certificate not accepted");
  assert.equal(L.connState(w({ cert_other: "cd" }), null, false).word, "Another certificate");
  assert.match(L.connState(v, { ok: true, at: "22:40" }, false).text, /certificate accepted/);
  assert.match(L.connState(w({ port_taken: "port 5" }), { ok: true, at: "22:40" }, false).word, /3099 is used/);
  assert.deepEqual([L.connButton(v, false), L.connButton(w({ cert: undefined }), false), L.connButton(w({ protocol: "tcp", cert: undefined }), false), L.connButton(w({ cert: undefined }), true)],
    ["Test connection", "First connection", "Test connection", "Save and make first connection"]);
  const p = { n: 103, kind: "system", label: "w", host: "192.0.2.31", protocol: "web-oldtls", present: "both", ssh_port: 3099, state: "idle", attached: [], idle_s: -1, access: "use" };
  assert.deepEqual([L.wayName(p), L.wayName({ protocol: "web-tls" }), L.wayName({ protocol: "tcp" }), L.wayName({ protocol: "telnet" }), L.wayName({})], ["insecure", "Web page", "not encrypted", "Telnet", ""]);
  assert.match(L.tileTitle(p), /^NET-C · w\n192\.0\.2\.31 · HTTP, old SSL\/TLS, insecure\nnot open\nA click opens its port on this unit, 3099/);
  assert.doesNotMatch(L.tileTitle(p), /SSH on|SSH off|Attached/);
  assert.match(L.tileTitle(Object.assign({}, p, { access: "watch" })), /not open it/);
  assert.equal(L.mark(Object.assign({}, p, { opened: true })).cls, "up");
  assert.equal(L.proxied({ protocol: "constructor" }), null);
});

test("a system reached through a port: open", () => {
  assert.deepEqual([L.openAt("unit.example", 3099, true), L.openAt("2001:db8::7", 3099, true), L.openAt("[2001:db8::7]", 3099, true), L.openAt("192.0.2.7", 3102, false)],
    ["https://unit.example:3099/", "https://[2001:db8::7]:3099/", "https://[2001:db8::7]:3099/", "192.0.2.7:3102"]);
  const st = { open: true, until_s: 3000, addresses: ["192.0.2.7"], connections: 1, failure: "", failure_s: 0, refused: [] };
  assert.equal(L.openText(st, "14:05"), "open until 14:05 for 192.0.2.7 · 1 connection");
  assert.equal(L.openNote(st), "");
  assert.equal(L.openNote(Object.assign({}, st, { until_s: 230 })), "It closes in 4 min.");
  assert.match(L.openNote(Object.assign({}, st, { failure: "NET-C does not answer", failure_s: 5 })), /^NET-C does not answer \(5 s ago\)$/);
  assert.equal(L.openText({ open: false, failure: "the time is up" }, ""), "the time is up");
});

test("a device's certificate in words", () => {
  const c = { sha384: "ab12", tls: "1.0", cipher: "AES256-SHA", subject: "CN=<b>x</b>", issuer: "CN=x", from: "2009-01-01", until: "2019-01-01", key: "RSA 1024 bits" };
  const lines = L.certLines(c, "2026-12-25");
  assert.deepEqual(lines.map(function (l) { return !!l.warn; }), [false, true, true, true, false]);
  assert.match(lines[0].text, /CN=<b>x<\/b>/); // put in as text by the page
  assert.match(lines[1].text, /it has ended/);
  assert.equal(lines[4].text, "SHA-384 ab12");
  assert.equal(L.certLines(Object.assign({}, c, { tls: "1.3", key: "EC 384 bits", until: "2030-01-01" }), "2026-12-25").some(function (l) { return l.warn; }), false);
  assert.match(L.certLines(Object.assign({}, c, { tls: "ssl3" }), "2026-12-25")[3].text, /^Connection: SSL 3,/);
  assert.match(L.certNow({ cert: { at: "2026-12-24", tls: "ssl3" } }), /accepted 2026-12-24 with SSL 3\./);
  assert.match(L.certNow({}), /None accepted/);
});

test("snapshot texts: the choice, why there is none, how far it reaches, where they are", () => {
  const s = { id: "000123-9f3c2a10", port: 3, at: "2026-12-25T03:41:07Z", alert: "the device sent: %SYS-2-MALLOCFAIL: " + "x".repeat(200), bytes: 41200 };
  const at = new Date(s.at).toLocaleString();
  assert.ok(L.snapshotText(s).startsWith("Snapshot " + at + " (2026-12-25 03:41 UTC) · the device sent: %SYS-2-MALLOCFAIL: x"));
  assert.ok(L.snapshotText(s).length < 120);
  assert.match(L.snapshotText(Object.assign({}, s, { running: true })), / \(still recording\)$/);
  assert.match(L.snapshotText(Object.assign({}, s, { memory: true })), / \(in memory only\)$/);
  assert.equal(L.snapshotNone({ count: 1, snapshot: "none", why: "the port's log is off" }), "No snapshot: the port's log is off.");
  assert.equal(L.snapshotNone({ count: 1, snapshot: "000123-9f3c2a10" }), "");
  assert.equal(L.snapshotNone({ count: 1 }), "", "a unit that keeps none");
  assert.equal(L.snapshotReach(217088), "A snapshot reaches at 9600 baud about 230 s after the alert, at 115200 about 19 s, and always has the last 8 KiB.");
  assert.equal(L.snapshotReach(8192), "A snapshot reaches at 9600 baud about 8.5 s after the alert, at 115200 about 0.71 s, and always has the last 8 KiB.");
  const has = function (l) { return function (k) { return l.indexOf(k) >= 0; }; };
  const st = { on: true, where: "storage", count: 3, bytes: 2 << 20, most: 32 << 20 };
  assert.equal(L.snapshotState(st, has(["logcard"])), "3 kept on the log card: 2.0 MiB of 32.0 MiB at most.");
  assert.equal(L.snapshotState(st, has([])), "3 kept on the internal USB drive: 2.0 MiB of 32.0 MiB at most.");
  assert.equal(L.snapshotState(Object.assign({}, st, { where: "memory", most: 256 << 10, bytes: 1024 }), has([])),
    "3 kept in memory only: a restart loses them. 1.0 KiB of 256.0 KiB at most.");
  assert.match(L.snapshotState(Object.assign({}, st, { reading: true }), has([])), / Those on the storage are still being read\.$/);
  assert.match(L.snapshotState(Object.assign({}, st, { slow: true }), has([])), / The storage does not answer\.$/);
});

test("snapshotBody: whole numbers in their bounds, or what is wrong", () => {
  assert.deepEqual(L.snapshotBody({ on: true, lines: "200", seconds: " 60 ", keep: "100" }), { snapshots: { on: true, lines: 200, seconds: 60, keep: 100 } });
  assert.equal(L.snapshotBody({ on: true, lines: "9", seconds: "60", keep: "100" }).error, "The lines before an alert: a whole number, 10 to 500.");
  assert.equal(L.snapshotBody({ on: true, lines: "20", seconds: "1e2", keep: "100" }).error, "The seconds after an alert: a whole number, 10 to 600.");
  assert.equal(L.snapshotBody({ on: true, lines: "20", seconds: "20", keep: "" }).error, "The snapshots kept: a whole number, 10 to 200.");
});

const upsEntry = function (o) {
  return Object.assign({ server: "192.0.2.9", port: 3493, name: "ups", link: "tls", cert: "a".repeat(96), user: "", clear_password: false, feeds: true,
    now: { n: 1, name: "ups", state: "mains", text: "on mains, 97 %, 30 min", charge: 97, runtime: 1820, notes: [] }, maker: "ACME", model: "Pow", low_at: 20,
    password_set: false, password_lost: "", login: "", offers_tls: false }, o);
};
const upsPage = function (o, ...entries) {
  return Object.assign({ entries, alerts: { battery: true, mains: true, low: true, replace: true, overload: true, silent: true, answers: true }, alert_percent: 30, alert_minutes: 10,
    shutdown: false, percent: 0, minutes: 0, wait: 120, again: false, down: { on: false, phase: "", left: 0, stopped: false, refused: "", silent: false }, starts: 0 }, o);
};
const upsNow = function (o) { return Object.assign({}, upsEntry().now, o); };

test("upsWarnings: each warning, and none for a UPS that is well", () => {
  const w = function (o, ...e) { return L.upsWarnings(upsPage(o, ...e.map(upsEntry))); };
  assert.deepEqual(w({}, {}), []);
  assert.deepEqual(w({}, { link: "clear" }), ["UPS 1 is not encrypted: anyone on the way can read and change what the UPS says."]);
  assert.match(w({ shutdown: true }, { link: "clear" })[0], / With the safe shutdown on, someone in that network can shut this unit down\.$/);
  assert.doesNotMatch(w({ shutdown: true }, { link: "clear", feeds: false })[0], /shut this unit down/);
  assert.match(w({}, {}, { link: "clear", offers_tls: true })[1], /^UPS 2: the server offers encryption now\. Test the connection and accept its certificate; until then no password is sent\.$/);
  // limits that are reached at once, or cannot work; the shutdown's only while it is on
  assert.deepEqual(w({}, { now: upsNow({ runtime: 480 }) }), ["UPS 1 reports 8 min on mains. The limit of 10 min for the alert is reached at once in every power cut."]);
  assert.deepEqual(w({ alert_minutes: 0 }, { now: upsNow({ runtime: 480 }) }), []);
  assert.deepEqual(w({ alert_minutes: 0, minutes: 10 }, { now: upsNow({ runtime: 480 }) }), []);
  assert.deepEqual(w({ alert_minutes: 0, minutes: 10, shutdown: true }, { now: upsNow({ runtime: 480 }) }), ["UPS 1 reports 8 min on mains. The limit of 10 min for the shutdown is reached at once in every power cut."]);
  assert.deepEqual(w({}, { now: upsNow({ state: "battery", runtime: 480 }) }), []);
  assert.deepEqual(w({}, { now: upsNow({ runtime: -1, charge: -1 }) }), ["UPS 1 reports no percent: the limit of 30 % for the alert cannot work.", "UPS 1 reports no minutes: the limit of 10 min for the alert cannot work."]);
  assert.deepEqual(w({}, { now: upsNow({ state: "silent", runtime: -1, charge: -1 }) }), []);
  assert.deepEqual(w({}, { password_lost: "why" }), ["UPS 1: the saved password cannot be read (why). Enter it again."]);
  assert.deepEqual(w({}, { login: "not logged in: x" }), ["UPS 1: not logged in: x. The server does not wait for this unit."]);
  assert.deepEqual(w({}, { login: "ok" }), []);
  // the price on a unit with little memory, once
  assert.deepEqual(w({ low_memory: "0.9 MB" }, {}, {}), ["While it is set, an encrypted UPS link takes about 0.9 MB of memory: about one session fewer at the same time, at times two."]);
  assert.equal(w({ low_memory: "0.9 MB" }, { link: "clear" }).length, 1);
  assert.match(w({ starts: 3 }, {})[0], /after another shutdown it stays off/);
});

test("ups texts: what comes after, the wait, the state, a test", () => {
  assert.match(L.upsAfter(false), /stays off until its power has been away once.*someone must unplug the unit and plug it in again\.$/);
  assert.match(L.upsAfter(true), /no second safe shutdown comes, and the power may still end hard\.$/);
  const d = upsPage().down;
  assert.equal(L.upsDown(d), "");
  assert.equal(L.upsDown(Object.assign({}, d, { phase: "wait", left: 90 })), "Safe shutdown in 90 s: the UPS is on battery and low.");
  assert.match(L.upsDown(Object.assign({}, d, { phase: "wait", left: 0, silent: true, refused: "an update is under way" })), /goes on\. It was refused and is tried again every 30 s: an update is under way\.$/);
  assert.match(L.upsDown(Object.assign({}, d, { stopped: true })), /stopped/);
  assert.match(L.upsDown(Object.assign({}, d, { phase: "going" })), /now/);
  assert.equal(L.upsState(upsEntry()), "Now: on mains, 97 %, 30 min. ACME Pow. The server says low at 20 %.");
  assert.equal(L.upsState(upsEntry({ link: "clear", login: "ok", maker: "", model: "", low_at: -1, now: upsNow({ notes: ["overload"] }) })),
    "Now: on mains, 97 %, 30 min (overload) · not encrypted. Logged in: the server waits for this unit.");
  const cert = { fingerprint: "0123456789abcdef".repeat(6), subject: "nas", until: "2036-01-01", key: "RSA 2048" };
  assert.match(L.upsTested({ error: "the server's certificate has not been accepted yet", encrypted: false, certificate: cert, accepted: false, text: "", login: "", names: [] }),
    /^Not read: the server's certificate has not been accepted yet\. The server's certificate: nas, RSA 2048, until 2036-01-01, SHA-384 01234567 89abcdef .*89abcdef\. Compare it/);
  assert.equal(L.upsTested({ error: "", encrypted: true, certificate: cert, accepted: true, text: "on mains", login: "ok", names: ["ups"] }), "It works: on mains. Encrypted. The login works. The server has: ups.");
  assert.deepEqual(L.statusParts({ ups: { text: "on battery, 64 %, 23 min", down: { phase: "wait", left: 90 } } }, function () { return false; }), ["SAFE SHUTDOWN in 90 s", "UPS: on battery, 64 %, 23 min"]);
});

test("status: a shutdown under way is said, and an outage is watched closely", () => {
  const on = { ups: { text: "x", list: [{ n: 1, state: "mains" }], down: { phase: "", left: 0 } } };
  const batt = { ups: { text: "x", list: [{ n: 1, state: "battery" }], down: { phase: "", left: 0 } } };
  const wait = { ups: { text: "x", list: [{ n: 1, state: "low" }], down: { phase: "wait", left: 60 } } };
  assert.deepEqual([{}, on, batt, wait, null].map(L.statusEvery), [30000, 30000, 5000, 5000, 30000]);
  assert.deepEqual([{}, on, batt, null].map(L.shutdownText), ["", "", "", ""]);
  assert.match(L.shutdownText(wait), /^Safe shutdown in 60 s/);
  assert.equal(L.whenUTC("not a time"), "not a time");
});

test("upsBody: as the API takes it, or what is wrong", () => {
  const u = { on: true, server: " nas ", port: "", name: "ups", link: "tls", user: " m ", clear_password: true, feeds: true };
  const f = { ups: [u, { on: false }], alerts: { battery: true }, alert_percent: "30", alert_minutes: "0", percent: "0", minutes: "0", wait: "120", shutdown: true, again: false };
  assert.deepEqual(L.upsBody(f), { entries: [{ server: "nas", port: 3493, name: "ups", link: "tls", cert: "", user: "m", clear_password: false, feeds: true }],
    alerts: { battery: true, mains: false, low: false, replace: false, overload: false, silent: false, answers: false }, shutdown: true, again: false, alert_percent: 30, alert_minutes: 0, percent: 0, minutes: 0, wait: 120 });
  const bad = function (o, p) { return L.upsBody(Object.assign({}, f, o, p ? { ups: [Object.assign({}, u, p)] } : {})).error; };
  assert.match(bad({}, { server: " " }), /NUT server is missing/);
  assert.match(bad({}, { name: "" }), /name at the server is missing/);
  assert.match(bad({}, { port: "70000" }), /TCP port/);
  assert.match(bad({ wait: "10" }), /The wait before the shutdown: a whole number, 30 to 600/);
  assert.match(bad({ percent: "" }), /percent for the shutdown/);
  assert.match(bad({}, { feeds: false }), /needs a UPS that feeds/);
});

test("a system with a screen: tile, list and form", () => {
  const p = { n: 104, kind: "system", label: "desk", name: "desk", host: "desk.example", state: "off", off: false, protocol: "vnc", attached: [], tags: [],
    screen: { sec: "tls-vnc", tls: "new", view_only: false, open: [{ who: "anna", view: true }] } };
  assert.equal(L.wayName(p), "VNC");
  assert.equal(L.mark(p).cls, "up");
  assert.match(L.tileTitle(p), /desk\.example · VNC, device not proved\nopen\nOpen: anna \(only looks\)/);
  assert.deepEqual(["x509-plain", "vnc", "tls-plain", "tls-none", "none", "x509-none", ""].map(L.screenMark),
    ["", "not encrypted", "device not proved", "device not proved, no login", "not encrypted, no login", "no login", ""]);
  const v = { n: 104, protocol: "vnc", name: "desk", host: "h", tcp_port: 5901, username: "", idle_min: 30, screen: { user: "u", domain: "", sec: "vnc", tls: "", view_only: true } };
  assert.deepEqual(L.systemBody(L.systemForm(v), 104, {}).body,
    { name: "desk", host: "h", tcp_port: 5901, protocol: "vnc", idle_min: 30, screen: { user: "u", domain: "", view_only: true } });
  assert.equal(L.systemState(v, true), "ready");
  assert.equal(L.systemState({ protocol: "vnc", screen: { sec: "" } }, true), "nothing accepted yet");
  assert.equal(L.systemState({ protocol: "vnc", screen: { sec: "vnc" }, login_lost: "why" }, true), "login cannot be read");
});

test("mothership tab: the people from mothership who may log in here", () => {
  const when = (t) => "at " + t;
  const d = (state, over) => Object.assign({ effective: { ports: "use" }, systems_effective: "none", users: { state } }, over);
  const m = { links: [{ connected: true }] };
  assert.deepEqual(L.mshipUsers({}, null, when), []);
  assert.deepEqual(L.mshipUsers(d({ level: "off" }), m, when), []);
  assert.match(L.mshipUsers(d({ level: "off", damaged: "why" }), m, when)[0], /cannot be read \(why\): it is off/);
  let t = L.mshipUsers(d({ level: "ordinary", key: "ab12 cd34" }), m, when);
  assert.equal(t[0], "With the settings above, ordinary users get at most: ports: use; defined systems: none.");
  assert.match(t[1], /^Waits: .* accept this unit's key, ab12 cd34\./);
  assert.match(t[2], /ab12 cd34\. Its private half is stored in clear/);
  t = L.mshipUsers(d({ level: "ordinary", key: "k", sealed: true, list: { from: "central", made: "m", users: 12, server: 3, own: ["admin", "bob"], stored: true } },
    { effective: { ports: "none" } }), m, when);
  assert.match(t[0], /ports: none, so they will see no port;/);
  assert.equal(t[1], "12 users from mothership central, list of at m, mothership is reached.");
  assert.match(t[2], /^3 of them only through this unit's login server/);
  assert.equal(t[3], "2 not used, because this unit has its own user of that name: admin, bob.");
  assert.match(t[4], /encrypted with this unit's master key/);
  t = L.mshipUsers(d({ level: "administrators", key: "k", other_ca: true, list: { from: "central", users: 1, stored: false } }), {}, when);
  assert.equal(t[1], "1 user from mothership central, mothership is not reached now.");
  assert.match(t[2], /^NOT STORED/);
  assert.match(t[3], /another mothership's certificate/);
  assert.match(L.mshipUsers(d({ level: "ordinary", unreadable: "bad" }), m, when)[1], /cannot be read \(bad\)/);
  assert.match(L.mshipUsers(d({ level: "ordinary", opening: true }), m, when)[1], /being opened/);
});

test("the update that mothership brings", () => {
  assert.equal(L.updateFrom(undefined), null);
  const m = { label: "2.0", by: "mary", state: "ready", parts: [{ kind: "kernel", sha256: "aa" }, { kind: "rootfs", sha256: "bb" }] };
  let v = L.updateFrom(m);
  assert.equal(v.text, 'An update from mothership is under way: "2.0", asked for by mary: its image is here and waits for the restart. SHA-256: kernel aa, rootfs bb.');
  assert.deepEqual([v.drop, v.over], [true, false]);
  v = L.updateFrom({ ...m, state: "asked-final", why: "it has started" });
  assert.deepEqual([v.drop, v.over], [false, false]);
  v = L.updateFrom({ ...m, state: "dropped", why: "by root" });
  assert.match(v.text, /^The last update from mothership: .*dropped \(by root\).*in clear until that bank/);
  assert.deepEqual([v.drop, v.over], [false, true]);
});
