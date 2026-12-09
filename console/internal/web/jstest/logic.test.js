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

test("userBody: adding and changing", () => {
  const f = { name: "bob", password: "long enough", again: "long enough", role: "user", all: false,
    ports: "1-2", keys: "ssh-ed25519 AAA" };
  assert.deepEqual(L.userBody(f, true, 16), { body: { name: "bob", password: "long enough", role: "user",
    ports: [1, 2], watch: [], manage: [], keys: ["ssh-ed25519 AAA"] } });
  assert.deepEqual(L.userBody(Object.assign({}, f, { ports: "", watch: "3-4", manage: "6" }), true, 16).body,
    { name: "bob", password: "long enough", role: "user", ports: [], watch: [3, 4], manage: [6], keys: ["ssh-ed25519 AAA"] });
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
    eth0_v6: "", eth0_v6_address: "", eth0_v6_gateway: "", eth1_v6: "", eth1_v6_address: "", eth1_v6_gateway: "", syslog: "", rollback_minutes: "2" });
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
  assert.deepEqual(b.eth0, { mode: "dhcp", v6: "static", v6_address: "2001:db8::10/64", v6_gateway: "fe80::1" });
  assert.deepEqual(b.eth1, { mode: "off" });
  assert.deepEqual(b.dns, ["2001:db8::53"]);
  assert.ok(L.netBody(Object.assign({}, f, { eth0_v6_address: "2001:db8::10" })).error, "no prefix");
  // IPv6 alone keeps a socket on.
  assert.ok(!L.netBody(Object.assign({}, f, { eth0_mode: "off" })).error);
  assert.ok(L.netBody(Object.assign({}, f, { eth0_mode: "off", eth0_v6: "off" })).error);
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
    ssh_kex: ["mlkem768x25519-sha256", "curve25519-sha256"], ssh_ciphers: ["aes256-ctr"], ssh_macs: ["hmac-sha2-256-etm@openssh.com"] };
  const me = { version: "TLS 1.3", group: "X25519MLKEM768" };
  assert.deepEqual(L.cryptoWarnings(def, me), []);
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
  assert.deepEqual(asked.sort(), Object.keys(filled).sort());
});

test("mothership tab: the enrolment, via Internet, and each link with its address", () => {
  const when = function (t) { return "at " + t; };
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
});

test("mothership policy: the form round-trips, unset values left to the defaults", () => {
  const set = { ports: "watch", shell: "", updates: "on", restore: "", admin: "off" };
  const form = L.mshipPolicyForm(set);
  assert.deepEqual(form, { "mship-pol-ports": "watch", "mship-pol-shell": "", "mship-pol-updates": "on", "mship-pol-restore": "", "mship-pol-admin": "off" });
  assert.deepEqual(L.mshipPolicyRead(function (id) { return form[id]; }), set);
  // a policy with keys missing (an older answer): those are unset
  assert.deepEqual(L.mshipPolicyRead(function (id) { return L.mshipPolicyForm({ ports: "none" })[id]; }),
    { ports: "none", shell: "", updates: "", restore: "", admin: "" });
});

test("mothership policy: what is in force, over the Internet or not", () => {
  const d = { set: {}, effective: { ports: "use", shell: "on", updates: "off", restore: "off", admin: "off" },
    effective_internet: { ports: "use", shell: "off", updates: "off", restore: "off", admin: "off" } };
  assert.equal(L.mshipPolicyNote(d, false), "In force: ports use, shell on, updates off, settings restore off, administration off.");
  assert.equal(L.mshipPolicyNote(d, true), "In force (this unit reaches mothership over the Internet): ports use, shell off, updates off, settings restore off, administration off.");
  assert.equal(L.mshipPolicyNote(Object.assign({ error: "damaged" }, d), false),
    "The policy's file cannot be read (damaged): nothing is allowed until it is saved again. In force: ports use, shell on, updates off, settings restore off, administration off.");
});
