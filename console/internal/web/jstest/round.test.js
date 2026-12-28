// SPDX-License-Identifier: GPL-2.0-only
// The page as the review of December 2026 left it: words, places, one control for one job.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { read, run, fire, ticks } = require("./page-stand-in.js");

const port1 = { n: 1, name: "rtr-a", label: "rtr-a", off: false, state: "idle",
  settings: { baud: 115200, data_bits: 8, parity: "N", stop_bits: 1, rtscts: false }, line: "115200 8N1",
  cts: false, dsr: false, attached: [], bytes_in: 0, bytes_out: 0, idle_s: -1, ssh_off: false, ssh_port: 3001,
  log_off: false, alerts: ["%SYS-2-", "Traceback:"], idle_min: 0, access: "manage", device: "",
  alert: { count: 0, last: "", at: "0001-01-01T00:00:00Z" } };
const port = function (more) { return Object.assign({}, port1, more); };

test("a shutdown by the UPS has a bar of its own, with the way to stop it", async () => {
  const st = { ups: { text: "low", list: [{ n: 1, state: "low" }], down: { phase: "wait", left: 90 } }, uptime: "1h" };
  const r = await run("ups", [port1], { "/api/status": st, "/api/ups": { __status: 500 } });
  const id = function (x) { return r.doc.getElementById(x); };
  assert.equal(id("shutdown").hidden, false);
  assert.match(id("shutdown-text").textContent, /^Safe shutdown in 90 s/);
  assert.match(id("status").textContent, /^SAFE SHUTDOWN in 90 s · UPS: low · up 1h/);
  assert.equal(id("status").title, id("status").textContent.split(" · ").join("\n"));
  assert.ok(r.timers.some(function (t) { return t.ms === 5000 && !t.every; }), "asked again soon");
  r.requests.length = 0;
  await fire(id("shutdown-ups"), "click");
  assert.equal(id("setup").hidden, false);
  assert.ok(r.requests.indexOf("/api/ups") >= 0, "the UPS tab");
  const calm = await run("ups", [port1], { "/api/status": { uptime: "1h" } });
  assert.equal(calm.doc.getElementById("shutdown").hidden, true);
  assert.equal((await run("", [port1], { "/api/status": st })).doc.getElementById("shutdown"), null);
});

test("words: whose times, what is found, what is not restored, the way back", () => {
  const html = read("web/templates/console.html"), js = read("web/static/console.js");
  assert.match(html, /<label>Day \(UTC\)</);
  assert.match(html, /<label>Find in this day</);
  assert.match(js, /"Nothing matches on this day\."/);
  assert.match(html, /<b>Defined systems<span data-needs="usb-consoles"> and USB consoles<\/span> are not restored unless ticked\.<\/b>/);
  assert.match(html, /at the serial console above the login prompt/);
  assert.match(html, /<code>con-cert show<\/code>/);
  assert.doesNotMatch(html, /reboot, the login notice/);
  assert.match(read("web/templates/password.html"), /This password was given to you\. Choose your own to go on\./);
});

test("doas is named only where the unit has it", async () => {
  const say = async function (offers) {
    const r = await run(offers, [port1]);
    return { ship: r.doc.querySelector("[data-pane=mothership]") && r.doc.querySelectorAll("[data-needs=doas]").length, cmd: r.doc.querySelectorAll("[data-pane=crypto] code").length };
  };
  assert.ok((await say("mothership crypto network doas")).ship > 0);
  assert.equal((await say("mothership crypto network")).ship, 0);
});

const formOf = function (r, id) { const f = r.doc.getElementById(id); return function (n) { return f.elements.namedItem(n); }; };
const sent = function (r) { return r.calls.filter(function (c) { return c.method !== "GET"; }).map(function (c) { return [c.method, c.url, c.body === undefined ? null : JSON.parse(c.body)]; }); };

test("a new screen: one button saves, connects and keeps the form; a password typed early is not lost", async () => {
  const view = { n: 101, name: "desk", host: "desk.example", tcp_port: 5900, username: "", ssh_off: true, log_off: false, idle_min: 0, algorithms: {},
    password_set: false, needs_credentials: false, host_key_fingerprint: "", protocol: "vnc", screen: { user: "", sec: "", tls: "" } };
  const done = Object.assign({}, view, { screen: { user: "", sec: "vnc", tls: "" } });
  const answers = { "/api/systems": [], "/api/systems/catalogue": [], "/api/system-keys": { keys: [], job: null },
    "/api/systems/101/screen/look": { sec: ["vnc"], others: "", proposal: "vnc", tls: "" }, "/api/systems/101/screen/accept": done };
  const r = await run("systems screen-vnc", [port1], answers);
  const id = function (x) { return r.doc.getElementById(x); }, f = formOf(r, "sys-form");
  r.ctx.SLCSettings && r.ctx.SLCSettings.open("systems");
  await fire(id("settings-open"), "click");
  await fire(r.doc.querySelector("#setup [data-tab=systems]"), "click");
  await fire(id("sys-add"), "click");
  f("sys_name").value = "desk"; f("sys_host").value = "desk.example"; f("sys_type").value = "vnc"; f("sys_password").value = "pw";
  await fire(f("sys_type"), "change");
  await fire(id("sys-form"), "input");
  assert.equal(id("sys-screen-ask").textContent, "Save and make first connection");
  assert.equal(id("sys-screen-ask").disabled, false);
  answers["/api/systems"] = view; // the answer to POST: the system as saved
  r.calls.length = 0;
  let focused = "";
  f("sys_password").focus = function () { focused = "password"; };
  await fire(id("sys-screen-ask"), "click");
  assert.deepEqual(sent(r).map(function (c) { return c[0] + " " + c[1]; }), ["POST /api/systems", "POST /api/systems/101/screen/look"]);
  assert.equal(id("sys-form").hidden, false);
  assert.equal(id("sys-screen-accept").hidden, false);
  await fire(id("sys-screen-accept"), "click");
  assert.equal(focused, "password");
  assert.equal(f("sys_password").value, "pw", "typed before, still there to be saved");
  assert.deepEqual(r.errors, []);
});

test("the Tags tab has no Save, and its other button closes", async () => {
  const r = await run("tags", [port({ tags: [] })], { "/api/tags": [] });
  const id = function (x) { return r.doc.getElementById(x); };
  await fire(r.doc.querySelector("#strip .tile").querySelector(".gear"), "click");
  assert.equal(id("panel-save").hidden, false);
  assert.equal(id("panel-cancel").textContent, "Cancel");
  await fire(r.doc.querySelector("#settings [data-tab=tags]"), "click");
  assert.equal(id("panel-save").hidden, true);
  assert.equal(id("panel-cancel").textContent, "Close");
  await fire(r.doc.querySelector("#settings [data-tab=access]"), "click");
  assert.equal(id("panel-save").hidden, false);
  assert.deepEqual(r.errors, []);
});

test("users: all ports stays ticked for a new user; a stored empty list is shown as none and stays none", async () => {
  const user = function (name, more) { return Object.assign({ name: name, role: "user", ports: [], watch: [], manage: [], keys: [], must_change: false, systems: {} }, more); };
  const r = await run("", [port1], { "/api/users": [user("nets"), user("eve", { ports: null })] });
  const id = function (x) { return r.doc.getElementById(x); }, f = formOf(r, "user-form");
  await fire(id("users-open"), "click");
  const rows = r.doc.querySelectorAll("#users-list tr");
  assert.match(rows[0].textContent, /none/);
  await fire(id("user-add"), "click");
  assert.equal(f("all").checked, true);
  await fire(rows[0].querySelector("button"), "click");
  assert.equal(f("all").checked, false);
  assert.equal(f("ports").value, "none");
  r.calls.length = 0;
  await fire(id("user-form"), "submit");
  assert.deepEqual(sent(r)[0][2].ports, []);
  assert.match(id("user-ports").textContent + read("web/templates/console.html"), /No port named, here or below: all ports\./);
});

const netAnswer = { wanted: { hostname: "u", eth0: { mode: "dhcp" }, eth1: { mode: "dhcp" } }, good: null, trial: null, undone: false, addresses: { eth0: [], eth1: [] } };

test("network: what is kept at once is said to be saved; a trial has its Confirm beside the note", async () => {
  const answers = { "/api/network": netAnswer };
  const r = await run("network", [port1], answers);
  const id = function (x) { return r.doc.getElementById(x); };
  await fire(id("settings-open"), "click");
  const real = r.ctx.fetch;
  let put = { kept: true };
  r.ctx.fetch = async function (url, o) {
    if (o && o.method === "PUT") return { ok: true, status: 200, json: async function () { return put; } };
    return real(url, o);
  };
  await fire(id("net-form"), "submit");
  assert.equal(id("net-note").textContent, "Saved. ");
  assert.equal(id("net-note").querySelector("button"), null);
  put = { trial_minutes: 4 };
  await fire(id("net-form"), "submit");
  assert.match(id("net-note").textContent + id("net-note").attrs.id, /net-note/);
  const button = id("net-note").querySelector("button");
  assert.ok(button, "a Confirm button in the note");
  answers["/api/network"] = Object.assign({}, netAnswer, { trial: { id: "t1", seconds_left: 200 } });
  r.calls.length = 0;
  await fire(button, "click");
  assert.deepEqual(sent(r), [["POST", "/api/network/confirm", { id: "t1" }]]);
  assert.equal(id("net-note").textContent, "Confirmed: the settings are kept.");
  assert.equal(id("setup").hidden, false, "the panel stays open");
  assert.deepEqual(r.errors, []);
});

test("a system that showed another host key says so", async () => {
  const L = require("../../webterm/term/logic.js");
  const v = { n: 101, protocol: "ssh", host_key_fingerprint: "SHA256:x", key_changed: "2026-12-14T09:30:00Z", login_refused: "2026-12-14T09:30:00Z" };
  assert.equal(L.systemState(v, true, true), "host key changed");
  assert.equal(L.connState(v, null, false).word, "Host key changed");
  assert.equal(L.connButton(v, false), "Test connection");
});

test("an error's line comes into view once, and stands beside its button", async () => {
  const r = await run("", [port1]);
  const moved = [];
  const e = r.doc.getElementById("user-error");
  e.scrollIntoView = function () { moved.push(e.textContent); };
  const look = r.ctx.SLCUI ? r.ctx.SLCUI.look : require("vm").runInContext("SLCUI.look", r.ctx);
  look(e);
  e.hidden = false; e.textContent = "No."; look(e); look(e);
  e.textContent = "Not that."; look(e);
  e.hidden = true; look(e); e.hidden = false; look(e);
  assert.deepEqual(moved, ["No.", "Not that.", "Not that."]);
  const html = read("web/templates/console.html");
  assert.match(html, /id="crypto-error"[^\n]*\n<p class="note" id="crypto-note"[^\n]*\n<div class="actions"><button type="button" id="crypto-save">/);
  assert.match(html, /id="sys-form-error"[^\n]*\n<div class="actions"><button type="submit">Save</);
});

const allOffers = "aaa alerts backup crypto devices doas joined ldap logcard mothership mship-systems network notes offbox-backup panel password-policy power recovery-tftp snapshots snmp-traps systems telnet update ups usb-consoles";
const tabsOf = function (r, sel) {
  const root = r.doc.querySelector(sel);
  return root.querySelectorAll("[data-tab]").filter(function (b) { return b.closest("[data-tabs]") === root; }).map(function (b) { return b.dataset.tab; });
};

test("the tabs' order in Settings, Network, Alerts and Users", async () => {
  const r = await run(allOffers, [port1]);
  assert.deepEqual(tabsOf(r, "#setup [data-tabs]"), ["network", "systems", "usb", "recovery", "alerts", "mothership", "crypto", "backup", "update", "ups", "power"]);
  assert.deepEqual(tabsOf(r, "#net-form [data-tabs]"), ["general", "eth0", "eth1", "routes", "dns"]);
  assert.deepEqual(tabsOf(r, "#alert-setup [data-tabs]"), ["automation", "snmp"]);
  assert.deepEqual(tabsOf(r, "#users [data-tabs]"), ["list", "pw", "aaa", "notice"]);
  const words = read("web/templates/console.html");
  ["Recovery (TFTP)", "Alerts", "Restart and reset", "DNS and time", "Passwords", "Login servers"].forEach(function (t) {
    assert.ok(words.indexOf(">" + t + "</button>") >= 0, t);
  });
  assert.deepEqual(r.errors, []);
});

test("Alerts: there with either part, gone with neither; both parts are filled", async () => {
  const snaps = await run("snapshots", [port1]);
  assert.deepEqual(tabsOf(snaps, "#alert-setup [data-tabs]"), ["automation"]);
  assert.equal((await run("network", [port1])).doc.getElementById("alert-setup"), null);
  const r = await run("snapshots snmp-traps", [port1], { "/api/automation": { __status: 500 }, "/api/snmp": { __status: 500 } });
  r.requests.length = 0;
  await fire(r.doc.querySelector("#setup [data-tab=alerts]"), "click");
  assert.deepEqual(r.requests.filter(function (u) { return /automation|snmp/.test(u); }).sort(), ["/api/automation", "/api/snmp"]);
  assert.deepEqual(r.errors, []);
});

test("Restart and reset: the panel's box is there, and is asked for with the tab", async () => {
  const r = await run("power panel backup", [port1], { "/api/power": { name: "u", state: "" } });
  r.requests.length = 0;
  await fire(r.doc.querySelector("#setup [data-tab=backup]"), "click");
  assert.equal(r.requests.indexOf("/api/panel"), -1);
  await fire(r.doc.querySelector("#setup [data-tab=power]"), "click");
  assert.ok(r.requests.indexOf("/api/panel") >= 0 && r.requests.indexOf("/api/power") >= 0, r.requests);
  assert.ok(r.doc.querySelector("#power #fp-factory-reset"));
  const only = await run("panel", [port1]);
  assert.equal(only.doc.getElementById("pw-restart"), null);
  assert.ok(only.doc.querySelector("#power #fp-factory-reset"));
  assert.deepEqual(r.errors.concat(only.errors), []);
});

test("Users, Passwords: the SSH tick is there without a policy, and says that it is saved", async () => {
  const r = await run("", [port1], { "/api/ssh": { passwords: true } });
  const box = r.doc.querySelector("#users [data-pane=pw] #ssh-passwords");
  assert.ok(box);
  assert.equal(r.doc.getElementById("policy-form"), null);
  await fire(r.doc.getElementById("users-open"), "click");
  box.checked = false;
  await fire(box, "change");
  assert.equal(r.doc.getElementById("ssh-passwords-state").textContent, "Saved.");
  assert.ok((await run("password-policy", [port1])).doc.querySelector("#users [data-pane=pw] #policy-form"));
});

// Mothership: a tab of its own; before a join only what is worth setting then; one control for one job.
const policyOf = function (more) {
  return Object.assign({ set: { ports: "", shell: "off", updates: "", restore: "on", admin: "" }, effective: { ports: "use", shell: "off", updates: "off", restore: "on", admin: "off" },
    effective_internet: { ports: "use" }, systems: "", switches: { restart: false, usb: false }, "take-updates": "off", users: { ca: "ab", state: { level: "off" } } }, more);
};
const mship = async function (configured, policy) {
  const answers = { "/api/mothership": { configured: configured, enrolled: configured, links: [] }, "/api/mothership/policy": policy,
    "/api/mothership/take-updates": policy, "/api/mothership/restart": policy, "/api/mothership/systems": policy, "/api/mothership/usb": policy };
  const r = await run("network mothership mship-systems systems usb-consoles", [port1], answers);
  await fire(r.doc.querySelector("#setup [data-tab=mothership]"), "click");
  r.calls.length = 0;
  return { r: r, id: function (x) { return r.doc.getElementById(x); }, answers: answers };
};
const said = function (r) { return sent(r).map(function (c) { return c[1].replace("/api/mothership/", "") + " " + JSON.stringify(c[2]); }); };

test("Mothership before a join: the join form, and Ports and Defined systems folded away", async () => {
  const { r, id } = await mship(false, policyOf());
  assert.equal(r.doc.querySelector("#net-form #mship-state"), null, "not in the network form");
  assert.equal(id("mship-join").hidden, false);
  assert.equal(id("mship-may").open, false);
  assert.match(id("mship-may-title").textContent, /^Before you join/);
  assert.equal(id("mship-switches").hidden, true);
  assert.equal(id("mship-users").hidden, true);
  id("mship-pol-ports").value = "watch";
  await fire(id("mship-pol-save"), "click");
  assert.deepEqual(said(r), ['policy {"ports":"watch","shell":"off","updates":"","restore":"on","admin":""}'], "the hidden values go as they are");
  assert.deepEqual(r.errors, []);
});

test("Mothership joined: on is the policy and then the switch, off the switch and then the policy", async () => {
  const { r, id, answers } = await mship(true, policyOf());
  assert.equal(id("mship-may").open, true);
  assert.equal(id("mship-switches").hidden, false);
  assert.equal(id("mship-users").hidden, false);
  let asked = "", yes = false;
  r.ctx.confirm = function (t) { asked = t; return yes; };
  id("mship-take").value = "once";
  await fire(id("mship-pol-save"), "click");
  assert.match(asked, /replace all software on this unit/);
  assert.deepEqual(said(r), [], "no is no");
  assert.equal(id("mship-take").value, "off");
  yes = true;
  id("mship-take").value = "once";
  id("mship-restart").checked = true;
  answers["/api/mothership/take-updates"] = policyOf({ set: { ports: "", shell: "off", updates: "on", restore: "on", admin: "on" },
    effective: { ports: "use", updates: "on", admin: "on" }, switches: { restart: true, usb: false }, "take-updates": "once" });
  await fire(id("mship-pol-save"), "click");
  assert.deepEqual(said(r), ['policy {"ports":"","shell":"off","updates":"on","restore":"on","admin":"on"}', 'restart {"on":true}', 'take-updates {"value":"once"}']);
  assert.equal(id("mship-take").value, "once");
  assert.match(id("mship-note").textContent, /within 10 seconds/);
  // and off again
  r.calls.length = 0;
  id("mship-take").value = "off";
  id("mship-restart").checked = false;
  id("mship-usb").checked = true;
  id("mship-sys").value = "watch";
  await fire(id("mship-pol-save"), "click");
  assert.deepEqual(said(r), ['restart {"on":false}', 'take-updates {"value":"off"}', 'policy {"ports":"","shell":"off","updates":"off","restore":"on","admin":"off"}', 'systems {"systems":"watch"}', 'usb {"on":true}']);
  assert.deepEqual(r.errors, []);
});

test("Mothership: half of a pair is off, with the reason; a save of something else leaves it", async () => {
  const half = policyOf({ set: { ports: "", shell: "", updates: "on", restore: "", admin: "" }, effective: { ports: "use", updates: "on", admin: "off" }, switches: { restart: true } });
  const { r, id, answers } = await mship(true, half);
  assert.equal(id("mship-take").value, "off");
  assert.match(id("mship-take-why").textContent, /policy allows it, but it is not turned on/);
  assert.equal(id("mship-restart").checked, false);
  assert.match(id("mship-restart-why").textContent, /policy does not allow it/);
  id("mship-pol-ports").value = "none";
  await fire(id("mship-pol-save"), "click");
  assert.deepEqual(said(r), ['policy {"ports":"none","shell":"","updates":"on","restore":"","admin":""}']);
  // a refusal after the first step: said, and what holds is read again
  r.calls.length = 0;
  id("mship-restart").checked = true;
  answers["/api/mothership/restart"] = { __status: 500, error: "no room" };
  await fire(id("mship-pol-save"), "click");
  assert.equal(id("mship-error").textContent, "Not all of it was saved: no room");
  assert.ok(r.calls.some(function (c) { return c.method === "GET" && c.url === "/api/mothership/policy"; }));
  assert.deepEqual(r.errors, []);
});

test("login servers: with none only the type and Save; MD5's warning with the classic transport alone", async () => {
  const off = { mode: "off", servers: [], timeout_s: 3, transport: "", secret_set: false, tls: { cas: [], cert: "", names: [], expires: "", pending: false } };
  const r = await run("aaa", [port1], { "/api/aaa": off, "/api/users": [] });
  const id = function (x) { return r.doc.getElementById(x); }, f = formOf(r, "aaa-form");
  await fire(id("users-open"), "click");
  assert.deepEqual([id("aaa-more").hidden, id("aaa-try").hidden], [true, true]);
  f("mode").value = "radius";
  await fire(f("mode"), "change");
  assert.deepEqual([id("aaa-more").hidden, id("aaa-try").hidden, id("aaa-classic").hidden, id("aaa-tls").hidden], [false, false, false, true]);
  f("transport").value = "tls";
  await fire(f("transport"), "change");
  assert.deepEqual([id("aaa-classic").hidden, id("aaa-tls").hidden], [true, false]);
  assert.match(read("web/templates/console.html"), /Locked out\? On the serial console: <code>con-users login-servers off<\/code>/);
  assert.deepEqual(r.errors, []);
});

test("a port's Log and alerts: the log can be read by whoever may see it, each warning beside its tick", async () => {
  const r = await run("alerts snapshots port-syslog", [port({ access: "watch", alerts: [], syslog: false })], { "/api/ports/1/logs": { storage: true, enabled: true, days: [] }, "/api/snapshots": { snapshots: [] } });
  const id = function (x) { return r.doc.getElementById(x); }, f = formOf(r, "settings");
  await fire(r.doc.querySelector("#strip .tile").querySelector(".gear"), "click");
  assert.equal(f("log").disabled, true, "may only look");
  assert.equal(id("panel-log").disabled, false);
  assert.deepEqual([id("syslog-warn").hidden, id("panel-snap").hidden], [true, true]);
  f("syslog").checked = true;
  await fire(f("syslog"), "change");
  f("alerts").value = "x";
  await fire(f("alerts"), "change");
  assert.deepEqual([id("syslog-warn").hidden, id("panel-snap").hidden], [false, false]);
  await fire(id("panel-log"), "click");
  assert.equal(id("logs").hidden, false);
  assert.equal(id("panel").hidden, true);
  assert.deepEqual(r.errors, []);
});

test("alerts on several ports: the button lists the ports", async () => {
  const al = { count: 1, last: "%SYS-2-X", at: "2026-12-28T10:00:00Z" };
  const r = await run("alerts", [port({ alert: al }), port({ n: 2, name: "b", label: "sw-b", alert: Object.assign({}, al, { count: 3 }) })]);
  const shown = [];
  const button = function (t) { const b = r.doc.createElement("button"); b.textContent = t; return b; };
  r.ctx.SLCKeys = { button: button, close() { }, head(m, t) { m.appendChild(button(t)); },
    popup(anchor, fill) { const m = r.doc.createElement("div"); fill(m); shown.push(m); } };
  await fire(r.doc.getElementById("alerts"), "click");
  assert.equal(shown.length, 1);
  const rows = shown[0].querySelectorAll("button").map(function (b) { return b.textContent; });
  assert.equal(rows.length, 3);
  assert.match(rows[2], /sw-b: 3 alerts/);
  await fire(shown[0].querySelectorAll("button")[2], "click");
  assert.match(shown[1].textContent, /sw-b/, "that port's own menu");
});

test("network: the real rollback time, the address now, router advertisements only where they count", async () => {
  const good = { hostname: "u", eth0: { mode: "dhcp" }, eth1: { mode: "dhcp" }, rollback_minutes: 6 };
  const r = await run("network accept-ra", [port1], { "/api/network": { wanted: good, good: good, trial: null, undone: false, addresses: { eth0: ["192.0.2.5/24"], eth1: [] } } });
  const id = function (x) { return r.doc.getElementById(x); }, f = formOf(r, "net-form");
  await fire(id("settings-open"), "click");
  assert.equal(id("net-rollback").textContent, "6");
  assert.equal(id("net-now-eth0").textContent, "Address now: 192.0.2.5/24");
  assert.equal(id("net-now-eth1").textContent, "Address now: none");
  const box = f("eth0_accept_ra").closest("[data-needs]");
  const seen = [];
  for (const v of ["", "auto", "static", "off"]) { f("eth0_v6").value = v; await fire(f("eth0_v6"), "change"); seen.push(box.hidden); }
  assert.deepEqual(seen, [false, false, true, true]);
  assert.deepEqual(r.errors, []);
});

test("systems: the text names what the unit offers; alert texts are a list; the log is read from the form", async () => {
  const v = { n: 101, name: "rtr", host: "192.0.2.1", tcp_port: 22, username: "admin", ssh_off: true, log_off: false, idle_min: 0, algorithms: {}, alerts: ["a b", "c"],
    password_set: true, host_key_fingerprint: "SHA256:x" };
  const r = await run("systems alerts telnet", [port1, port({ n: 101, kind: "system", name: "rtr", label: "rtr" })], { "/api/systems": [v], "/api/systems/catalogue": [],
    "/api/system-keys": { keys: [], job: null }, "/api/ports/101/logs": { storage: true, enabled: true, days: [] } });
  const id = function (x) { return r.doc.getElementById(x); }, f = formOf(r, "sys-form");
  const intro = r.doc.querySelectorAll("#systems p")[1].querySelectorAll("span").map(function (s) { return s.dataset.needs; });
  assert.deepEqual(intro, ["telnet"]);
  await fire(id("settings-open"), "click");
  await fire(r.doc.querySelector("#setup [data-tab=systems]"), "click");
  await fire(r.doc.querySelector("#sys-list tr").querySelector("button"), "click");
  assert.equal(f("sys_alerts").value, "a b, c");
  assert.equal(id("sys-log-read").disabled, false);
  f("sys_alerts").value = "a b, c, d";
  await fire(id("sys-form"), "change");
  assert.equal(id("sys-log-read").disabled, true, "the form has changes");
  f("sys_alerts").value = "a b, c";
  await fire(id("sys-form"), "change");
  await fire(id("sys-log-read"), "click");
  assert.equal(id("logs").hidden, false);
  assert.equal(id("setup").hidden, true);
  assert.deepEqual(r.errors, []);
});

test("SNMP: a test of changed settings saves them first", async () => {
  const st = { on: true, receivers: ["192.0.2.5"], user: "u", events: [], keys_set: true, engine_id: "80", sent: 0, dropped: 0 };
  const r = await run("snmp-traps", [port1], { "/api/snmp": st, "/api/snmp/test": st });
  const id = function (x) { return r.doc.getElementById(x); }, f = formOf(r, "snmp-form");
  await fire(r.doc.querySelector("#setup [data-tab=alerts]"), "click");
  assert.equal(id("snmp-test").textContent, "Send a test trap");
  await fire(id("snmp-test"), "click");
  assert.deepEqual(sent(r).map(function (c) { return c[1]; }), ["/api/snmp/test"]);
  r.calls.length = 0;
  f("snmp_receivers").value = "192.0.2.5, 192.0.2.6";
  await fire(id("snmp-form"), "change");
  assert.equal(id("snmp-test").textContent, "Save and send a test trap");
  await fire(id("snmp-test"), "click");
  assert.deepEqual(sent(r).map(function (c) { return c[1]; }), ["/api/snmp", "/api/snmp/test"]);
  assert.deepEqual(sent(r)[0][2].receivers, ["192.0.2.5", "192.0.2.6"]);
  assert.deepEqual(r.errors, []);
});

test("crypto: a ready choice is filled in and says that Save is still to come", async () => {
  const cat = {};
  ["tls_groups", "tls_ciphers", "ssh_kex", "ssh_ciphers", "ssh_macs"].forEach(function (k) { cat[k] = [{ name: "a", pq: true, default: true }]; });
  const r = await run("crypto", [port1], { "/api/crypto": { catalog: cat, config: Object.assign({ tls12: false }, { tls_groups: ["a"], tls_ciphers: ["a"], ssh_kex: ["a"], ssh_ciphers: ["a"], ssh_macs: ["a"] }), this: {} } });
  await fire(r.doc.querySelector("#setup [data-tab=crypto]"), "click");
  for (const b of ["crypto-pq", "crypto-default"]) {
    r.doc.getElementById("crypto-note").textContent = "";
    await fire(r.doc.getElementById(b), "click");
    assert.equal(r.doc.getElementById("crypto-note").textContent, "Filled in, for the web and SSH. Press Save to use it.");
  }
});

test("UPS: only what counts is shown; Test waits for Save; a refused number is brought into view", async () => {
  const e = { server: "192.0.2.9", port: 3493, name: "ups", link: "tls", cert: "", user: "", clear_password: false, feeds: true, now: { n: 1, name: "ups", state: "mains", text: "ok", charge: 90, runtime: -1, notes: [] },
    maker: "", model: "", low_at: -1, password_set: false, password_lost: "", login: "", offers_tls: false };
  const v = { entries: [], alerts: {}, alert_percent: 0, alert_minutes: 0, shutdown: false, percent: 0, minutes: 0, wait: 60, again: false, starts: 0,
    down: { on: false, phase: "", left: 0, stopped: false, refused: "", silent: false } };
  const answers = { "/api/ups": v };
  const r = await run("ups", [port1], answers);
  const id = function (x) { return r.doc.getElementById(x); }, f = formOf(r, "ups-form");
  const hid = function () { return ["ups-more-1", "ups-more-2", "ups-rest", "ups-when", "ups-clear-1"].map(function (x) { return id(x).hidden; }); };
  await fire(r.doc.querySelector("#setup [data-tab=ups]"), "click");
  assert.deepEqual(hid(), [true, true, true, true, true]);
  f("u1_on").checked = true; f("shutdown").checked = true; f("u1_link").value = "clear";
  await fire(id("ups-form"), "change");
  assert.deepEqual(hid(), [false, true, false, false, false]);
  assert.deepEqual([id("ups-try-1").disabled, id("ups-first-1").hidden], [true, false]);
  answers["/api/ups"] = Object.assign({}, v, { entries: [e] });
  await fire(r.doc.querySelector("#setup-close"), "click");
  r.ctx.SLCSettings.open("ups");
  await ticks();
  assert.deepEqual([id("ups-try-1").disabled, id("ups-first-1").hidden], [false, true]);
  f("wait").value = "5";
  await fire(id("ups-form"), "submit");
  assert.equal(id("ups-when").hidden, false, "the part of the refused number");
  f("u1_server").value = "192.0.2.10";
  await fire(id("ups-form"), "input");
  assert.equal(id("ups-try-1").disabled, true);
  assert.deepEqual(r.errors, []);
});

test("update: the real banks, a short version with the whole in the tooltip", async () => {
  const version = "con-ng 0123456789abcdef0123456789abcdef01234567";
  const r = await run("update", [port1], { "/api/update": { running: 2, target: 1, next: 2, version: version, kernel: null, rootfs: null, ready: false, last: { busy: false } } });
  const id = function (x) { return r.doc.getElementById(x); };
  await fire(r.doc.querySelector("#setup [data-tab=update]"), "click");
  assert.match(id("up-state").textContent, /^Running con-ng 01234567 from bank 2\./);
  assert.equal(id("up-state").title, version);
  assert.deepEqual([id("up-write").textContent, id("up-restart").textContent], ["Write to bank 1", "Restart into bank 1"]);
  assert.match(read("web/templates/console.html"), /after four starts that nothing confirmed/);
  assert.deepEqual(r.errors, []);
});

test("update: Go back only while nothing is written and the unit says that the bank can start", async () => {
  const st = { running: 2, target: 1, next: 2, version: "v", kernel: null, rootfs: null, ready: false, last: { busy: false } };
  const answers = { "/api/update": st, "/api/update/back": { bank: 1, why: "bank 1 has no system" }, "/api/update/restart?back=1": { __status: 409, error: "It runs eth0 alone.", one_socket: true },
    "/api/update/restart?back=1&one_socket=1": { bank: 1, text: "" } };
  const r = await run("update", [port1], answers);
  const id = function (x) { return r.doc.getElementById(x); };
  const open = async function () { r.ctx.SLCSettings.open("update"); await ticks(); };
  await open();
  assert.deepEqual([id("up-back").hidden, id("up-back-go").hidden], [false, true]);
  assert.equal(id("up-back-why").textContent, "No way back from here: bank 1 has no system.");
  answers["/api/update/back"] = { bank: 1, why: "" };
  await open();
  assert.equal(id("up-back-go").hidden, false);
  assert.equal(id("up-back-go").textContent, "Go back: restart into bank 1");
  r.ctx.confirm = function () { return false; };
  r.calls.length = 0;
  await fire(id("up-back-go"), "click");
  assert.deepEqual(sent(r), []);
  r.ctx.confirm = function () { return true; };
  await fire(id("up-back-go"), "click");
  assert.deepEqual(sent(r).map(function (c) { return c[1]; }), ["/api/update/restart?back=1", "/api/update/restart?back=1&one_socket=1"]);
  assert.match(id("up-note").textContent, /restarting into bank 1/);
  // something written: the bank is not the former system any more, and is not asked about
  answers["/api/update"] = Object.assign({}, st, { kernel: { bank: 1, sha256: "ab", size: 1, at: 1 } });
  r.requests.length = 0;
  await open();
  assert.equal(id("up-back").hidden, true);
  assert.equal(r.requests.indexOf("/api/update/back"), -1);
  assert.deepEqual(r.errors, []);
});
