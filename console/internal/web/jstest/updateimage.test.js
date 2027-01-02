// SPDX-License-Identifier: GPL-2.0-only
// The words of Settings › Update on a unit whose flash holds one image (logic.js). The tab
// itself runs in page.test.js.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../../webterm/term/logic.js");

const v = { busy: "", booted: "flash", confirmed: true, trial: false, flash: "con-ng", flash_version: "con-ng 1", drive: true,
  second: "con-ng 0", previous: "", ready: { version: "con-ng 2", sha256: "ab".repeat(32), size: 7333048, where: "drive" } };
const but = (o) => Object.assign({}, v, o);

test("fwState", () => {
  assert.equal(L.fwState(v), "Running con-ng 1 from the flash.");
  assert.equal(L.fwState(but({ confirmed: false })), "Running con-ng 1 from the flash. This start is not confirmed yet.");
  assert.equal(L.fwState(but({ booted: "second", trial: true })), "Running from the internal USB drive, a trial: the next start is the flash's again. The flash holds con-ng 1.");
  assert.equal(L.fwState(but({ booted: "second", flash: "none", flash_version: "" })), "Running from the internal USB drive, the second image. The flash holds no image.");
  assert.match(L.fwState(but({ booted: "ram" })), /con-flash install/);
  assert.equal(L.fwState({ looking: true }), "Looking at what the unit holds...");
});

test("fwDrive, fwDoubt, fwReady", () => {
  assert.match(L.fwDrive(v), /^On the internal USB drive: the second image, con-ng 0\. /);
  assert.match(L.fwDrive(but({ second: "", previous: "" })), /no second image yet/);
  assert.match(L.fwDrive(but({ drive: false })), /con-usb prepare.*no way back.*network recovery/);
  assert.equal(L.fwDoubt(v), "");
  assert.match(L.fwDoubt(but({ flash: "unsure" })), /Do not restart the unit or switch it off/);
  assert.equal(L.fwReady(v), "Ready: con-ng 2, 7.0 MiB, SHA-256 " + "ab".repeat(32));
  assert.equal(L.fwReady(but({ ready: null })), "");
  const ram = Object.assign({}, v.ready, { where: "ram" });
  assert.match(L.fwReady(but({ ready: ram })), /for 15 minutes/);
  assert.match(L.fwReady(but({ ready: ram, flash: "unsure" })), /until it is written/);
  ["unsure", "partial"].forEach(function (f) {
    assert.equal(L.fwState(but({ flash: f, flash_version: "" })), "Running from memory. The flash holds no whole image now.");
    assert.match(L.fwDoubt(but({ flash: f })), /Do not restart/);
  });
});

test("what is not to be written now, and why (both makes)", () => {
  const why = "this start is not confirmed yet (con-flash)";
  assert.equal(L.fwState(but({ confirmed: false, refuse: why })), "Running con-ng 1 from the flash. This start is not confirmed yet. Not to be written now: " + why + ".");
  assert.equal(L.fwState(but({ refuse: "" })), "Running con-ng 1 from the flash.");
  const s = { running: 2, target: 1, next: 2, version: "con-ng 1", refuse: "" };
  const t = "Running con-ng 1 from bank 2. An update is written to bank 1.";
  assert.equal(L.updateState(s), t);
  assert.equal(L.updateState(Object.assign({}, s, { refuse: why })), t + " Not to be written now: " + why + ".");
});

test("fwNote", () => {
  assert.equal(L.fwNote({ busy: "send", size: 200, sent: 101 }), "Sending: 50%. Keep this page open.");
  assert.equal(L.fwNote({ busy: "send", size: 0, sent: 0 }), "Sending: 0%. Keep this page open.");
  assert.match(L.fwNote({ busy: "write" }), /do not cut its power/);
  assert.equal(L.fwNote({ busy: "" }), "");
});

test("fwFile: what is refused before it is sent", () => {
  assert.equal(L.fwFile(7e6, [0x45, 0x3d, 0xcd, 0x28]), "");
  assert.match(L.fwFile(7e6, [0x27, 0x05, 0x19, 0x56]), /kernel for the SLC/);
  assert.match(L.fwFile(7e6, [0x68, 0x73, 0x71, 0x73]), /system image for the SLC/);
  assert.match(L.fwFile(7e6, [0, 1, 2, 3]), /not an Opengear image/);
  assert.equal(L.fwFile(13893632, [0x45, 0x3d, 0xcd, 0x28]), "");
  assert.match(L.fwFile(13893633, [0x45, 0x3d, 0xcd, 0x28]), /too big/);
  assert.equal(L.fwFile(10, []), "", "not read here: the unit says it");
});

// An ACM7000: two volumes of its flash, an image written to the one that does not run.
const acm = { busy: "", booted: "flash", confirmed: true, flash: "con-ng", flash_version: "con-ng 1", refuse: "", volume: 3, target: 5, next: 3,
  ready: { version: "con-ng 2", sha256: "ab".repeat(32), size: 7333048, where: "flash" } };
const acmBut = (o) => Object.assign({}, acm, o);

test("the two volumes of an ACM7000", () => {
  assert.equal(L.fwState(acm), "Running con-ng 1 from volume 3 of the flash.");
  assert.equal(L.fwState(acmBut({ next: 5 })), "Running con-ng 1 from volume 3 of the flash. The next start runs volume 5.");
  assert.equal(L.fwState(acmBut({ next: 2 })), "Running con-ng 1 from volume 3 of the flash. The next start runs Opengear's own system.");
  assert.equal(L.fwState(acmBut({ refuse: "this start is not confirmed yet" })), "Running con-ng 1 from volume 3 of the flash. Not to be written now: this start is not confirmed yet.");
  assert.match(L.fwDrive(acm), /written to volume 5.*is the way back/);
  assert.match(L.fwReady(acm), /^Written to volume 5 and compared: con-ng 2, 7\.0 MiB, SHA-256 (ab){32}$/);
  assert.match(L.fwNote(acmBut({ busy: "check" })), /writes it to volume 5/);
  assert.match(L.fwNote(acmBut({ busy: "restart" })), /restart/);
  const t = L.fwConfirm(acm, false, []);
  assert.match(t, /^Restart into con-ng 2 in volume 5\?[^]*Nobody is on a port now\.[^]*back to volume 3 by itself after three starts\.$/);
  assert.match(L.fwConfirm(acmBut({ ready: null }), false, []), /^Restart into the system that was there before in volume 5\?/);
  [L.fwState(acm), L.fwDrive(acm), L.fwReady(acm), t].forEach(function (x) { assert.doesNotMatch(x, /drive|recovery|bank/); });
  const head = [0x45, 0x3d, 0xcd, 0x28];
  assert.equal(L.fwFile(36000000, head, true), "");
  assert.match(L.fwFile(36000001, head, true), /too big/);
  assert.match(L.fwFile(7e6, [0, 1, 2, 3], true), /acm7000-flash\.img/);
});

test("updateFrom: what a dropped update leaves in an ACM7000's volume", () => {
  const m = { id: "1", label: "2.0", by: "mary", state: "dropped", bank: 5, parts: [{ kind: "image", sha256: "ab" }] };
  assert.match(L.updateFrom(m).text, /Volume 5 may hold its image still/);
  assert.doesNotMatch(L.updateFrom(Object.assign({}, m, { bank: undefined })).text, /may hold/, "the IM4248's");
});

test("powerConfirm, powerNote: who is on the ports, what does not come back", () => {
  const ports = [{ n: 1, kind: "serial", attached: [{ user: "bob", via: "ssh" }] }];
  assert.match(L.powerConfirm({ name: "unit-7" }, "restart", ports), /^Restart unit-7\?[^]*On the ports now: 1: bob \(ssh\)\.$/);
  assert.match(L.powerConfirm({ name: "unit-7", warning: "RAM only." }, "shutdown", null), /^Shut unit-7 down\? IT DOES NOT COME BACK BY ITSELF[^]*not known[^]*RAM only\.$/);
  assert.match(L.powerNote("shutdown", "going", true), /serial console and its front panel say when it is safe to unplug: do not unplug it before/);
  assert.match(L.powerNote("shutdown", "away", false), /serial console says when/);
  assert.match(L.powerNote("restart", "going"), /restarting/);
  assert.equal(L.powerNote("restart", "back"), "The unit is back.");
  assert.match(L.powerNote("restart", "long", true), /ten minutes: look at its serial console or front panel/);
});

test("fwConfirm: who is on the ports, what is lost, the way back", () => {
  const ports = [{ n: 1, kind: "serial", attached: [{ user: "bob", via: "ssh" }] }, { n: 2, kind: "serial", attached: [] }];
  const w = L.fwConfirm(v, false, ports);
  assert.match(w, /^Write con-ng 2 to the flash and restart\?/);
  assert.match(w, /On the ports now: 1: bob \(ssh\)\./);
  assert.match(w, /Do not cut the power/);
  assert.doesNotMatch(w, /network recovery/);
  assert.match(L.fwConfirm(but({ drive: false }), false, []), /Nobody is on a port now\.[^]*in RAM and are lost[^]*no second image: the way back is the network recovery/);
  assert.match(L.fwConfirm(but({ second: "" }), false, []), /not on the drive: the way back is the network recovery/);
  assert.match(L.fwConfirm(v, true, null), /^Restart once into con-ng 2[^]*not known[^]*The flash is not changed/);
});
