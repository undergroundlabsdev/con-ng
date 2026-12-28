// SPDX-License-Identifier: GPL-2.0-only
// The Settings › Recovery tab's words (logic.js). The tab itself runs in page.test.js.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../../webterm/term/logic.js");

test("recoveryBanner off", () => assert.equal(L.recoveryBanner({ enabled: false }), ""));
test("recoveryBanner on", () => assert.equal(L.recoveryBanner({ enabled: true, listen: ["eth0"], tftp_upload: true, sftp_enabled: false }), "TFTP is listening on eth0, upload open"));
test("recoveryBanner two interfaces, both write paths", () => assert.equal(L.recoveryBanner({ enabled: true, listen: ["eth0", "eth1"], tftp_upload: true, sftp_enabled: true }), "TFTP is listening on eth0, eth1, upload open, sftp open"));
test("recoveryBanner no interface", () => assert.equal(L.recoveryBanner({ enabled: true, listen: [] }), "TFTP is on but listening nowhere: choose an interface"));

test("formatBytes", () => {
  assert.equal(L.formatBytes(0), "0 B");
  assert.equal(L.formatBytes(1536), "1.5 KiB");
  assert.equal(L.formatBytes(7333048), "7.0 MiB");
  assert.equal(L.formatBytes(1023), "1023 B");
  assert.equal(L.formatBytes(1048575), "1.0 MiB");
  assert.equal(L.formatBytes(4096 * 1024 * 1024), "4.0 GiB");
});

test("downloadable: the server's name rule (recovery.CleanName)", () => {
  ["a", "c2960-lanbasek9-mz.150-2.SE11.bin", "A_b+c.cfg", "x".repeat(128)].forEach((n) => assert.equal(L.downloadable(n), true, n));
  ["", "my config", ".hidden", "..", "a/b", "/a", "é", "a\nb", "x".repeat(129), "a%20"].forEach((n) => assert.equal(L.downloadable(n), false, JSON.stringify(n)));
});
