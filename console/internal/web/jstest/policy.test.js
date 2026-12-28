// SPDX-License-Identifier: GPL-2.0-only
// The password policy's words and form (logic.js). The tab itself runs in page.test.js.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../../webterm/term/logic.js");

const form = (o) => (k) => Object.assign({ min_length: "12", classes: "3", max_age_days: "0", history: " 5 " }, o)[k];

test("policyBody", () => {
  assert.deepEqual(L.policyBody(form({})), { body: { min_length: 12, classes: 3, max_age_days: 0, history: 5 } });
  assert.equal(L.policyBody(form({ min_length: "7" })).error, "The shortest password: a whole number, 8 to 64.");
  assert.equal(L.policyBody(form({ classes: "" })).error, "The kinds of characters: a whole number, 1 to 4.");
  assert.equal(L.policyBody(form({ max_age_days: "1.5" })).error, "The days a password lasts: a whole number, 0 to 3650.");
  assert.equal(L.policyBody(form({ history: "11" })).error, "The recent passwords refused: a whole number, 0 to 10.");
});

test("expiryText: nothing until two weeks before", () => {
  const now = 1800000000, day = 86400;
  assert.equal(L.expiryText(undefined, now), "");
  assert.equal(L.expiryText(now + 15 * day, now), "");
  assert.equal(L.expiryText(now + 14 * day, now), "expires in 14 days");
  assert.equal(L.expiryText(now + day + 1, now), "expires in 2 days");
  assert.equal(L.expiryText(now + day, now), "expires today");
  assert.equal(L.expiryText(now - 5, now), "expires today");
});
