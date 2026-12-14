import { test } from "node:test";
import assert from "node:assert/strict";
import { sessionSecretProblem } from "../../session/secret.js";

test("an unset secret is not this check's business (each route already refuses)", () => {
  assert.equal(sessionSecretProblem(null), null);
  assert.equal(sessionSecretProblem(undefined), null);
  assert.equal(sessionSecretProblem(""), null);
});

test("accepts a secret of 32+ bytes", () => {
  assert.equal(sessionSecretProblem("a".repeat(32)), null);
  assert.equal(sessionSecretProblem("é".repeat(16)), null); // 32 bytes, not 16 characters
});

test("reports a secret under 32 bytes", () => {
  assert.match(sessionSecretProblem("a".repeat(31)) ?? "", /32 bytes/);
  assert.match(sessionSecretProblem("é".repeat(15)) ?? "", /32 bytes/);
});

test("reports the .env.example placeholder", () => {
  assert.match(sessionSecretProblem("change-me-to-a-long-random-string") ?? "", /placeholder/);
});
