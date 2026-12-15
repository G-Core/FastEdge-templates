import { test, before, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { checkSecrets } from "../../src/lib/secrets.js";
import { loadApp, reset, call, ticket, fe, HANDOFF, SESSION } from "../helpers/harness.js";

const A = "a".repeat(32), B = "b".repeat(32), C = "c".repeat(32);
const keys = (o: object) => ({ handoffKey: A, mfaSessionKey: B, enrollApiKey: C, ...o }) as any;

test("accepts distinct keys of 32+ bytes, and unset optional keys", () => {
  assert.doesNotThrow(() => checkSecrets(keys({})));
  assert.doesNotThrow(() => checkSecrets(keys({ enrollApiKey: null })));
});

test("rejects a key under 32 bytes, naming it", () => {
  assert.throws(() => checkSecrets(keys({ handoffKey: "short" })), /HANDOFF_KEY.*32/);
  assert.throws(() => checkSecrets(keys({ mfaSessionKey: "x".repeat(31) })), /MFA_SESSION_KEY.*32/);
  assert.throws(() => checkSecrets(keys({ enrollApiKey: "y" })), /ENROLL_API_KEY.*32/);
});

test("counts bytes, not characters", () => {
  assert.doesNotThrow(() => checkSecrets(keys({ handoffKey: "é".repeat(16) }))); // 32 bytes
  assert.throws(() => checkSecrets(keys({ handoffKey: "é".repeat(15) })));
});

test("rejects two keys that are equal", () => {
  assert.throws(() => checkSecrets(keys({ mfaSessionKey: A })), /HANDOFF_KEY.*MFA_SESSION_KEY|MFA_SESSION_KEY.*HANDOFF_KEY/);
  assert.throws(() => checkSecrets(keys({ enrollApiKey: B })), /distinct/);
});

test("rejects the .env.example placeholder", () => {
  assert.throws(() => checkSecrets(keys({ handoffKey: "change-me-to-a-long-random-string" })), /placeholder/);
});

before(loadApp);
beforeEach(reset);
afterEach(() => Object.assign(fe.secrets, { HANDOFF_KEY: HANDOFF, MFA_SESSION_KEY: SESSION }));

test("the app fails closed (500) on a weak key instead of serving", async () => {
  fe.secrets.MFA_SESSION_KEY = fe.secrets.HANDOFF_KEY;
  const r = await call(new Request(`https://x/auth/totp/challenge?t=${await ticket()}`));
  assert.equal(r.status, 500);
});
