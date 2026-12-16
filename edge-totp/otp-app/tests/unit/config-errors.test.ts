// A missing setting is the operator's problem. The caller gets a generic 503; the
// name of the missing secret or variable is logged, never returned.
import { test, before, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { loadApp, reset, ticket, post, call, fe } from "../helpers/harness.js";
import { generateCode } from "../../src/lib/totp.js";

before(loadApp);
beforeEach(reset);

let saved: Record<string, string>;
afterEach(() => {
  Object.assign(fe.secrets, saved);
  Object.assign(fe.env, { KV_STORE_ID: "s" });
});

test("a missing HANDOFF_KEY does not name the secret to the caller", async () => {
  saved = { HANDOFF_KEY: fe.secrets.HANDOFF_KEY };
  delete fe.secrets.HANDOFF_KEY;
  const r = await call(new Request("https://x/auth/totp/challenge?t=abc"));
  assert.equal(r.status, 503);
  assert.ok(!/HANDOFF_KEY|KEY|configured/i.test(await r.text()));
});

test("a missing MFA_SESSION_KEY does not name the secret on /verify", async () => {
  saved = { MFA_SESSION_KEY: fe.secrets.MFA_SESSION_KEY };
  delete fe.secrets.MFA_SESSION_KEY;
  const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  fe.kv.set("totp:u1", seed);
  const code = await generateCode(seed, Math.floor(Date.now() / 1000 / 30));
  const r = await post("/verify", { t: await ticket(), code });
  assert.equal(r.status, 503);
  assert.ok(!/MFA_SESSION_KEY|KEY|configured/i.test(await r.text()));
});

test("a missing KV store id does not name the setting on /activate", async () => {
  saved = {};
  delete fe.env.KV_STORE_ID;
  const r = await post("/activate", { code: "123456" });
  const text = await r.text();
  assert.ok(!/KV_STORE_ID|GCORE_API_TOKEN|configured/i.test(text), text);
});

test("a malformed JWKS setting does not name the variable on the public JWKS route", async () => {
  saved = {};
  fe.env.MFA_PROOF_PUBLIC_JWK = "not-json";
  try {
    const r = await call(new Request("https://x/auth/totp/.well-known/jwks.json"));
    assert.equal(r.status, 500);
    const text = await r.text();
    assert.ok(!text.includes("MFA_PROOF_PUBLIC_JWK"), text);
  } finally {
    delete fe.env.MFA_PROOF_PUBLIC_JWK;
  }
});

test("the public JWKS route never serves private key members", async () => {
  saved = {};
  fe.env.MFA_PROOF_PUBLIC_JWK = JSON.stringify({ kty: "EC", crv: "P-256", x: "abc", y: "def", d: "PRIVATE-SCALAR" });
  try {
    const r = await call(new Request("https://x/auth/totp/.well-known/jwks.json"));
    assert.equal(r.status, 200);
    const text = await r.text();
    assert.ok(!text.includes("PRIVATE-SCALAR") && !text.includes('"d"'), text);
    assert.equal(JSON.parse(text).keys[0].x, "abc");
  } finally {
    delete fe.env.MFA_PROOF_PUBLIC_JWK;
  }
});

