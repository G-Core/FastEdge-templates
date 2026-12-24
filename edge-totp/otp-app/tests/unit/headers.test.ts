// Auth pages carry credentials, a pending seed and one-time tickets: they must not be
// cached or framed.
import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { loadApp, reset, call, ticket, post, fe } from "../helpers/harness.js";
import { generateCode } from "../../src/lib/totp.js";

before(loadApp);
beforeEach(reset);

const SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const noStore = (r: Response) => assert.equal(r.headers.get("cache-control"), "no-store");
const noFrame = (r: Response) =>
  assert.equal(r.headers.get("content-security-policy"), "frame-ancestors 'none'");

test("challenge page: no-store and frame-ancestors 'none'", async () => {
  fe.kv.set("totp:u1", SEED);
  const r = await call(new Request(`https://x/auth/totp/challenge?t=${await ticket()}`));
  assert.equal(r.status, 200);
  noStore(r);
  noFrame(r);
});

test("activate page (carries the pending seed cookie): no-store and frame-ancestors 'none'", async () => {
  const r = await call(new Request(`https://x/auth/totp/activate?t=${await ticket()}`));
  assert.equal(r.status, 200);
  noStore(r);
  noFrame(r);
});

test("verify failure page: no-store and frame-ancestors 'none'", async () => {
  fe.kv.set("totp:u1", SEED);
  const r = await post("/verify", { t: await ticket(), code: "000000" });
  noStore(r);
  noFrame(r);
});

test("verify success redirect (sets __Host-mfa_session): no-store", async () => {
  fe.kv.set("totp:u1", SEED);
  const code = await generateCode(SEED, Math.floor(Date.now() / 1000 / 30));
  const r = await post("/verify", { t: await ticket(), code });
  assert.equal(r.status, 303);
  noStore(r);
});

test("logout and enroll responses: no-store", async () => {
  noStore(await call(new Request("https://x/auth/totp/logout")));
  noStore(await post("/enroll", { userId: "u1" }));
});
