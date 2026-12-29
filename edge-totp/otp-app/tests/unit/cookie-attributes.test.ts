// The session cookie must be HttpOnly, Secure and SameSite on the real response, not
// only in the helper that builds it.
import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { loadApp, reset, ticket, post, fe } from "../helpers/harness.js";
import { generateCode } from "../../src/lib/totp.js";

before(loadApp);
beforeEach(reset);

test("a successful /verify sets __Host-mfa_session with HttpOnly, Secure, SameSite and Path=/", async () => {
  const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  fe.kv.set("totp:u1", seed);
  const code = await generateCode(seed, Math.floor(Date.now() / 1000 / 30));
  const r = await post("/verify", { t: await ticket(), code });
  assert.equal(r.status, 303);
  const cookie = (r.headers.getSetCookie?.() ?? [r.headers.get("set-cookie") ?? ""]).find((c) => c.startsWith("__Host-mfa_session="));
  assert.ok(cookie, "no __Host-mfa_session cookie");
  for (const attr of ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"]) {
    assert.ok(cookie!.includes(attr), `missing ${attr} in: ${cookie!.replace(/=[^;]*/, "=…")}`);
  }
});
