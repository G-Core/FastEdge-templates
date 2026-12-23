// Regression: a stale totp_enroll cookie must not overwrite an existing
// authenticator or mint an __Host-mfa_session. Runs the real handler with
// mocked fastedge:: bindings; the KV REST write is applied to the same map.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { register } from "node:module";
import { SignJWT, decodeJwt } from "jose";
import { generateCode } from "../../src/lib/totp.js";

register("../helpers/fastedge-hooks.mjs", import.meta.url);

const SECRET = "test-handoff-secret-32-bytes-long!";
const fe = ((globalThis as any).__fe ??= { env: {}, secrets: {}, kv: new Map() });
let handler: (e: any) => void;

before(async () => {
  Object.assign(fe.env, { KV_STORE_ID: "s", GCORE_API_URL: "http://kv.test.invalid" });
  Object.assign(fe.secrets, {
    HANDOFF_KEY: SECRET,
    MFA_SESSION_KEY: "test-session-secret-32-bytes-long!",
    GCORE_API_TOKEN: "t",
  });
  (globalThis as any).addEventListener = (_: string, h: any) => (handler = h);
  // KV REST write -> same map the mocked KvStore reads
  globalThis.fetch = (async (_url: string, init: any) => {
    for (const e of JSON.parse(init.body)) fe.kv.set(e.key, e.payload.value);
    return new Response("{}", { status: 200 });
  }) as any;
  await import("../../src/index.js");
});

async function call(req: Request): Promise<Response> {
  let res!: Promise<Response>;
  handler({ request: req, respondWith: (p: Promise<Response>) => (res = p) });
  return res;
}

const ticket = () =>
  new SignJWT({ sub: "u1", next: "/done" })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("90s")
    .sign(new TextEncoder().encode(SECRET));

async function startActivation() {
  const res = await call(new Request(`https://x/auth/totp/activate?t=${await ticket()}`));
  assert.equal(res.status, 200);
  return /totp_enroll=([^;]+)/.exec(res.headers.get("set-cookie")!)![1];
}

test("stale enroll cookie cannot replace an existing seed", async () => {
  fe.kv.clear();
  const cookie = await startActivation();
  fe.kv.set("totp:u1", "VICTIMSEED"); // legitimate enrollment completes meanwhile
  // attacker holds the cookie's seed, so can produce a valid code for it
  const code = await generateCode(
    decodeJwt(cookie).seed as string,
    Math.floor(Date.now() / 1000 / 30),
  );
  const res = await call(
    new Request("https://x/auth/totp/activate", {
      method: "POST",
      headers: { cookie: `totp_enroll=${cookie}`, "content-type": "application/json" },
      body: JSON.stringify({ code }),
    }),
  );
  assert.equal(res.status, 409);
  assert.equal(fe.kv.get("totp:u1"), "VICTIMSEED");
  assert.ok(!/__Host-mfa_session=[^;]/.test(res.headers.get("set-cookie") ?? ""));
});
