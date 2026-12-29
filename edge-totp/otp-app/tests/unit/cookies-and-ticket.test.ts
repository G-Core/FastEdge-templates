import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { decodeJwt } from "jose";
import { loadApp, reset, call, ticket, post, fe } from "../helpers/harness.js";
import { generateCode } from "../../src/lib/totp.js";
import { ticketFingerprint } from "../../src/lib/jwt.js";

before(loadApp);
beforeEach(reset);

const SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const step = () => Math.floor(Date.now() / 1000 / 30);
const setCookies = (r: Response) => r.headers.getSetCookie();
const cookie = (r: Response, name: string) => setCookies(r).filter((c) => c.startsWith(`${name}=`));

test("totp_enroll is scoped to the auth prefix, not the whole site", async () => {
  const r = await call(new Request(`https://x/auth/totp/activate?t=${await ticket("bob")}`));
  const [c] = cookie(r, "totp_enroll");
  assert.ok(c, "no totp_enroll cookie");
  assert.match(c, /;\s*Path=\/auth\/totp(;|$)/i);
});

test("a completed activation clears totp_enroll on the new and the legacy path", async () => {
  const a = await call(new Request(`https://x/auth/totp/activate?t=${await ticket("bob")}`));
  const jwt = /totp_enroll=([^;]+)/.exec(cookie(a, "totp_enroll")[0])![1];
  const code = await generateCode(decodeJwt(jwt).seed as string, step());
  const r = await post("/activate", { code }, { cookie: `totp_enroll=${jwt}` });
  assert.equal(r.status, 200);
  const cleared = cookie(r, "totp_enroll").filter((c) => /Max-Age=0/.test(c));
  assert.ok(cleared.some((c) => /Path=\/auth\/totp(;|$)/.test(c)), "new path not cleared");
  assert.ok(cleared.some((c) => /Path=\/(;|$)/.test(c)), "legacy Path=/ not cleared");
});

test("logout clears totp_enroll", async () => {
  const r = await call(new Request("https://x/auth/totp/logout"));
  const cleared = cookie(r, "totp_enroll").filter((c) => /Max-Age=0/.test(c));
  assert.ok(cleared.length >= 2, `expected both paths cleared, got ${cleared.join(" | ")}`);
});

test("ticketFingerprint is the same for every encoding of one signature", async () => {
  const t = await ticket();
  const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const last = t[t.length - 1];
  // the final base64url char carries 2 unused bits: flip them for another spelling of the same bytes
  const alt = ALPHA[(ALPHA.indexOf(last) & ~3) | (((ALPHA.indexOf(last) & 3) + 1) & 3)];
  // the verifier also tolerates ASCII whitespace in the signature, which shifts the length
  // arithmetic: every spelling must still land on one key
  const variants = [
    t, t + "=", t + "==", t.slice(0, -1) + alt,
    t + " ", t + "  ", t + "   ", t + "\t\t", t + "\n\n", t + "\r\n ",
    t.slice(0, -3) + "  " + t.slice(-3), t + "  =",
  ];
  const prints = await Promise.all(variants.map(ticketFingerprint));
  assert.equal(new Set(prints).size, 1, `fingerprints differ: ${prints.join(" ")}`);
});

test("ticketFingerprint ignores the base64 alphabet the signature is spelled in", async () => {
  // jose also accepts '+' and '/' for '-' and '_'. Find a ticket whose signature has either.
  for (let i = 0; i < 400; i++) {
    const t = await ticket(`u${i}`);
    const dot = t.lastIndexOf(".") + 1;
    const sig = t.slice(dot);
    if (!/[-_]/.test(sig)) continue;
    const std = t.slice(0, dot) + sig.replace(/-/g, "+").replace(/_/g, "/");
    assert.equal(await ticketFingerprint(std), await ticketFingerprint(t));
    assert.equal(await ticketFingerprint(std + "  "), await ticketFingerprint(t));
    return;
  }
  assert.fail("no signature with '-' or '_' found in 400 tickets");
});

test("a consumed ticket cannot be replayed with '=' appended", async () => {
  fe.kv.set("totp:u1", SEED);
  const t = await ticket("u1");
  const first = await post("/verify", { t, code: await generateCode(SEED, step()) });
  assert.equal(first.status, 303);
  const padded = await post("/verify", { t: t + "=", code: await generateCode(SEED, step() + 1) });
  assert.equal(padded.status, 400);
  assert.equal(cookie(padded, "__Host-mfa_session").length, 0);
});

test("a consumed ticket cannot be replayed with trailing whitespace appended", async () => {
  fe.kv.set("totp:u1", SEED);
  const t = await ticket("u1");
  const first = await post("/verify", { t, code: await generateCode(SEED, step()) });
  assert.equal(first.status, 303);
  for (const [i, tail] of ["  ", "   ", "\t\t", "\n\n"].entries()) {
    const again = await post("/verify", { t: t + tail, code: await generateCode(SEED, step() + 1 + i) });
    assert.equal(again.status, 400, `replay accepted with tail ${JSON.stringify(tail)}`);
    assert.equal(cookie(again, "__Host-mfa_session").length, 0);
  }
});

test("two concurrent verifies of one ticket with different valid codes: one session only", async () => {
  fe.kv.set("totp:u1", SEED);
  const t = await ticket("u1");
  const [a, b] = await Promise.all([
    post("/verify", { t, code: await generateCode(SEED, step()) }),
    post("/verify", { t, code: await generateCode(SEED, step() - 1) }),
  ]);
  const sessions = [a, b].filter((r) => cookie(r, "__Host-mfa_session").length > 0);
  assert.equal(sessions.length, 1, `statuses ${a.status} ${b.status}`);
});

test("logout?redirect= refuses a tab/newline protocol-relative smuggle", async () => {
  for (const q of ["/%09/evil.com", "/%0a/evil.com", "/%0d/evil.com", "/%00/evil.com"]) {
    const r = await call(new Request(`https://x/auth/totp/logout?redirect=${q}`));
    assert.equal(r.headers.get("location"), "/", q);
  }
});
