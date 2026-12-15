// POST /enroll is admin-only, but its error responses still must not carry the
// upstream KV API's error text (network details, API error bodies): log it, return a
// fixed message.
import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { loadApp, reset, call, fe } from "../helpers/harness.js";

const ENROLL_KEY = "test-enroll-api-key-32-bytes-long-ok";

before(async () => {
  await loadApp();
  fe.secrets.ENROLL_API_KEY = ENROLL_KEY;
});
beforeEach(reset);

test("a failed KV write returns a fixed message, not the upstream error", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response("internal-detail: token=abc host=kv-7.internal", { status: 500 })) as any;
  try {
    const r = await call(
      new Request("https://x/auth/totp/enroll", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${ENROLL_KEY}` },
        body: JSON.stringify({ userId: "u9" }),
      }),
    );
    assert.equal(r.status, 502);
    const text = await r.text();
    assert.ok(!text.includes("internal-detail") && !text.includes("kv-7"), `leaked: ${text}`);
  } finally {
    globalThis.fetch = original;
  }
});
