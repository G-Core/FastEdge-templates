// /verify and /activate set a session cookie from a form POST. A page on another site
// (or a sibling subdomain) must not be able to submit that form in a victim's browser:
// the browser marks such requests Sec-Fetch-Site: cross-site / same-site.
import { test, before, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { loadApp, reset, ticket, post, fe } from "../helpers/harness.js";
import { generateCode } from "../../src/lib/totp.js";

before(loadApp);
beforeEach(reset);

const SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const validVerify = async (headers: Record<string, string>) => {
  fe.kv.set("totp:u1", SEED);
  const code = await generateCode(SEED, Math.floor(Date.now() / 1000 / 30));
  return post("/verify", { t: await ticket(), code }, headers);
};

for (const site of ["cross-site", "same-site"]) {
  test(`verify with a valid ticket and code from a ${site} page is refused, no session`, async () => {
    const r = await validVerify({ "sec-fetch-site": site });
    assert.equal(r.status, 403);
    assert.equal(r.headers.get("set-cookie"), null);
    assert.equal(fe.cache.size, 0, "ticket must not be consumed by a refused request");
  });

  test(`activate from a ${site} page is refused before any state is read`, async () => {
    const r = await post("/activate", { code: "123456" }, { "sec-fetch-site": site });
    assert.equal(r.status, 403);
  });
}

for (const site of ["same-origin", undefined]) {
  test(`verify with Sec-Fetch-Site ${site ?? "absent (non-browser client)"} still works`, async () => {
    const r = await validVerify(site ? { "sec-fetch-site": site } : {});
    assert.equal(r.status, 303);
    assert.match(r.headers.get("set-cookie") ?? "", /__Host-mfa_session=/);
  });
}
