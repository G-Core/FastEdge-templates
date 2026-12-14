/**
 * Full-flow suite: otp-filter (onRequestHeaders) in front of otp-app (the HTTP app that
 * answers /auth/totp/*), as one CDN resource. Both real wasm builds, one request at a time,
 * the way a browser would hit the customer's resource.
 *
 * Build first: `pnpm build` in edge-totp (otp-app/dist/totp-app.wasm, otp-filter release wasm).
 */
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SignJWT } from "jose";
import { createResource, createStores } from "@gcoredev/fastedge-test/test";
import type { Resource, TestStores } from "@gcoredev/fastedge-test/test";
import { generateCode } from "../../otp-app/src/lib/totp.ts";

const FILTER_WASM = resolve("target/wasm32-wasip1/release/totp_filter.wasm");
const APP_WASM = resolve("../otp-app/dist/totp-app.wasm");

const SESSION_KEY = "test-mfa-session-secret-abcdefghijklmnop0123456789";
const HANDOFF_KEY = "test-handoff-secret-abcdefghijklmnop0123456789";
const AUDIENCE = "https://app.example.com";
const HOST = "https://cdn.example.com";
const enc = (s: string) => new TextEncoder().encode(s);

// Two enrolled users: the attacker (mallory) and the victim. bob is not enrolled.
const SEEDS: Record<string, string> = {
  mallory: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
  victim: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
};
const seedStores = { kv: { TOTP_USER_SEEDS: { strings: Object.fromEntries(Object.entries(SEEDS).map(([u, s]) => [`totp:${u}`, s])) } } };

async function envDir(lines: string[]): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "totp-flow-"));
  await writeFile(join(dir, ".env"), lines.join("\n") + "\n");
  return dir;
}

const ticket = (sub: string, next = "/private") =>
  new SignJWT({ sub, next }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().setExpirationTime("90s").sign(enc(HANDOFF_KEY));

const totp = (seed: string, stepOffset = 0) => generateCode(seed, Math.floor(Date.now() / 1000 / 30) + stepOffset);

const asArray = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : v === undefined ? [] : [String(v)]);
const cookiesSet = (r: { finalResponse: { headers: Record<string, unknown> } }) => asArray(r.finalResponse.headers["set-cookie"]);
const cookieValue = (setCookies: string[], name: string) => setCookies.map((c) => new RegExp(`^${name}=([^;]*)`).exec(c)?.[1]).find(Boolean);
/** What the customer origin received: the echo origin reports the request it got. */
const originSaw = (r: { origin?: { response: { body?: string } } }) => JSON.parse(r.origin!.response.body!).reqHeaders as Record<string, string | string[]>;

function expect(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

const filterDir = await envDir([
  `FASTEDGE_VAR_SECRET_MFA_SESSION_KEY=${SESSION_KEY}`,
  `FASTEDGE_VAR_ENV_MFA_AUDIENCE=${AUDIENCE}`,
]);
const appDir = await envDir([
  `FASTEDGE_VAR_SECRET_MFA_SESSION_KEY=${SESSION_KEY}`,
  `FASTEDGE_VAR_SECRET_HANDOFF_KEY=${HANDOFF_KEY}`,
  `FASTEDGE_VAR_ENV_MFA_AUDIENCE=${AUDIENCE}`,
  `FASTEDGE_VAR_ENV_KV_STORE_ID=test-store`,
  // The seed write is an outgoing fetch to the Gcore API, which fastedge-test cannot answer yet
  // (fastedge-test/28). Point it nowhere: a write attempt fails fast, so a request that reaches it
  // returns 5xx while one stopped by the enrollment guard returns 409.
  `FASTEDGE_VAR_SECRET_GCORE_API_TOKEN=unused`,
  `FASTEDGE_VAR_ENV_GCORE_API_URL=http://127.0.0.1:9`,
]);

const resource = {
  apps: {
    filter: { wasm: FILTER_WASM, dotenv: { enabled: true, path: filterDir } },
    otp: { wasm: APP_WASM, dotenv: { enabled: true, path: appDir } },
  },
  main: { hooks: { onRequestHeaders: "filter" }, origin: { url: "built-in" } }, // echo: reports what the origin received
  rules: [{ name: "totp", match: "^/auth/totp/", origin: { app: "otp" } }],
  request: { url: `${HOST}/private` },
};

type Ctx = { stores: TestStores };
const tests: { name: string; run: (res: Resource, ctx: Ctx) => Promise<void> }[] = [
    {
      name: "no session on a protected path → filter denies (401)",
      async run(res) {
        const r = await res.request({ url: `${HOST}/private` });
        expect(r.finalResponse.status === 401, `status ${r.finalResponse.status}`);
        expect(!r.origin, "origin must not be reached");
      },
    },
    {
      name: "challenge page is served by otp-app through the bypass",
      async run(res) {
        const r = await res.request({ url: `${HOST}/auth/totp/challenge?t=${await ticket("victim")}` });
        expect(r.rule?.name === "totp", `rule ${r.rule?.name}`);
        expect(r.finalResponse.status === 200 && r.finalResponse.body.includes('name="code"'), `status ${r.finalResponse.status}`);
      },
    },
    {
      name: "full login: verify → mfa_session → protected path reaches origin, cookie stripped",
      async run(res, ctx) {
        const v = await res.request({
          url: `${HOST}/auth/totp/verify`,
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ t: await ticket("victim"), code: await totp(SEEDS.victim) }),
        });
        expect(v.finalResponse.status === 303, `verify status ${v.finalResponse.status} ${v.finalResponse.body.slice(0, 120)}`);
        const session = cookieValue(cookiesSet(v), "mfa_session");
        expect(session, "no mfa_session issued");
        const r = await res.request({ url: `${HOST}/private`, headers: { cookie: `mfa_session=${session}; theme=dark` } });
        expect(r.finalResponse.status === 200, `protected status ${r.finalResponse.status}`);
        const cookie = asArray(originSaw(r).cookie).join(";");
        expect(!cookie.includes("mfa_session") && cookie.includes("theme=dark"), `origin saw cookie "${cookie}"`);
      },
    },
    {
      name: "KNOWN GAP F2: mallory's mfa_session + the victim's origin session passes the filter",
      async run(res, ctx) {
        const v = await res.request({
          url: `${HOST}/auth/totp/verify`,
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ t: await ticket("mallory"), code: await totp(SEEDS.mallory) }),
        });
        const malloryMfa = cookieValue(cookiesSet(v), "mfa_session");
        expect(malloryMfa, "mallory got no session");
        const r = await res.request({ url: `${HOST}/private`, headers: { cookie: `origin_session=VICTIM-PASSWORD-SESSION; mfa_session=${malloryMfa}` } });
        // Today: 200, and the origin receives the victim's session. After the sid contract this must be a deny.
        expect(r.finalResponse.status === 200, `expected the gap to reproduce (200), got ${r.finalResponse.status}`);
        expect(asArray(originSaw(r).cookie).join(";").includes("origin_session=VICTIM-PASSWORD-SESSION"), "origin did not receive the victim session");
      },
    },
    {
      name: "KNOWN GAP F9: totp_enroll (pending seed, Path=/) is forwarded to the customer origin",
      async run(res, ctx) {
        const a = await res.request({ url: `${HOST}/auth/totp/activate?t=${await ticket("bob")}` });
        const set = cookiesSet(a).find((c) => c.startsWith("totp_enroll="));
        expect(set, `no totp_enroll cookie (status ${a.finalResponse.status})`);
        expect(/;\s*Path=\/(;|$)/i.test(set!), `cookie attributes: ${set!.replace(/=[^;]+/, "=<jwt>")}`);
        const v = await res.request({
          url: `${HOST}/auth/totp/verify`,
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ t: await ticket("mallory"), code: await totp(SEEDS.mallory) }),
        });
        const mfa = cookieValue(cookiesSet(v), "mfa_session");
        const r = await res.request({ url: `${HOST}/private`, headers: { cookie: `mfa_session=${mfa}; totp_enroll=${cookieValue([set!], "totp_enroll")}` } });
        expect(r.finalResponse.status === 200, `status ${r.finalResponse.status}`);
        expect(asArray(originSaw(r).cookie).join(";").includes("totp_enroll="), "totp_enroll was stripped (gap closed)");
      },
    },
    {
      name: "ICM fix end to end: a stale totp_enroll cookie cannot replace a seed enrolled meanwhile",
      async run(res, ctx) {
        const a = await res.request({ url: `${HOST}/auth/totp/activate?t=${await ticket("bob")}` });
        const cookie = cookieValue(cookiesSet(a), "totp_enroll");
        expect(cookie, "no totp_enroll cookie");
        const seedInCookie = JSON.parse(Buffer.from(cookie!.split(".")[1], "base64url").toString()).seed as string;
        ctx.stores.seed({ kv: { TOTP_USER_SEEDS: { strings: { ...seedStores.kv.TOTP_USER_SEEDS.strings, "totp:bob": "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U" } } } }); // bob enrolls meanwhile
        const p = await res.request({
          url: `${HOST}/auth/totp/activate`,
          method: "POST",
          headers: { "content-type": "application/json", cookie: `totp_enroll=${cookie}` },
          body: JSON.stringify({ code: await totp(seedInCookie) }),
        });
        expect(p.finalResponse.status === 409, `expected 409, got ${p.finalResponse.status} ${p.finalResponse.body.slice(0, 100)}`);
        expect(!cookieValue(cookiesSet(p), "mfa_session"), "an mfa_session was issued");
      },
    },
    {
      name: "KNOWN GAP F11: a consumed ticket with '=' appended is accepted again",
      async run(res, ctx) {
        const t = await ticket("victim");
        const verify = async (tok: string, step: number) =>
          res.request({ url: `${HOST}/auth/totp/verify`, method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ t: tok, code: await totp(SEEDS.victim, step) }) });
        const first = await verify(t, 0);
        const replay = await verify(t, -1);
        const padded = await verify(t + "=", 1);
        expect(first.finalResponse.status === 303, `first ${first.finalResponse.status}`);
        expect(replay.finalResponse.status === 400, `replay ${replay.finalResponse.status}`);
        expect(padded.finalResponse.status === 303, `padded ${padded.finalResponse.status} (gap closed?)`);
      },
    },
];

// Stores are created and seeded *before* the resource loads: an app that opens a KV store
// that did not exist when it loaded does not see it appear later.
let failed = 0;
for (const t of tests) {
  const stores = await createStores({ fixtures: false });
  stores.seed(seedStores);
  const res = await createResource(resource as never, { stores });
  try {
    await t.run(res, { stores });
    console.log(`✓ ${t.name}`);
  } catch (e) {
    failed++;
    console.log(`✗ ${t.name}\n    ${(e as Error).message}`);
  } finally {
    await res.cleanup();
    await stores.close();
  }
}
console.log(`${tests.length - failed}/${tests.length} passed`);
process.exit(failed ? 1 : 0);
