/**
 * Full-flow suite: otp-filter (onRequestHeaders) in front of otp-app (the HTTP app that
 * answers /auth/totp/*), as one CDN resource. Both real wasm builds, one request at a time,
 * the way a browser would hit the customer's resource.
 *
 * Build first: `pnpm build` in edge-totp (otp-app/dist/totp-app.wasm, otp-filter release wasm).
 */
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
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


// Stand-in for the Gcore KV REST API (PUT /fastedge/v1/kv/{store}/data). The app's seed write is an
// outgoing fetch made by fastedge-run, which Node cannot intercept, but loopback is allowed, so a
// real local server answers it. It records each write and applies it to the test's KV store, as the
// real API would, so the next read by the app sees the new seed.
type Put = { url: string; auth: string | undefined; entries: { key: string; op: string; datatype: string; payload: { value: string; encoding: string } }[] };
const current: { stores: TestStores; kv: Record<string, string>; puts: Put[] } = { stores: undefined as never, kv: {}, puts: [] };
const api = createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    if (req.method !== "PUT" || !/^\/fastedge\/v1\/kv\/[^/]+\/data$/.test(req.url ?? "")) {
      res.writeHead(404).end();
      return;
    }
    const entries = JSON.parse(body);
    current.puts.push({ url: req.url!, auth: req.headers.authorization, entries });
    for (const e of entries) current.kv[e.key] = e.payload.value;
    current.stores.seed({ kv: { TOTP_USER_SEEDS: { strings: current.kv } } });
    res.writeHead(200, { "content-type": "application/json" }).end("{}");
  });
});
await new Promise<void>((ok) => api.listen(0, "127.0.0.1", ok));
const API_URL = `http://127.0.0.1:${(api.address() as AddressInfo).port}`;
const ENROLL_KEY = "test-enroll-api-key-abcdefghijklmnop0123456789";

const filterDir = await envDir([
  `FASTEDGE_VAR_SECRET_MFA_SESSION_KEY=${SESSION_KEY}`,
  `FASTEDGE_VAR_ENV_MFA_AUDIENCE=${AUDIENCE}`,
]);
const appDir = await envDir([
  `FASTEDGE_VAR_SECRET_MFA_SESSION_KEY=${SESSION_KEY}`,
  `FASTEDGE_VAR_SECRET_HANDOFF_KEY=${HANDOFF_KEY}`,
  `FASTEDGE_VAR_ENV_MFA_AUDIENCE=${AUDIENCE}`,
  `FASTEDGE_VAR_ENV_KV_STORE_ID=test-store`,
  `FASTEDGE_VAR_SECRET_GCORE_API_TOKEN=test-api-token`,
  `FASTEDGE_VAR_SECRET_ENROLL_API_KEY=${ENROLL_KEY}`,
  `FASTEDGE_VAR_ENV_GCORE_API_URL=${API_URL}`,
]);

const resource = {
  apps: {
    filter: { wasm: FILTER_WASM, dotenv: { enabled: true, path: filterDir } },
    otp: { wasm: APP_WASM, dotenv: { enabled: true, path: appDir } },
  },
  main: { hooks: { onRequestHeaders: "filter", onResponseHeaders: "filter" }, origin: { url: "built-in" } }, // echo: reports what the origin received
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
      name: "full login: verify → __Host-mfa_session → protected path reaches origin, cookie stripped",
      async run(res, ctx) {
        const v = await res.request({
          url: `${HOST}/auth/totp/verify`,
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ t: await ticket("victim"), code: await totp(SEEDS.victim) }),
        });
        expect(v.finalResponse.status === 303, `verify status ${v.finalResponse.status} ${v.finalResponse.body.slice(0, 120)}`);
        const session = cookieValue(cookiesSet(v), "__Host-mfa_session");
        expect(session, "no __Host-mfa_session issued");
        const r = await res.request({ url: `${HOST}/private`, headers: { cookie: `__Host-mfa_session=${session}; theme=dark` } });
        expect(r.finalResponse.status === 200, `protected status ${r.finalResponse.status}`);
        const cookie = asArray(originSaw(r).cookie).join(";");
        expect(!cookie.includes("__Host-mfa_session") && cookie.includes("theme=dark"), `origin saw cookie "${cookie}"`);
        const cc = asArray(r.finalResponse.headers["cache-control"]).join(",");
        expect(cc === "private, no-store", `cache-control "${cc}"`);
      },
    },
    {
      name: "KNOWN GAP F2: mallory's __Host-mfa_session + the victim's origin session passes the filter",
      async run(res, ctx) {
        const v = await res.request({
          url: `${HOST}/auth/totp/verify`,
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ t: await ticket("mallory"), code: await totp(SEEDS.mallory) }),
        });
        const malloryMfa = cookieValue(cookiesSet(v), "__Host-mfa_session");
        expect(malloryMfa, "mallory got no session");
        const r = await res.request({ url: `${HOST}/private`, headers: { cookie: `origin_session=VICTIM-PASSWORD-SESSION; __Host-mfa_session=${malloryMfa}` } });
        // Today: 200, and the origin receives the victim's session. After the sid contract this must be a deny.
        expect(r.finalResponse.status === 200, `expected the gap to reproduce (200), got ${r.finalResponse.status}`);
        expect(asArray(originSaw(r).cookie).join(";").includes("origin_session=VICTIM-PASSWORD-SESSION"), "origin did not receive the victim session");
      },
    },
    {
      name: "totp_enroll is scoped to the auth prefix, and never forwarded to the customer origin",
      async run(res, ctx) {
        const a = await res.request({ url: `${HOST}/auth/totp/activate?t=${await ticket("bob")}` });
        const set = cookiesSet(a).find((c) => c.startsWith("totp_enroll="));
        expect(set, `no totp_enroll cookie (status ${a.finalResponse.status})`);
        expect(/;\s*Path=\/auth\/totp(;|$)/i.test(set!), `cookie attributes: ${set!.replace(/=[^;]+/, "=<jwt>")}`);
        const v = await res.request({
          url: `${HOST}/auth/totp/verify`,
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ t: await ticket("mallory"), code: await totp(SEEDS.mallory) }),
        });
        const mfa = cookieValue(cookiesSet(v), "__Host-mfa_session");
        // a cookie issued before the scoping (Path=/) is still sent to every path: the filter must drop it
        const r = await res.request({ url: `${HOST}/private`, headers: { cookie: `__Host-mfa_session=${mfa}; totp_enroll=${cookieValue([set!], "totp_enroll")}; theme=dark` } });
        expect(r.finalResponse.status === 200, `status ${r.finalResponse.status}`);
        const seen = asArray(originSaw(r).cookie).join(";");
        expect(!seen.includes("totp_enroll") && seen.includes("theme=dark"), `origin saw cookie "${seen}"`);
      },
    },
    {
      name: "ICM fix end to end: a stale totp_enroll cookie cannot replace a seed enrolled meanwhile",
      async run(res, ctx) {
        const a = await res.request({ url: `${HOST}/auth/totp/activate?t=${await ticket("bob")}` });
        const cookie = cookieValue(cookiesSet(a), "totp_enroll");
        expect(cookie, "no totp_enroll cookie");
        const seedInCookie = JSON.parse(Buffer.from(cookie!.split(".")[1], "base64url").toString()).seed as string;
        current.kv["totp:bob"] = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"; // bob enrolls meanwhile
        ctx.stores.seed({ kv: { TOTP_USER_SEEDS: { strings: current.kv } } });
        const p = await res.request({
          url: `${HOST}/auth/totp/activate`,
          method: "POST",
          headers: { "content-type": "application/json", cookie: `totp_enroll=${cookie}` },
          body: JSON.stringify({ code: await totp(seedInCookie) }),
        });
        expect(p.finalResponse.status === 409, `expected 409, got ${p.finalResponse.status} ${p.finalResponse.body.slice(0, 100)}`);
        expect(!cookieValue(cookiesSet(p), "__Host-mfa_session"), "an __Host-mfa_session was issued");
        expect(current.puts.length === 0, `the app attempted ${current.puts.length} seed write(s)`);
      },
    },
    {
      name: "a consumed ticket cannot be replayed with '=' appended",
      async run(res, ctx) {
        const t = await ticket("victim");
        const verify = async (tok: string, step: number) =>
          res.request({ url: `${HOST}/auth/totp/verify`, method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ t: tok, code: await totp(SEEDS.victim, step) }) });
        const first = await verify(t, 0);
        const replay = await verify(t, -1);
        const padded = await verify(t + "=", 1);
        expect(first.finalResponse.status === 303, `first ${first.finalResponse.status}`);
        expect(replay.finalResponse.status === 400, `replay ${replay.finalResponse.status}`);
        expect(padded.finalResponse.status === 400 && !cookieValue(cookiesSet(padded), "__Host-mfa_session"), `padded ${padded.finalResponse.status}`);
      },
    },
  {
    name: "self-service enrollment end to end: activate → one seed write → login with the new authenticator",
    async run(res) {
      const a = await res.request({ url: `${HOST}/auth/totp/activate?t=${await ticket("bob")}` });
      const cookie = cookieValue(cookiesSet(a), "totp_enroll");
      expect(cookie, `no totp_enroll cookie (status ${a.finalResponse.status})`);
      const seed = JSON.parse(Buffer.from(cookie!.split(".")[1], "base64url").toString()).seed as string;
      const p = await res.request({
        url: `${HOST}/auth/totp/activate`, method: "POST",
        headers: { "content-type": "application/json", cookie: `totp_enroll=${cookie}` },
        body: JSON.stringify({ code: await totp(seed) }),
      });
      expect(p.finalResponse.status === 200 && JSON.parse(p.finalResponse.body).next === "/private", `activate ${p.finalResponse.status} ${p.finalResponse.body.slice(0, 100)}`);
      expect(cookieValue(cookiesSet(p), "__Host-mfa_session"), "no __Host-mfa_session after activation");
      expect(current.puts.length === 1, `${current.puts.length} writes`);
      const put = current.puts[0];
      const e = put.entries[0];
      expect(put.auth === "APIKey test-api-token" && e.key === "totp:bob" && e.op === "add" && e.payload.value === seed && e.payload.encoding === "masked", `unexpected write ${JSON.stringify(put)}`);
      const v = await res.request({
        url: `${HOST}/auth/totp/verify`, method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ t: await ticket("bob"), code: await totp(seed, 1) }),
      });
      expect(v.finalResponse.status === 303 && cookieValue(cookiesSet(v), "__Host-mfa_session"), `login with the new seed: ${v.finalResponse.status}`);
    },
  },
  {
    name: "/enroll: wrong key 401; first enrollment writes once; second without force 409 and no write; force writes again",
    async run(res) {
      const enroll = (body: object, key = ENROLL_KEY) =>
        res.request({ url: `${HOST}/auth/totp/enroll`, method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${key}` }, body: JSON.stringify(body) });
      expect((await enroll({ userId: "bob" }, "wrong")).finalResponse.status === 401, "wrong key accepted");
      expect(current.puts.length === 0, "wrote with a wrong key");
      const first = await enroll({ userId: "bob" });
      expect(first.finalResponse.status === 200 && JSON.parse(first.finalResponse.body).otpauthUri.startsWith("otpauth://totp/"), `first ${first.finalResponse.status}`);
      expect(current.puts.length === 1, `${current.puts.length} writes after first`);
      const second = await enroll({ userId: "bob" });
      expect(second.finalResponse.status === 409 && current.puts.length === 1, `second ${second.finalResponse.status}, ${current.puts.length} writes`);
      const forced = await enroll({ userId: "bob", force: true });
      expect(forced.finalResponse.status === 200 && current.puts.length === 2, `force ${forced.finalResponse.status}, ${current.puts.length} writes`);
    },
  },
];

// Stores are created and seeded *before* the resource loads: an app that opens a KV store
// that did not exist when it loaded does not see it appear later.
let failed = 0;
for (const t of tests) {
  const stores = await createStores({ fixtures: false });
  stores.seed(seedStores);
  current.stores = stores;
  current.kv = { ...seedStores.kv.TOTP_USER_SEEDS.strings };
  current.puts = [];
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
api.close();
process.exit(failed ? 1 : 0);
