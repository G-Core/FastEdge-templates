/**
 * Full-flow suite: cdn-filter (onRequestHeaders) in front of auth-app (the HTTP app that answers
 * /auth/**), as one CDN resource, for each SSO_VARIANT. Both real wasm builds, one request at a
 * time, the way a browser would hit the customer's resource: unauthenticated request, login at
 * the identity provider (a local stand-in for Google), callback, then a protected request
 * carrying the session the auth-app issued.
 *
 * Build first: `pnpm build` in auth-app and cdn-filter (auth-app/wasm/auth-app.wasm,
 * cdn-filter/wasm/sso_guard.wasm).
 */
import { createServer } from "node:http";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SignJWT, exportJWK, exportPKCS8, generateKeyPair, type JWK } from "jose";
import { createResource } from "@gcoredev/fastedge-test/test";
import type { Resource } from "@gcoredev/fastedge-test/test";

const FILTER_WASM = resolve("wasm/sso_guard.wasm");
const APP_WASM = resolve("../auth-app/wasm/auth-app.wasm");
const HOST = "https://cdn.example.com";
const AUDIENCE = "https://app.example.com";
const SECRET = "flow-test-session-secret-0123456789abcdef";
const GOOGLE_CLIENT_ID = "flow-google-client.apps.googleusercontent.com";

const { privateKey: signingKey, publicKey: verifyKey } = await generateKeyPair("ES256", { extractable: true });
const signingKeyB64 = (await exportPKCS8(signingKey)).replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
const publicJwk = JSON.stringify(await exportJWK(verifyKey));
const { privateKey: idpKey, publicKey: idpPub } = await generateKeyPair("RS256");
const idpJwk = { ...(await exportJWK(idpPub)), kid: "k1", use: "sig", alg: "RS256" } as JWK;

// Local stand-in for Google's token and JWKS endpoints (outgoing fetches made by fastedge-run
// cannot be intercepted from Node, but loopback is allowed).
let idToken = "";
const tokenRequests: URLSearchParams[] = [];
const stub = createServer((req, res) => {
  let raw = "";
  req.on("data", (d) => (raw += d));
  req.on("end", () => {
    if (req.url === "/token" && req.method === "POST") {
      // Like the real endpoint: refuse an exchange that is not a well-formed code redemption.
      // The auth app posts JSON to Google's token endpoint (see google.ts); accept a form body too.
      const p = req.headers["content-type"]?.includes("json") ? new URLSearchParams(Object.entries(JSON.parse(raw)) as [string, string][]) : new URLSearchParams(raw);
      tokenRequests.push(p);
      const ok =
        p.get("grant_type") === "authorization_code" &&
        p.get("code") === "c" &&
        !!p.get("code_verifier") &&
        p.get("client_id") === GOOGLE_CLIENT_ID &&
        p.get("client_secret") === "g-secret" &&
        p.get("redirect_uri") === "https://cdn.example.com/auth/callback/google";
      if (ok) res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ id_token: idToken }));
      else res.writeHead(400, { "content-type": "application/json" }).end(JSON.stringify({ error: "invalid_grant" }));
    }
    else if (req.url === "/jwks") res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ keys: [idpJwk] }));
    else res.writeHead(404).end();
  });
});
await new Promise<void>((ok) => stub.listen(0, "127.0.0.1", ok));
const STUB = `http://127.0.0.1:${(stub.address() as { port: number }).port}`;

const mintIdToken = (nonce: string) =>
  new SignJWT({ sub: "google-sub-1", email: "a@example.com", email_verified: true, nonce })
    .setProtectedHeader({ alg: "RS256", kid: "k1" })
    .setIssuer("https://accounts.google.com")
    .setAudience(GOOGLE_CLIENT_ID)
    .setIssuedAt()
    .setExpirationTime("1h")
    .sign(idpKey);

type Variant = "gate-only" | "header" | "cookie";
const dirs: string[] = [];
async function envDir(lines: string[]): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "sso-flow-"));
  dirs.push(dir);
  await writeFile(join(dir, ".env"), lines.join("\n") + "\n");
  return dir;
}

async function makeResource(variant: Variant): Promise<Resource> {
  const keys = variant === "cookie" ? [`FASTEDGE_VAR_ENV_SESSION_PUBLIC_JWK=${publicJwk}`] : [`FASTEDGE_VAR_SECRET_SESSION_SECRET=${SECRET}`];
  const filterDir = await envDir([`FASTEDGE_VAR_ENV_SSO_VARIANT=${variant}`, `FASTEDGE_VAR_ENV_SSO_AUDIENCE=${AUDIENCE}`, ...keys]);
  const appDir = await envDir([
    `FASTEDGE_VAR_ENV_SSO_VARIANT=${variant}`,
    `FASTEDGE_VAR_ENV_SSO_AUDIENCE=${AUDIENCE}`,
    `FASTEDGE_VAR_SECRET_SESSION_SECRET=${SECRET}`,
    `FASTEDGE_VAR_SECRET_SESSION_SIGNING_KEY=${signingKeyB64}`,
    `FASTEDGE_VAR_ENV_SESSION_PUBLIC_JWK=${publicJwk}`,
    "FASTEDGE_VAR_ENV_SSO_CLAIMS=email",
    // Google is the enabled provider; GitHub is configured but not listed.
    "FASTEDGE_VAR_ENV_SSO_PROVIDERS=google",
    `FASTEDGE_VAR_ENV_GOOGLE_CLIENT_ID=${GOOGLE_CLIENT_ID}`,
    "FASTEDGE_VAR_SECRET_GOOGLE_CLIENT_SECRET=g-secret",
    "FASTEDGE_VAR_ENV_GOOGLE_REDIRECT_URI=https://cdn.example.com/auth/callback/google",
    `FASTEDGE_VAR_ENV_GOOGLE_OAUTH_BASE_URL=${STUB}`,
    `FASTEDGE_VAR_ENV_GOOGLE_JWKS_URL=${STUB}/jwks`,
    "FASTEDGE_VAR_ENV_GITHUB_CLIENT_ID=gh-client",
    "FASTEDGE_VAR_SECRET_GITHUB_CLIENT_SECRET=gh-secret",
  ]);
  return createResource({
    apps: {
      filter: { wasm: FILTER_WASM, dotenv: { enabled: true, path: filterDir } },
      auth: { wasm: APP_WASM, dotenv: { enabled: true, path: appDir } },
    },
    main: { hooks: { onRequestHeaders: "filter", onResponseHeaders: "filter" }, origin: { url: "built-in" } }, // echo: reports what the origin received
    rules: [{ name: "auth", match: "^/auth", origin: { app: "auth" } }],
    request: { url: `${HOST}/private` },
  });
}

const asArray = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : v === undefined ? [] : [String(v)]);
const header = (r: { finalResponse: { headers: Record<string, unknown> } }, name: string) => asArray(r.finalResponse.headers[name]);
const cookieValue = (setCookies: string[], name: string) => setCookies.map((c) => new RegExp(`^${name}=([^;]*)`).exec(c)?.[1]).find(Boolean);
const originSaw = (r: { origin?: { response: { body?: string } } }) => JSON.parse(r.origin!.response.body!).reqHeaders as Record<string, string | string[]>;
function expect(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

/** Full Google login through the resource: the session value the auth-app issued, or why not. */
async function login(res: Resource, redirect = "/private"): Promise<string> {
  const start = await res.request({ url: `${HOST}/auth/login/google?redirect=${encodeURIComponent(redirect)}` });
  const loc = header(start, "location")[0];
  expect(start.finalResponse.status === 302 && loc?.startsWith(STUB), `login: status ${start.finalResponse.status} location ${loc}`);
  const url = new URL(loc);
  idToken = await mintIdToken(url.searchParams.get("nonce")!);
  const state = cookieValue(header(start, "set-cookie"), "__Host-gg_oauth_state");
  expect(state, "no oauth state cookie");
  const cb = await res.request({
    url: `${HOST}/auth/callback/google?state=${encodeURIComponent(url.searchParams.get("state")!)}&code=c`,
    headers: { cookie: `__Host-gg_oauth_state=${state}` },
  });
  const session = cookieValue(header(cb, "set-cookie"), "__Host-sso_session");
  expect(tokenRequests.length > 0, "the auth app never redeemed the code at the token endpoint");
  expect(session, `callback: no session (status ${cb.finalResponse.status})`);
  return session;
}

let failed = 0;
let total = 0;
async function check(name: string, run: () => Promise<void>): Promise<void> {
  total++;
  try {
    await run();
    console.log(`  \x1b[32m✓\x1b[0m ${name}`);
  } catch (e) {
    failed++;
    console.log(`  \x1b[31m✗\x1b[0m ${name}\n      ${(e as Error).message}`);
  }
}

for (const variant of ["gate-only", "header", "cookie"] as Variant[]) {
  console.log(`\nSSO_VARIANT=${variant}:`);
  const res = await makeResource(variant);
  try {
    await check("no session on a protected path → redirected to the auth app, origin not reached", async () => {
      const r = await res.request({ url: `${HOST}/private?x=1` });
      expect(r.finalResponse.status === 302, `status ${r.finalResponse.status}`);
      const loc = header(r, "location")[0];
      expect(loc.startsWith("/auth/") && loc.includes("redirect=" + encodeURIComponent(`${HOST}/private?x=1`)), `location ${loc}`);
      expect(!r.origin, "origin must not be reached");
    });
    await check("the login page is served by the auth app through the bypass, listing only the enabled provider", async () => {
      const r = await res.request({ url: `${HOST}/auth/providers` });
      expect(r.rule?.name === "auth", `rule ${r.rule?.name}`);
      const ids = JSON.parse(r.finalResponse.body).providers.map((p: { id: string }) => p.id);
      expect(JSON.stringify(ids) === '["google"]', `providers ${JSON.stringify(ids)}`);
    });
    await check("a provider that is configured but not listed has no login route", async () => {
      const r = await res.request({ url: `${HOST}/auth/login/github` });
      expect(r.finalResponse.status === 404, `status ${r.finalResponse.status}`);
    });
    await check("full login: the session the auth app issues is accepted by the filter", async () => {
      const session = await login(res);
      const r = await res.request({ url: `${HOST}/private`, headers: { cookie: `__Host-sso_session=${session}; theme=dark` } });
      expect(r.finalResponse.status === 200, `protected status ${r.finalResponse.status}`);
      const saw = originSaw(r);
      const cookie = asArray(saw.cookie).join(";");
      if (variant === "cookie") {
        expect(cookie.includes(`__Host-sso_session=${session}`), `origin cookie "${cookie.slice(0, 60)}"`);
      } else {
        expect(!cookie.includes("__Host-sso_session") && cookie.includes("theme=dark"), `origin cookie "${cookie.slice(0, 60)}"`);
      }
      if (variant === "header") {
        expect(asArray(saw["x-sso-user"])[0] === "google-sub-1", `x-sso-user ${JSON.stringify(saw["x-sso-user"])}`);
        expect(asArray(saw["x-sso-email"])[0] === "a@example.com", `x-sso-email ${JSON.stringify(saw["x-sso-email"])}`);
      } else {
        expect(saw["x-sso-user"] === undefined, "identity header present outside the header variant");
      }
    });
    await check("an origin response behind the gate is not left cacheable (except gate-only)", async () => {
      const session = await login(res);
      const r = await res.request({ url: `${HOST}/private`, headers: { cookie: `__Host-sso_session=${session}` } });
      const got = header(r, "cache-control").join(",");
      expect((got === "private, no-store") === (variant !== "gate-only"), `cache-control "${got}"`);
    });
    await check("a client-supplied x-sso-user header never reaches the origin as sent", async () => {
      const session = await login(res);
      const r = await res.request({ url: `${HOST}/private`, headers: { cookie: `__Host-sso_session=${session}`, "x-sso-user": "admin" } });
      expect(r.finalResponse.status === 200, `status ${r.finalResponse.status}`);
      const got = asArray(originSaw(r)["x-sso-user"]);
      expect(!got.some((v) => v.includes("admin")), `origin received the spoofed header: ${JSON.stringify(got)}`);
    });
    await check("a tampered session is refused", async () => {
      const session = await login(res);
      const bad = session.slice(0, -4) + (session.endsWith("AAAA") ? "BBBB" : "AAAA");
      const r = await res.request({ url: `${HOST}/private`, headers: { cookie: `__Host-sso_session=${bad}` } });
      expect(r.finalResponse.status === 302 && !r.origin, `status ${r.finalResponse.status}`);
    });
    await check("a disabled provider cannot be used to log in, even with a valid IdP answer", async () => {
      const r = await res.request({ url: `${HOST}/auth/callback/github?state=a&code=b` });
      expect(r.finalResponse.status === 404, `status ${r.finalResponse.status}`);
    });
  } finally {
    await res.cleanup();
  }
}

stub.close();
await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true })));
console.log(`\n  ${total - failed}/${total} passed\n`);
process.exit(failed > 0 ? 1 : 0);
