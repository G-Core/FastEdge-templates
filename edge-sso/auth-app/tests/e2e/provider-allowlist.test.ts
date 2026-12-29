// SSO_PROVIDERS is an allowlist: a provider that is configured but not listed must be
// unreachable, not just hidden from the chooser. Runs the real wasm with every
// provider's credentials present, and drives a full Google login through a local stub.
import { createServer } from "node:http";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SignJWT, exportJWK, exportPKCS8, generateKeyPair, type JWK } from "jose";
import { parseSetCookieAsString } from "../_cookies.js";
import { defineTestSuite, runTestSuite } from "@gcoredev/fastedge-test/test";

const GOOGLE_CLIENT_ID = "test-google-client.apps.googleusercontent.com";

const { privateKey: signingKey } = await generateKeyPair("ES256", { extractable: true });
const signingKeyB64 = (await exportPKCS8(signingKey)).replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
const { privateKey: idpKey, publicKey: idpPub } = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(idpPub)), kid: "k1", use: "sig", alg: "RS256" } as JWK;

// Local stand-in for Google's token and JWKS endpoints; the id_token echoes the login's nonce.
let idToken = "";
const stub = createServer((req, res) => {
  req.resume();
  req.on("end", () => {
    if (req.url === "/token" && req.method === "POST") {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ id_token: idToken }));
    } else if (req.url === "/jwks") {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ keys: [jwk] }));
    } else res.writeHead(404).end();
  });
});
await new Promise<void>((ok) => stub.listen(0, "127.0.0.1", ok));
const port = (stub.address() as { port: number }).port;

const mintIdToken = (nonce: string) =>
  new SignJWT({ sub: "google-sub-1", email: "a@example.com", email_verified: true, nonce })
    .setProtectedHeader({ alg: "RS256", kid: "k1" })
    .setIssuer("https://accounts.google.com")
    .setAudience(GOOGLE_CLIENT_ID)
    .setIssuedAt()
    .setExpirationTime("1h")
    .sign(idpKey);

async function envDir(allowlist: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "sso-allowlist-"));
  await writeFile(
    join(dir, ".env"),
    [
      "FASTEDGE_VAR_ENV_SSO_VARIANT=cookie",
      `FASTEDGE_VAR_ENV_SSO_PROVIDERS=${allowlist}`,
      "FASTEDGE_VAR_SECRET_SESSION_SECRET=allowlist-test-session-secret-0123456789abcd",
      `FASTEDGE_VAR_SECRET_SESSION_SIGNING_KEY=${signingKeyB64}`,
      "FASTEDGE_VAR_ENV_SSO_AUDIENCE=https://app.example.com",
      // every provider configured
      "FASTEDGE_VAR_ENV_IDP_SSO_URL=https://idp.example.com/sso",
      "FASTEDGE_VAR_ENV_IDP_ENTITY_ID=https://idp.example.com",
      "FASTEDGE_VAR_SECRET_IDP_CERT=-----BEGIN CERTIFICATE-----\\nfake\\n-----END CERTIFICATE-----",
      "FASTEDGE_VAR_ENV_SP_ENTITY_ID=https://auth.example.com",
      "FASTEDGE_VAR_ENV_SP_ACS_URL=https://auth.example.com/auth/callback",
      "FASTEDGE_VAR_ENV_GITHUB_CLIENT_ID=gh-client",
      "FASTEDGE_VAR_SECRET_GITHUB_CLIENT_SECRET=gh-secret",
      `FASTEDGE_VAR_ENV_GOOGLE_CLIENT_ID=${GOOGLE_CLIENT_ID}`,
      "FASTEDGE_VAR_SECRET_GOOGLE_CLIENT_SECRET=g-secret",
      "FASTEDGE_VAR_ENV_GOOGLE_REDIRECT_URI=https://auth.example.com/auth/callback/google",
      `FASTEDGE_VAR_ENV_GOOGLE_OAUTH_BASE_URL=http://127.0.0.1:${port}`,
      `FASTEDGE_VAR_ENV_GOOGLE_JWKS_URL=http://127.0.0.1:${port}/jwks`,
      "FASTEDGE_VAR_ENV_MICROSOFT_CLIENT_ID=ms-client",
      "FASTEDGE_VAR_SECRET_MICROSOFT_CLIENT_SECRET=ms-secret",
      "FASTEDGE_VAR_ENV_MICROSOFT_REDIRECT_URI=https://auth.example.com/auth/callback/microsoft",
      "FASTEDGE_VAR_ENV_FACEBOOK_CLIENT_ID=fb-client",
      "FASTEDGE_VAR_SECRET_FACEBOOK_CLIENT_SECRET=fb-secret",
      "FASTEDGE_VAR_ENV_FACEBOOK_REDIRECT_URI=https://auth.example.com/auth/callback/facebook",
    ].join("\n") + "\n",
  );
  return dir;
}

type Runner = Parameters<Parameters<typeof defineTestSuite>[0]["tests"][number]["run"]>[0];
const get = (r: Runner, path: string, headers: Record<string, string> = {}) => r.execute({ path, method: "GET", headers });
const post = (r: Runner, path: string) =>
  r.execute({ path, method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "SAMLResponse=x" });
function expect(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

/** Full Google login through the stub: returns the session cookie value, or the status that stopped it. */
async function googleLogin(r: Runner): Promise<{ session?: string; stage: string; status: number }> {
  const login = await get(r, "/auth/login/google?redirect=/foo");
  if (login.status !== 302 || !login.headers["location"]?.startsWith(`http://127.0.0.1:${port}`)) {
    return { stage: "login", status: login.status };
  }
  const url = new URL(login.headers["location"]);
  idToken = await mintIdToken(url.searchParams.get("nonce")!);
  const state = /__Host-gg_oauth_state=([^;]+)/.exec(parseSetCookieAsString(login.headers))![1];
  const cb = await get(r, `/auth/callback/google?state=${encodeURIComponent(url.searchParams.get("state")!)}&code=c`, { cookie: `__Host-gg_oauth_state=${state}` });
  return { session: /__Host-sso_session=([^;]+)/.exec(parseSetCookieAsString(cb.headers))?.[1], stage: "callback", status: cb.status };
}

const NOT_ENABLED = (what: string, status: number) => `${what}: expected 404 (provider not enabled), got ${status}`;

const suites = [
  {
    label: "SSO_PROVIDERS=github — every other configured provider must be unreachable:",
    allowlist: "github",
    tests: [
      {
        name: "the chooser data lists only github (display filter, unchanged)",
        run: async (r: Runner) => {
          const body = JSON.parse((await get(r, "/auth/providers")).body ?? "{}");
          expect(JSON.stringify(body.providers.map((p: { id: string }) => p.id)) === '["github"]', `providers: ${JSON.stringify(body)}`);
        },
      },
      ...["google", "microsoft", "facebook"].flatMap((p) => [
        { name: `GET /auth/login/${p} is refused`, run: async (r: Runner) => { const s = (await get(r, `/auth/login/${p}`)).status; expect(s === 404, NOT_ENABLED(`login ${p}`, s)); } },
        { name: `GET /auth/callback/${p} is refused`, run: async (r: Runner) => { const s = (await get(r, `/auth/callback/${p}?state=a&code=b`)).status; expect(s === 404, NOT_ENABLED(`callback ${p}`, s)); } },
      ]),
      { name: "SAML: GET /auth/login is refused", run: async (r: Runner) => { const s = (await get(r, "/auth/login")).status; expect(s === 404, NOT_ENABLED("saml login", s)); } },
      { name: "SAML: POST /auth/callback is refused", run: async (r: Runner) => { const s = (await post(r, "/auth/callback")).status; expect(s === 404, NOT_ENABLED("saml callback", s)); } },
      {
        name: "a full Google login does not issue a session",
        run: async (r: Runner) => {
          const out = await googleLogin(r);
          expect(!out.session, `an excluded provider issued a session (stopped at ${out.stage}, status ${out.status})`);
        },
      },
      { name: "control: the allowed provider's login still redirects to it", run: async (r: Runner) => { const res = await get(r, "/auth/login/github"); expect(res.status === 302 && new URL(res.headers["location"] ?? "about:blank").hostname === "github.com", `github login ${res.status}`); } },
    ],
  },
  {
    label: "SSO_PROVIDERS=google — control: the allowed provider still logs in:",
    allowlist: "google",
    tests: [
      {
        name: "a full Google login issues a session",
        run: async (r: Runner) => {
          const out = await googleLogin(r);
          expect(out.session, `no session (stopped at ${out.stage}, status ${out.status})`);
        },
      },
      { name: "github (configured, not listed) is refused", run: async (r: Runner) => { const s = (await get(r, "/auth/login/github")).status; expect(s === 404, NOT_ENABLED("login github", s)); } },
    ],
  },
];

let failed = 0;
const dirs: string[] = [];
for (const s of suites) {
  const dir = await envDir(s.allowlist);
  dirs.push(dir);
  const result = await runTestSuite(
    defineTestSuite({ wasmPath: "./wasm/auth-app.wasm", runnerConfig: { dotenv: { enabled: true, path: dir } }, tests: s.tests }),
  );
  console.log(`\n${s.label}`);
  for (const t of result.results) {
    console.log(`  ${t.passed ? "\x1b[32m✓\x1b[0m" : "\x1b[31m✗\x1b[0m"} ${t.name}${!t.passed && t.error ? `\n      ${t.error}` : ""}`);
  }
  console.log(`  ${result.passed}/${result.total} passed`);
  failed += result.failed;
}
stub.close();
await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true })));
process.exit(failed ? 1 : 0);
