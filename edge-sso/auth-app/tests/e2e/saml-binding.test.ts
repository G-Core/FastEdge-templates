// The SAML ACS must only accept a response in the browser that started the login.
// Runs the real wasm with a genuinely signed assertion for each login.
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { exportPKCS8, generateKeyPair } from "jose";
import { defineTestSuite, runTestSuite } from "@gcoredev/fastedge-test/test";
import { parseSetCookieAsString } from "../_cookies.js";
import {
  IDP_ENTITY_ID,
  SP_ENTITY_ID,
  assertionXml,
  b64,
  idpCert,
  idpKeys,
  responseXml,
  signResponse,
} from "../_saml.js";

const COOKIE = "__Host-saml_req";
const { privateKey } = await generateKeyPair("ES256", { extractable: true });
const pkcs8 = (await exportPKCS8(privateKey)).replace(/-----[A-Z ]+-----|\s+/g, "");

const dir = await mkdtemp(join(tmpdir(), "sso-saml-binding-"));
await writeFile(
  join(dir, ".env"),
  [
    "FASTEDGE_VAR_ENV_SSO_VARIANT=cookie",
    "FASTEDGE_VAR_SECRET_SESSION_SECRET=saml-binding-test-session-secret-0123456789",
    `FASTEDGE_VAR_SECRET_SESSION_SIGNING_KEY=${pkcs8}`,
    "FASTEDGE_VAR_ENV_SSO_AUDIENCE=https://app.example.com",
    "FASTEDGE_VAR_ENV_IDP_SSO_URL=https://idp.example.com/sso",
    `FASTEDGE_VAR_ENV_IDP_ENTITY_ID=${IDP_ENTITY_ID}`,
    `FASTEDGE_VAR_SECRET_IDP_CERT=${idpCert.replace(/-----[A-Z ]+-----|\s+/g, "")}`,
    `FASTEDGE_VAR_ENV_SP_ENTITY_ID=${SP_ENTITY_ID}`,
    "FASTEDGE_VAR_ENV_SP_ACS_URL=https://sp.example.com/auth/callback",
  ].join("\n") + "\n",
);

type Runner = Parameters<Parameters<typeof defineTestSuite>[0]["tests"][number]["run"]>[0];
function expect(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

/** Start a login and have "the IdP" sign an answer to it. */
async function startLogin(r: Runner) {
  const res = await r.execute({ path: "/auth/login?redirect=/foo", method: "GET", headers: {} });
  const relayState = new URL(res.headers["location"]!).searchParams.get("RelayState")!;
  const requestId = relayState.slice(0, relayState.lastIndexOf("."));
  const signed = await signResponse(responseXml(assertionXml({ inResponseTo: requestId })), idpKeys.privateKey);
  return {
    setCookie: parseSetCookieAsString(res.headers),
    requestId,
    body: new URLSearchParams({ SAMLResponse: b64(signed), RelayState: relayState }).toString(),
  };
}

async function callback(r: Runner, body: string, cookie?: string) {
  const res = await r.execute({
    path: "/auth/callback",
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...(cookie ? { cookie } : {}) },
    body,
  });
  return { location: res.headers["location"], setCookie: parseSetCookieAsString(res.headers) ?? "" };
}

async function refused(r: Runner, body: string, cookie?: string) {
  const out = await callback(r, body, cookie);
  expect(!out.setCookie.includes("__Host-sso_session="), "a session was issued");
  expect(out.location === "/auth/error", `expected /auth/error, got ${out.location}`);
}

const result = await runTestSuite(
  defineTestSuite({
    wasmPath: "./wasm/auth-app.wasm",
    runnerConfig: { dotenv: { enabled: true, path: dir } },
    tests: [
      {
        name: "login binds the request id to the browser",
        run: async (r: Runner) => {
          const { setCookie, requestId } = await startLogin(r);
          expect(
            setCookie?.includes(`${COOKIE}=${requestId}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=300`),
            `unexpected Set-Cookie: ${setCookie}`,
          );
        },
      },
      {
        name: "the browser that started the login gets a session",
        run: async (r: Runner) => {
          const { body, requestId } = await startLogin(r);
          const out = await callback(r, body, `${COOKIE}=${requestId}`);
          expect(out.setCookie.includes("__Host-sso_session="), `no session, location ${out.location}`);
          expect(out.setCookie.includes(`${COOKIE}=; `), "binding cookie not cleared");
        },
      },
      {
        name: "no binding cookie (response replayed in another browser) is refused",
        run: async (r: Runner) => refused(r, (await startLogin(r)).body),
      },
      {
        name: "another login's binding cookie is refused",
        run: async (r: Runner) => {
          const attacker = await startLogin(r);
          const victim = await startLogin(r);
          await refused(r, attacker.body, `${COOKIE}=${victim.requestId}`);
        },
      },
      {
        name: "two binding cookies are refused",
        run: async (r: Runner) => {
          const { body, requestId } = await startLogin(r);
          await refused(r, body, `${COOKIE}=${requestId}; ${COOKIE}=${requestId}`);
        },
      },
    ],
  }),
);

for (const t of result.results) {
  console.log(`  ${t.passed ? "\x1b[32m✓\x1b[0m" : "\x1b[31m✗\x1b[0m"} ${t.name}${!t.passed && t.error ? `\n      ${t.error}` : ""}`);
}
console.log(`  ${result.passed}/${result.total} passed`);
await rm(dir, { recursive: true, force: true });
process.exit(result.failed ? 1 : 0);
