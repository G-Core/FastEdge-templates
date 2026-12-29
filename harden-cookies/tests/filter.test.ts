/**
 * Black-box suite for the harden-cookies filter.
 *
 * Drives the compiled wasm through @gcoredev/fastedge-test as a one-app CDN resource: the
 * origin is a declared fixed response carrying the Set-Cookie header under test (a loopback
 * server when a case needs several Set-Cookie headers, which a declared response cannot hold),
 * the filter runs on onResponseHeaders, and each case reads the Set-Cookie headers the client
 * receives.
 */
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createResource } from "@gcoredev/fastedge-test/test";

const WASM = "target/wasm32-wasip1/release/harden_cookies.wasm";
const tempDirs: string[] = [];
let failed = 0;
let total = 0;

/** What the client receives as Set-Cookie when the origin sends `setCookie` and the filter has `env`. */
async function setCookiesFor(env: Record<string, string>, setCookie: string | string[]): Promise<string[]> {
  const dir = await mkdtemp(join(tmpdir(), "harden-cookies-"));
  tempDirs.push(dir);
  await writeFile(join(dir, ".env"), Object.entries(env).map(([k, v]) => `FASTEDGE_VAR_ENV_${k}=${v}`).join("\n") + "\n");
  const many = Array.isArray(setCookie);
  const server = many ? createServer((_, out) => out.writeHead(200, { "set-cookie": setCookie }).end("ok")) : undefined;
  if (server) await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const origin = server
    ? { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }
    : { builtIn: { status: 200, headers: { "set-cookie": setCookie as string }, body: "ok" } };
  const res = await createResource({
    apps: { filter: { wasm: WASM, dotenv: { enabled: true, path: dir } } },
    main: { hooks: { onResponseHeaders: "filter" }, origin },
    request: { url: "https://example.com/" },
  });
  try {
    const r = await res.request({ url: "https://example.com/" });
    if (r.finalResponse.status !== 200) throw new Error(`status ${r.finalResponse.status}`);
    const v = r.finalResponse.headers["set-cookie"] as string | string[] | undefined;
    return v === undefined ? [] : Array.isArray(v) ? v : [v];
  } finally {
    await res.cleanup();
    server?.close();
  }
}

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

function expectCookies(actual: string[], expected: string[]): void {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

const ALL = { COOKIE_NAME: "sid", SECURE: "true", HTTPONLY: "true", SAMESITE: "true" };

console.log("\nharden-cookies:");
await check("adds Secure, HttpOnly and SameSite=Strict to the named cookie", async () =>
  expectCookies(await setCookiesFor(ALL, "sid=abc; Path=/"), ["sid=abc; Path=/; SameSite=Strict; Secure; HttpOnly"]));
await check("does not duplicate Secure or HttpOnly already present (any case)", async () =>
  expectCookies(await setCookiesFor(ALL, "sid=abc; secure; HTTPONLY"), ["sid=abc; secure; HTTPONLY; SameSite=Strict"]));
await check("SameSite=None is overridden with Strict", async () =>
  expectCookies(await setCookiesFor(ALL, "sid=abc; SameSite=None; Secure; HttpOnly"), ["sid=abc; Secure; HttpOnly; SameSite=Strict"]));
await check("a cookie with another name is left untouched", async () =>
  expectCookies(await setCookiesFor(ALL, "theme=dark; Path=/"), ["theme=dark; Path=/"]));
await check("a cookie whose name only starts with the target is untouched", async () =>
  expectCookies(await setCookiesFor(ALL, "sid2=abc"), ["sid2=abc"]));
await check("COOKIE_NAME=* hardens every cookie", async () =>
  expectCookies(await setCookiesFor({ ...ALL, COOKIE_NAME: "*" }, "theme=dark"), ["theme=dark; SameSite=Strict; Secure; HttpOnly"]));
await check("only the enabled attributes are added", async () =>
  expectCookies(await setCookiesFor({ COOKIE_NAME: "sid", SECURE: "true", HTTPONLY: "false", SAMESITE: "false" }, "sid=abc"), ["sid=abc; Secure"]));
await check("a toggle other than exactly 'true' is off", async () =>
  expectCookies(await setCookiesFor({ COOKIE_NAME: "sid", SECURE: "TRUE", HTTPONLY: "1", SAMESITE: "yes" }, "sid=abc"), ["sid=abc"]));
await check("COOKIE_NAME unset: the response passes through unchanged", async () =>
  expectCookies(await setCookiesFor({ SECURE: "true" }, "sid=abc"), ["sid=abc"]));
await check("no toggle enabled: the response passes through unchanged", async () =>
  expectCookies(await setCookiesFor({ COOKIE_NAME: "sid" }, "sid=abc; Path=/"), ["sid=abc; Path=/"]));
await check("a trailing ';' leaves no stray separator", async () =>
  expectCookies(await setCookiesFor({ COOKIE_NAME: "sid", SECURE: "true" }, "sid=abc; Path=/;"), ["sid=abc; Path=/; Secure"]));
await check("an empty cookie name is never matched", async () =>
  expectCookies(await setCookiesFor({ ...ALL, COOKIE_NAME: "*" }, "=abc"), ["=abc"]));
await check("several Set-Cookie headers stay separate and in order", async () =>
  expectCookies(await setCookiesFor({ ...ALL, COOKIE_NAME: "*" }, ["a=1", "b=2; Secure"]), [
    "a=1; SameSite=Strict; Secure; HttpOnly",
    "b=2; Secure; SameSite=Strict; HttpOnly",
  ]));
await check("only the targeted cookie of several is rewritten", async () =>
  expectCookies(await setCookiesFor({ ...ALL, COOKIE_NAME: "b" }, ["a=1", "b=2"]), ["a=1", "b=2; SameSite=Strict; Secure; HttpOnly"]));

for (const dir of tempDirs) await rm(dir, { recursive: true, force: true }).catch(() => {});
console.log(`\n  ${total - failed}/${total} passed\n`);
process.exit(failed > 0 ? 1 : 0);
