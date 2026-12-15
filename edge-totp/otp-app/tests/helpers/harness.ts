// Runs the real otp-app handler under node:test with mocked `fastedge::` bindings.
// Import this first in a test file; it registers the resolve hook and loads the app.
import { register } from "node:module";
import { SignJWT } from "jose";

register("./fastedge-hooks.mjs", import.meta.url);

export const HANDOFF = "test-handoff-secret-32-bytes-long!";
export const SESSION = "test-session-secret-32-bytes-long!!";
export const fe = ((globalThis as any).__fe ??= { env: {}, secrets: {}, kv: new Map(), cache: new Map() });
export const writes: any[] = [];

let handler: (e: any) => void;

export async function loadApp(): Promise<void> {
  Object.assign(fe.env, { KV_STORE_ID: "s", GCORE_API_URL: "http://kv.test.invalid" });
  Object.assign(fe.secrets, { HANDOFF_KEY: HANDOFF, MFA_SESSION_KEY: SESSION, GCORE_API_TOKEN: "t" });
  (globalThis as any).addEventListener = (_: string, h: any) => (handler = h);
  // KV REST write -> same map the mocked KvStore reads
  globalThis.fetch = (async (_url: string, init: any) => {
    for (const e of JSON.parse(init.body)) {
      writes.push(e);
      fe.kv.set(e.key, e.payload.value);
    }
    return new Response("{}", { status: 200 });
  }) as any;
  await import("../../src/index.js");
}

export function reset(): void {
  fe.kv.clear();
  fe.cache.clear();
  writes.length = 0;
}

export async function call(req: Request): Promise<Response> {
  let res!: Promise<Response>;
  handler({ request: req, respondWith: (p: Promise<Response>) => (res = p) });
  return res;
}

export const ticket = (sub = "u1", next = "/done") =>
  new SignJWT({ sub, next })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime("90s")
    .sign(new TextEncoder().encode(HANDOFF));

export const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  call(
    new Request(`https://x/auth/totp${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    }),
  );
