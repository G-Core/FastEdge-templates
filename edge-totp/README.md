# totp-app — Edge TOTP MFA for FastEdge

Adds a **TOTP (RFC 6238) two-factor step** in front of a website's existing login,
deployed at the edge on Gcore FastEdge. The site keeps its own password login;
this app hosts the 6-digit challenge, verifies the code (with replay and
brute-force protection), and hands back a signed assertion the origin trusts — so a
customer gets a second factor without building TOTP themselves.

## Attach the filter to both stages

Attach the CDN filter to **on request headers** and **on response headers**. The
second marks protected responses `private, no-store`. Without it the CDN can
cache one user's page and serve it to another.

**Upgrading an existing resource: purge the CDN cache for the protected paths.** Pages
cached before the upgrade are still served, because a cache hit skips the response stage.

Also turn CDN caching **off** for the protected paths if either:

- your CDN rule forces a cache time: it ignores `no-store`;
- the CDN origin is a FastEdge app: we saw the response stage not run there.

## Components

| Component | Language | Role |
| --- | --- | --- |
| `otp-app/` | TypeScript + Hono (WASM) | HTTP app: challenge, verify, enroll, self-service activate, logout, JWKS, health. Signs the `__Host-mfa_session` cookie (HS256) and the optional ES256 proof. |
| `otp-filter/` | Rust (proxy-wasm) | CDN enforcement filter: verifies `__Host-mfa_session` on protected paths, **default-deny** and **fail-closed**. |

**Two enforcement profiles:** **A** (default) — the filter enforces, zero origin
code; **B** (opt-in) — the origin verifies a one-time ES256 proof via JWKS and mints
its own session.

## Build & test

From the repo root:

```bash
pnpm install
pnpm build        # build both wasm binaries into ./wasm
pnpm test         # run TS unit tests + Rust filter tests
```

Per-component scripts: `pnpm build:app` / `pnpm test:app` (otp-app),
`pnpm build:filter` / `pnpm test:filter` (otp-filter).

## Configure

Copy `otp-app/.env.example` and `otp-filter/.env.example` to `.env` and fill in real
values (`.env` is git-ignored). The full env/secret reference is in
[`context/architecture/storage-and-secrets.md`](context/architecture/storage-and-secrets.md).
For Profile B, generate the ES256 keypair with `node otp-app/scripts/gen-ec-keypair.mjs`.

`HANDOFF_KEY`, `MFA_SESSION_KEY` and `ENROLL_API_KEY` must each be at least 32 bytes,
different from one another, and not the `.env.example` placeholder. Otherwise the app
answers 500 and the filter refuses every session. Generate each with
`openssl rand -base64 32`.

## Deploy

Upload the compiled binaries to the Gcore portal under **FastEdge → Templates**:

- `wasm/totp-app.wasm` — as an **HTTP App** template
- `wasm/totp-filter.wasm` — as a **Proxy-WASM** template

Set the environment variables and secrets from your `.env` files on each template.

**CDN wiring:** attach `otp-app` as a CDN origin on the `{AUTH_PREFIX}/*` path rule
of the customer's CDN resource; attach `otp-filter` as the CDN proxy app in front
of the protected paths (bypassing `{AUTH_PREFIX}` + `/health`). The app and the
origin share the CDN host so `__Host-mfa_session` is first-party host-only.

## ⚠️ Security — read before deploying

This is an authentication gate; misconfiguration can make it bypassable. At minimum:

- **Lock the origin to edge-only traffic.** Any edge gate is meaningless if the
  origin is directly reachable — an attacker just skips the CDN. Restrict the origin
  to Gcore CDN ingress (IP allowlist / origin auth / tunnel).
- **Set `MFA_AUDIENCE`** on both apps when the filter is deployed. The filter
  **fail-closes** (refuses every session) if it is unset.
- **`GCORE_API_TOKEN` has write access to every seed in the store.** Reads via the KV
  REST API never return a seed in the clear — only this app's own `fastedge::kv`
  binding can, at verify time. But the token can overwrite any user's seed via the same
  write endpoint. Use a single-tenant, per-customer isolated KV store and scope
  `GCORE_API_TOKEN` to that one store.
- **The edge `__Host-mfa_session` is short-lived (8h, non-sliding) and not cross-PoP
  revocable.** Understand the accepted residual risks before relying on it.
- **CDN logs include user identity.** The filter logs the session subject (`sub`)
  and request path on each authorized request. If `sub` contains PII, review your
  CDN log retention policy.

Full trust model, protections, and the residual risks knowingly accepted are in
[`context/security/threat-model.md`](context/security/threat-model.md), and the
customer-side wiring is in [`context/integration.md`](context/integration.md).

## Documentation

Start at [`context/INDEX.md`](context/INDEX.md).
