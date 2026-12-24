# Threat Model & Residual Risks

What `totp-app` defends against, how, and the risks it knowingly accepts because the
FastEdge platform can't do better. Read before touching the verify or enforcement
path.

## Trust model

- **Single-tenant**: one totp-app deployment = one customer. No multi-tenancy.
- Three actors: **Browser**, **Origin** (customer login — source of truth for *who*
  the user is), **Edge** (this app + its Rust enforcement filter — verifies the
  second factor).
- Realistic attacker for TOTP: **already holds the password** (phish / credential
  stuffing) and is trying to defeat the 6-digit factor. So they *can* drive the
  login flow and reach `/verify`.

## Protections in place

**Token & crypto integrity**
- Algorithms are **pinned**: `__Host-mfa_session` and the handoff ticket verify HS256 only;
  the Profile-B proof is ES256. The Rust filter rejects any non-HS256 token before
  touching the signature, so `none`/alg-switch is not reachable.
- Signature checks are constant-time (`verify_slice` in the filter, jose in the app).
  TOTP code comparison and the enroll API-key comparison use a constant-time helper.
- The Profile-B proof is **ES256/JWKS**: the origin holds only the public key and
  cannot forge proofs. Only `HANDOFF_KEY` is symmetric-shared with the origin (it is
  the legitimate ticket minter). `__Host-mfa_session` (HS256) stays edge-internal.

**Session / ticket handling**
- Handoff ticket **requires `exp`** and is rejected past an absolute max age; a ticket
  carrying a `seed` claim is rejected (prevents enroll-cookie/handoff confusion).
- The enroll cookie is **purpose-bound** (`purpose: "totp-enroll"`), so it can't be
  replayed through the handoff path even though it shares `HANDOFF_KEY`.
- The handoff ticket is **single-use**: after a valid code, `/verify` claims the
  ticket with an atomic `Cache.incr` on a fingerprint of the *decoded* signature bytes
  (so `=` padding or other spellings of one signature map to the same key) and issues a
  session only to the request that wins the claim; a re-presented ticket is refused.
  The claim is POP-local best-effort — see R1. `GET /activate` shows the enrolment page
  and does not consume the ticket; only `/verify` does. A ticket consumed before this
  claim scheme was deployed is remembered under the old key, so one consumed just before an
  upgrade can be accepted once more until its 10-minute maximum age runs out.
- `iss`/`aud` are bound on `__Host-mfa_session` and the proof. The proof carries a unique
  `jti` and a short TTL and is delivered as a cookie — **never in a URL**. The app does
  not record redeemed proofs: single-use of the proof is the **origin's** job (keep the
  `jti` until `exp`).
- Signing keys (`HANDOFF_KEY`, `MFA_SESSION_KEY`, `ENROLL_API_KEY`) must be at least 32
  bytes and distinct from one another; the app refuses to serve and the filter refuses
  every session otherwise. A shared key would let one token type stand in for another.
- `__Host-mfa_session` is a host-only HttpOnly/Secure/SameSite=Lax cookie, 8h absolute.

**Verify path**
- **Same-name cookies.** A security cookie that appears twice is refused, never
  first-match: a sibling subdomain can add one and choose the order. The default
  session and flow cookie names carry `__Host-`, so it cannot plant one either;
  a custom cookie name without that prefix gives this up.
- **CDN cache.** `otp-filter`'s response hook sends `Cache-Control: private,
  no-store` on everything behind the gate. It must be attached on response headers.
- **Replay guard** marks the consumed time-step atomically in `Cache` (incr-based, no
  TOCTOU window) so a code can't be reused within its validity window.
- **Brute-force guard** counts failures per user in `Cache`, locks over `MAX_ATTEMPTS`,
  and clears on a successful verify. (POP-local — see R2.)
- The seed is fetched from KV at verify time and **never exposed to the browser** (the
  runtime has no `crypto.subtle.encrypt`).

**Enforcement filter (`otp-filter`)**
- **Default-deny**: bypasses only `{AUTH_PREFIX}` paths and `/health`; everything else
  requires a valid `__Host-mfa_session`. Does not enumerate "protected" paths.
- **Fail-closed** on missing key / bad signature / expired token, and on an unset
  `MFA_AUDIENCE` (it refuses every session rather than trust a token it can't scope).
- **Traversal-safe bypass**: refuses to bypass paths containing `..`, `//`, `\`,
  control bytes (including DEL), or percent-encoded dots/slashes, so a path the origin would normalise (e.g.
  `{AUTH_PREFIX}/../admin`) cannot slip past the gate.
- A session must carry `exp`, a numeric `iat`, a non-empty `sub` and `amr` containing
  `otp`, as well as a valid signature and the expected `aud`/`iss`; the filter strips
  `__Host-mfa_session` and the pending-enrolment `totp_enroll` cookie before the request
  reaches the origin. Honours `nbf` when present; the unauthenticated redirect target is a **relative**
  path only (no attacker-controlled Host folded into `redirect=`).

**Hosted UI**
- All reflected values (branding, error codes) are HTML-escaped; a `<meta
  name="referrer" content="no-referrer">` and no third-party resources on the
  challenge/enroll pages limit ticket leakage. That does not stop framing: every
  response carries `Cache-Control: no-store`, `Content-Security-Policy:
  frame-ancestors 'none'` and `X-Frame-Options: DENY`, so the pages cannot be embedded
  by another site (and cannot be cached by a shared cache).
- The pending-enrolment `totp_enroll` cookie (it holds an unconfirmed seed) is scoped to
  `Path={AUTH_PREFIX}`, cleared on `/activate` success and on `/logout`, and stripped by
  the filter from any request that goes on to the origin.
- `POST /verify` and `POST /activate` refuse (403) a browser request marked
  `Sec-Fetch-Site: cross-site` or `same-site`, so a page on another site or a sibling
  subdomain cannot submit the form and sign the victim's browser in as the attacker (login
  CSRF). A client that sends no `Sec-Fetch-Site` (curl, a server) is not a browser and is
  allowed. There is no `Origin` fallback and no per-browser nonce: every current browser
  sends `Sec-Fetch-Site`, and an `Origin` comparison would break behind a CDN that
  rewrites `Host`.

## Residual risks we accept (platform-constrained)

`Cache` is POP-local with no cross-PoP view; KV is read-only from the app and
eventually consistent with no atomic counters. These cannot be fully closed on
FastEdge:

- **R1 — Cross-PoP single-use.** A captured proof or `__Host-mfa_session` can be replayed at
  a *different* PoP within its TTL; there is no global denylist. **Bound:** short TTLs,
  `aud`/`iss`/`jti` binding.
- **R2 — Cross-PoP brute force.** A distributed attacker who already holds the password
  can spread code guesses across PoPs to evade the per-PoP `Cache` cap. **Bound:**
  a short single-use ticket and a per-user failure counter (per PoP, 5-minute window;
  a fresh ticket does not reset it), delegating the global limit to the **origin's login rate-limiting**. Optional 7–8 digit codes
  multiply the keyspace 10–100×.
- **R3 — KV revocation lag.** A rotated/deprovisioned seed may still verify briefly at
  some PoPs (eventual consistency). Relevant to offboarding; accepted.
- **R4 — `GCORE_API_TOKEN` write access to the seed store.** Seeds are written with
  `encoding: "masked"`, which is output suppression on the Gcore KV REST API, not
  encryption: a GET against that API — with `GCORE_API_TOKEN` or any other caller —
  always returns a SHA-256 checksum, never the seed, so KV data-browsing, logs, and
  backups never expose a seed either. Plaintext seeds are only ever reachable from
  inside the running app itself, via the `fastedge::kv` binding at verify time
  (`readSeed` in `otp-app/src/seed/kv.ts`) — a separate code path the REST API cannot
  reach. The actual trust boundary is **write** access: `GCORE_API_TOKEN` can overwrite
  any user's seed via the same `PUT .../data` endpoint, and an attacker who does so can
  mint valid codes for that user afterward. **You must still:** use a single-tenant,
  per-customer isolated KV store; scope `GCORE_API_TOKEN` to that one store; restrict
  and rotate KV access accordingly.
- **R5 — Enrollment & recovery trust (delegated to the origin).** First enrollment and
  account recovery are only as strong as the password until a second factor is bound
  (trust-on-first-use). totp-app deliberately does **not** perform identity proofing —
  that is the origin's job. Self-service `/activate` is **on by default** for easy
  deployment and inherits the password's trust level: an attacker who already holds the
  password for a not-yet-enrolled account can bind their own authenticator. **Bound:**
  for sensitive accounts, enroll proactively via `POST {AUTH_PREFIX}/enroll` (so there is
  no unenrolled-but-password-valid window), or set `ALLOW_SELF_ENROLLMENT=false` to
  disable `/activate` entirely. **Recovery:** a lost authenticator is re-provisioned by
  calling `POST {AUTH_PREFIX}/enroll` with `force:true` behind the origin's own
  identity-proofing flow (helpdesk, email re-verification, etc.). No backup codes are
  issued — recovery is the origin's responsibility.
  `POST /activate` re-checks enrollment before writing, so a `totp_enroll` cookie issued
  while the account was unenrolled cannot replace a seed that exists by the time it is
  submitted. **Residual:** the check is read-then-write (the KV REST write has no
  compare-and-set, reads are eventually consistent per R3), so two first
  enrollments for one user can race, and a stale PoP or a cookie issued earlier is enough
  to widen the window; both require the first factor.
