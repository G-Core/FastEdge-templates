---
doc_type: policy
audience: bot+human
lang: en
tags: ["security", "review", "pre-merge", "filters", "auth"]
last_modified: 2026-12-22T00:00:00Z
copyright: "© 2026 gcore.com"
---

# SECURITY REVIEW CHECKLIST

TL;DR: Every template here is built and published as a product and runs on
customer edge traffic. A defect merged here ships to customers. This is the
pre-merge security gate for any PR that touches template source.

## When this applies

Run this checklist on any PR that changes:

- a proxy-wasm filter (`*/src/lib.rs` under a `*-filter/` or `cdn-filter/` dir),
- an auth app or any request/response handling,
- token, cookie, header, redirect, or request-body logic,
- a CI workflow, composite action or lock file (`.github/**`, item 15).

**Agents:** when you add or modify any of the above, check the diff against every
applicable item below before proposing it. Then do the cross-template check (see
end). **Reviewers:** the PR is not approvable until each applicable item is
answered. **CI:** the security-review job runs this as advisory (see
`.github/workflows/`), it does not replace human review.

Each item also lists the canonical implementation already in the tree — reuse it,
do not reinvent it.

---

## 1. Path gating — auth bypass (filters)

**Invariant:** any filter that **exempts** a path from an auth/security check
(prefix match, allowlist, health check) MUST first reject paths that the CDN or
origin could normalize into a *different* resource. Fail closed — fall through to
the check — never fail open (`Action::Continue`).

- **Exempt only plain, unencoded ASCII paths.** Reject before exempting: any
  non-ASCII byte, any control/NUL byte, any `%` (all percent-encoding), `..`,
  `//`, and `\`. A finite blocklist of specific encodings (`%2e`, `%2f`, …) is
  not enough — it misses overlong UTF-8 (`%c0%ae`), unicode dot/slash, `%00`, and
  multi-encoding. Because the guard fails closed, the character-class predicate is
  enough and needs no path parser.
- **DEL (0x7f) is a control byte** and is rejected with the rest (`b < 0x20 || b == 0x7f`).
- **Not only exemptions.** The same holds where a path decides whether a request is
  *inspected* (a body or query filter that only looks at its own endpoint): a path
  variant the origin resolves to the endpoint but the filter does not must still be
  inspected. Compare the path per segment *and* cut at its first NUL/control
  character (an origin that truncates the whole path there), and prefer the match
  that inspects. Over-inspection costs a check; under-inspection is a bypass.
- **Why:** `request.path` reaching the filter is the raw, undecoded path
  (confirmed live). The CDN or origin may resolve `/auth/%2e%2e%2fadmin` into
  `/admin`, so a raw prefix match waves an unauthenticated request past the gate.
- **Canonical impl:** `has_suspicious_sequence()` in `edge-totp/otp-filter` and
  `edge-sso/cdn-filter`.
- **Check:** does every path exemption call the traversal guard first? Is there a
  test firing the encoded/traversal corpus and asserting the gated outcome?

## 2. Token / signature verification

- The verifier pins the algorithm; the token never selects it (no `alg: none`,
  no HS/ES confusion). **Canonical:** `expected_alg()` in `edge-sso/cdn-filter`.
- Header-supplied key references are not trusted: ignore or allowlist `kid`, and
  never fetch `jku` / `x5u` (SSRF + key-substitution). Keys come from configured
  secrets / a pinned JWKS, not from the token.
- Signature is verified before any claim is trusted.
- `exp`, a numeric `iat` and a non-empty `sub` are **required**, not optional
  ("honoured when present" lets a token without them through); `nbf` is honoured
  when present; `aud` / `iss` are checked when configured. The auth app that
  issues the token must always set what the filter requires.
- **Key strength.** A signing secret is at least 32 bytes, is refused when it is a
  placeholder (`change-me…`), and differs from every other secret in the same app
  (a ticket key, a session key and an API key are never the same value). Both
  sides refuse a weak key (the app returns 500, the filter refuses every session);
  a weak key is never accepted with a warning.
- **Purpose separation.** A token carries what it is for (a `typ`/purpose claim or a
  distinct audience) and each verifier checks it, so a one-time ticket, a pending-MFA
  token and a session are never interchangeable. Distinct keys (above) are the second
  line, not a substitute.
- **Federated identity.** The identity is the IdP's stable subject (`sub`, plus the
  tenant for a multi-tenant IdP), never an email address. An email is used only when
  the provider's verified flag is present (`email_verified`, `xms_edov`). `state`, the
  OIDC nonce and the PKCE verifier are bound to the browser that started the flow
  (a cookie), checked on the callback and used once; the ID token's `iss`, `aud` and
  nonce are verified. A callback that accepts a `state` it did not issue to this
  browser is a login CSRF. **Canonical:** `verifiedEmail()` in
  `edge-sso/auth-app/federation/providers/common.ts`.
- Secret/token comparisons are constant-time (no early-exit `==` on MACs/codes).
  **Canonical:** `safeEqual` in `edge-totp/otp-app`.

## 3. Injected / trusted headers

- Any header the origin trusts (e.g. `x-sso-*`) is cleared or overwritten from
  the verified value, never passed through from the client. A spoofed client copy
  must not survive the filter. **Canonical:** `put_user_header()` in
  `edge-sso/cdn-filter`.
- Values written into headers or a response status line are free of CR/LF and
  other control characters (header injection / response splitting) — never
  interpolate raw request input into a header value. The correct filter strips
  all C0/C1 control chars (via `char::is_control`, which also covers CR, LF, NUL,
  DEL and NEL/U+0085) plus the Unicode line/paragraph separators U+2028/U+2029.
  Do NOT restrict to printable ASCII: non-ASCII bytes cannot contain the `0x0A`/
  `0x0D` that split an HTTP/1.1 header, and an ASCII-only filter would corrupt
  legitimate international names/emails in identity headers. **Canonical:**
  `sanitize_header_value()` in `edge-sso/cdn-filter`.

## 4. Redirects

- `?redirect=` / return-URL targets are validated against an allowlist;
  relative-only by default. Reject protocol-relative (`//host`, `/\host`),
  off-origin absolutes, and IDN/punycode look-alikes. **Canonical:** open-redirect
  handling in `edge-sso` (`SSO_ALLOWED_ORIGINS`).

## 4a. Outbound fetch (SSRF)

- `fetch()` targets (IdP endpoints, JWKS, metadata URLs) come from configuration,
  not from request input or token contents. A URL derived from the request is
  allowlisted by host before it is fetched.

## 5. Cookies

- Session cookies carry `HttpOnly; Secure; SameSite`; prefer a `__Host-` name
  prefix for host-scoped session cookies.
- gate-only and header variants strip the session cookie before proxying so the
  origin never sees the raw token.
- A cookie that carries a pending secret or a one-time value is scoped to the
  narrowest `Path` that needs it, cleared as soon as it is used (on every path it
  could have been set on, including a legacy broader one), and stripped by the
  filter from any request that goes on to the origin.

## 6. Request-body abuse (filters that parse bodies)

- Enforce limits: depth, value size, batch/array count, blocked fields.
  **Canonical:** `graphql-protection`.
- Inspect every route to the same handler: the URL query for **every** method (a
  HEAD, or a POST with `X-HTTP-Method-Override`, can be run as a GET by the
  origin) and a body for **every** method (a GET with a body). A size limit
  applies to what it names: a body limit does not cap an unrelated URL.
- Compressed, re-encoded, chunked or unusual-`Content-Type` bodies are item 12.

## 7. Error handling / information disclosure

- Error responses reflect no caller input; the real reason is logged server-side
  only. **Canonical:** generic `/auth/error` in `edge-sso`.
- **Accepted exception:** `graphql-protection` returns a small set of *static*
  `X-Reject-Reason` headers (`"GraphQL request blocked"`, `"Request body size
  exceeds limit"`, `"Invalid GraphQL request"`, `"Server misconfigured"`). These echo no caller input and
  deliberately tell a client which protection rule fired (developer feedback is a
  product feature here); the low-value disclosure of *which* check tripped is
  accepted. Do not flag these as a finding.

## 8. Secrets / configuration

- Secrets come via `getSecret` / `secretRefs`, never from env *values*, logs, or
  committed files.
- Fail closed on a missing or invalid required setting (e.g. `SSO_VARIANT`).
- **Unset is not invalid.** A blank optional setting reaches the app as an empty
  string and means "unset". A value that is *set but unparseable* (`MAX_DEPTH=abc`,
  `-1`, `10kb`, not valid UTF-8) must not behave as "no limit": refuse the
  affected requests (500) until it is fixed. `parse().ok()` that turns a bad value
  into `None` is the pattern to look for.

## 9. Settings must do what they say

A setting, its registry description, its `.env.example` comment and the design
docs must all describe one behaviour, and the code must enforce *that* behaviour
on every path it is supposed to govern.

- For each setting that **enables, disables, allows or limits** something, list
  every route or hook it should govern and check each one honours it. A setting
  documented as an allowlist or "enabled" set is enforced at the route/handler, not
  only where the UI is rendered: a hidden button with a live callback is a bypass
  (`SSO_PROVIDERS` was filtered on the login page while every provider's login and
  callback stayed reachable).
- Compare the wording in `registry.json`, `.env.example`, the README and
  `context/` with what the code does. "Show", "hide", "enable", "allow" and
  "allowlist" are different promises; a mismatch is a finding even when the code
  is internally consistent.
- Check the behaviour for: unset, blank, invalid (item 8), and a weak value
  (item 2). Each must be a deliberate, tested outcome.

## 10. State-changing browser endpoints

Applies to any handler that sets a session cookie, consumes a one-time value or
changes stored state from a form or fetch POST.

- **Cross-site requests.** Refuse a browser request whose `Sec-Fetch-Site` is not
  `same-origin` (`cross-site` and `same-site` — a sibling subdomain is same-site).
  A request with no such header is not a browser and is allowed. Without this, a
  page on another site can submit the form with the attacker's own ticket and sign
  the victim's browser in as the attacker (login CSRF).
  **Two exceptions.** An OAuth/OIDC callback is a navigation from the provider's
  site, so this check would break logins: check instead that the `state` matches a
  single `__Host-` cookie set when this browser started the login. The other is the
  SAML assertion consumer service (ACS) POST,
  where the identity provider posts the user's browser to the endpoint, so a
  `Sec-Fetch-Site` check there would break every login. Do not report its absence on
  the ACS and do not recommend it. Every other state-changing handler, including `/verify` and `/activate`, stays subject to the check. On the ACS, check
  the binding to the browser instead: a cookie set when this browser started the login
  holds the request id (host-only, `__Host-` prefix where the platform allows it, and a
  second cookie of the same name is refused, so a sibling subdomain cannot supply it),
  the endpoint requires it, and the response's `InResponseTo`
  and the request id inside the relay state must each equal it. A missing cookie or a
  mismatch is refused, not skipped.
  This assumes SP-initiated, HTTP-POST SAML, which is what the templates use. An ACS that
  also accepts an IdP-initiated (unsolicited) response or another binding has no login
  start to bind to: report that as a finding for the owners to decide, not as a missing
  check.
- **One-time values** (tickets, codes, enrolment cookies) are consumed *before*
  the action they authorise, with an atomic operation where the platform has one
  (`incr`), and are never accepted twice. Where the platform has no atomic or
  conditional write (read-then-write on KV), state the residual race in the
  threat model instead of presenting the check as a guarantee.
- **Guard against stale authority.** A long-lived cookie that can overwrite stored
  secret material (an enrolment cookie that replaces a seed) is re-checked against
  the current stored state immediately before the write.
- **Pages that carry credentials, tickets or pending secrets** send
  `Cache-Control: no-store` and `Content-Security-Policy: frame-ancestors 'none'`
  (with `X-Frame-Options: DENY`).
- **Error text.** Upstream error messages (a KV or API failure) are logged, not
  returned to the caller (item 7).

## 11. Responses: caching, framing, CORS, output encoding

These templates sit on a shared CDN cache and render pages in a browser. Check every
response a handler or filter produces.

- **Caching.** A response that carries a credential, a `Set-Cookie`, an identity header
  or any per-user content is `Cache-Control: no-store` (or `private`), so a shared
  cache cannot serve one visitor's response to another. A response that varies on a
  request header names it in `Vary`. A filter that adds an identity header to the
  request must not let the origin's response be cached as if it were public.
- **Framing and sniffing.** HTML pages send `Content-Security-Policy: frame-ancestors
  'none'` with `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and the right
  `Content-Type`. This applies to every page, not only the credential pages of item 10:
  a provider picker or login page can be framed for clickjacking.
- **CORS.** Never `Access-Control-Allow-Origin: *`, or a reflected `Origin`, together
  with credentials; a cross-origin allowlist is explicit.
- **Output encoding.** Every value interpolated into HTML text, an attribute, a script,
  a URL, a header or Markdown is encoded for that context. Refuse `javascript:`,
  `data:` and `vbscript:` in a link built from input. Auto-escaping templates do not
  cover `dangerouslySetInnerHTML`, `href={input}`, inline `<script>` or `style`.

## 12. Same input, two readers

A filter inspects a request that the origin then reads again. Where the two parse it
differently, the filter's decision does not describe what the origin does.

- **Duplicates.** A repeated header (`Cookie`, `Host`, `Content-Length`,
  `Authorization`), query parameter, JSON key or cookie name: parsers differ on first
  versus last. The filter inspects every occurrence or refuses the request.
- **Same-name cookies.** A cookie name is matched exactly. A second cookie of the same
  name (set by a sibling subdomain) must not shadow the verified one.
- **Encodings and content types.** A body the filter cannot parse (`Content-Encoding:
  gzip`, an unexpected charset) is refused, never skipped. Every `Content-Type` the
  origin will parse as the same payload (`application/graphql`, form-encoded,
  `text/plain` carrying JSON) is inspected like the main one, or refused before it
  reaches the origin (refusing is fail-closed and is not a finding).
- **Framing.** Chunked or streamed bodies, a body larger than the buffer, a request
  where `end_of_stream` is never seen, a body on a method that normally has none. A
  hook that cannot see the whole body fails closed. The only other acceptable outcome
  is a hard limit that the origin enforces itself, no larger than what the filter
  inspects and applied before the origin parses the body, stated in the template's
  security notes, so that content past the filter's limit is never parsed. A body forwarded
  with part of it uninspected, a limit that is merely mentioned, or a body skipped
  without saying so, is a finding.

## 13. Fail closed on error

- Every error path of a gate denies. Look for `Action::Continue` / `next()` inside a
  `catch`, `Err(_) =>`, `.ok()?`, `unwrap_or(default)` and a default that turns a check
  off. A security boolean that cannot be parsed takes the safe value (a `parseBool`
  that falls back to `true` is the pattern to look for).
- A failed dependency (KV unavailable, JWKS fetch failed, JSON parse error, secret
  missing, clock unreadable) denies or returns a 5xx; it never lets the request
  through.
- No panic or trap on attacker input: `unwrap`, `expect`, indexing, slicing a string at
  a byte offset, arithmetic overflow, `as` casts of lengths and timestamps. A trap in a
  filter hook must not leave the request unprotected; say what the edge does if known.
- A check that exists in only one hook (request headers) is repeated, or its absence
  justified, in the others (body, response).

## 14. Brute force, replay and enumeration

For any endpoint that checks a secret an attacker can guess by trial (OTP, backup code,
ticket, password).

- An attempt limit keyed on the account or ticket, not only the client address,
  counted *before* the secret is verified, with an atomic increment where the platform
  has one (item 10). The counter's key space is bounded (TTL, or a key derived from a
  validated identity) so an attacker cannot grow storage without limit.
- A code accepted once is not accepted again inside its validity window (the TOTP step
  is recorded; a backup code is consumed). The accepted drift (`±N` steps) is bounded
  and documented.
- Unknown account, wrong code and locked account are indistinguishable in response and
  timing, except where the product deliberately says otherwise; if lockout lets anyone
  lock a victim out, say so in the threat model.

## 15. Workflows and supply chain

Applies to `.github/**`. Lock-file policy is checked here as install flags and as
files that are committed, not by reading lock-file diffs. `workflow-lint.yml` checks
the classes marked *(linted)* on every change to `.github/**`; the rest need a
reader.

- **C1 PR code on trusted runners or near secrets** *(linted)*. This repository is
  public: no job runs on a self-hosted runner. `pull_request_target` or `workflow_run`
  that checks out PR code while secrets are available is a finding.
- **C2 Secrets handed to movable code** *(linted)*. Every action outside this repository
  is pinned to a full commit SHA (Dependabot keeps the pins current), above all one that
  receives a secret or a write token.
- **C3 Floating tools where secrets or publishing are** *(partly linted)*. A job that holds
  a secret or publishes installs only exact versions: no `curl | sh`, no `dlx` or `@latest`,
  no unpinned image or toolchain (the build image is pinned by digest in
  `.github/build-image`). Lock files are committed and installs are frozen
  (`pnpm --frozen-lockfile`, `cargo --locked`).
- **C4 Untrusted text in scripts** *(linted)*. PR titles, bodies, branch names, comment
  text and workflow inputs are never interpolated into a `run:` script with `${{ }}`;
  pass them through `env:`.
- **C5 Poisoned caches** *(partly linted)*. A job that publishes does not restore a cache
  that a pull-request job can write.
- **C6 Secrets in the repository.** No credential in committed files or history. Each
  secret lives in the GitHub environment of the one job that uses it, the environment
  allows only the branches that job runs on, and a secret no workflow reads is deleted.
- **C7 Over-broad tokens** *(partly linted)*. `permissions:` are the least each workflow
  or job needs, with read-only as the default; checkouts that do not push set
  `persist-credentials: false`. A step that runs an agent or PR-authored code does not
  also hold a write token (the split in `security-audit.yml` is the pattern). No workflow
  names a retired secret store.
- **C8 Runner and repository settings** *(not lintable)*. Self-hosted runner groups must
  not accept public repositories, and release jobs must not run on reused runners with
  leftover tools or images. Checked in the organisation settings, not in this tree.

Also: an agent that reads PR content is read-only, treats that content as data, and its
output is redacted before it is posted. Production publishing runs only on pushes to the
default branch for its template's paths; manual runs may deploy other branches to preprod.
Builds hold no keys, and each deploy holds only its own environment's key.

---

## Cross-template rule (read this one)

These templates deliberately **share no code**. A security primitive implemented
in one template therefore does **not** protect the others. When you fix or harden
a security-relevant pattern in any template, check every other template with the
same attack surface and port the guard.

This checklist exists because a path-gating guard present in `edge-totp` — with an
inline comment describing the exact attack — never reached `edge-sso`, which
shipped the bypass. An invariant that lives only as a comment in a sibling file
does not transfer. Write it here, and add an executable test for it.

## Adding a new template

Add its attack surface to this checklist and add the relevant adversarial test
corpus (traversal paths, malformed tokens, spoofed headers, etc.) to its test
suite, so a regression fails CI rather than relying on this document being read.

Every template has a `test-<template>.yml` workflow that runs **all** of its
suites: unit tests, the Rust filter's native `cargo test`, the black-box tests
against the built wasm, and — where a filter sits in front of an HTTP app — the
full-flow suite that runs both builds as one CDN resource. A suite that is not
run in CI does not protect anything.
