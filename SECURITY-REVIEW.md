---
doc_type: policy
audience: bot+human
lang: en
tags: ["security", "review", "pre-merge", "filters", "auth"]
last_modified: 2026-12-14T00:00:00Z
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
- token, cookie, header, redirect, or request-body logic.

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

## 7. Error handling / information disclosure

- Error responses reflect no caller input; the real reason is logged server-side
  only. **Canonical:** generic `/auth/error` in `edge-sso`.
- **Accepted exception:** `graphql-protection` returns a small set of *static*
  `X-Reject-Reason` headers (`"GraphQL request blocked"`, `"Request body size
  exceeds limit"`, `"Invalid GraphQL request"`). These echo no caller input and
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
