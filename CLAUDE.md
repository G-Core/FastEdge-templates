# FastEdge Templates

## What This Repo Is

Build and publish pipeline for Gcore FastEdge bolt-on application templates. Each
template is a standalone project that a developer can copy out and work with
independently — no shared dependencies, no workspace coupling between templates.

The repo is public. Consumers can read what each template does or copy a specific
template to adapt it to their needs.

## Templates

| Directory         | What it is                                                                                                                                                |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `html2md/`        | Proxy-WASM filter: converts HTML origin responses to Markdown on `Accept: text/markdown`                                                                  |
| `harden-cookies/` | Proxy-WASM filter: hardens `Set-Cookie` headers with `Secure`, `HttpOnly`, `SameSite=Strict`                                                              |
| `graphql-protection/` | Proxy-WASM filter: rejects abusive GraphQL requests (depth, batch, value size, blocked fields, debug) on request body |
| `edge-sso/`       | Multi-provider SSO bolt-on (Google, GitHub, Microsoft, Facebook, SAML) — auth-app + cdn-filter, identity-delivery mode selected at runtime via `SSO_VARIANT`: gate-only, cookie, header |
| `edge-totp/`      | Edge TOTP MFA bolt-on — adds RFC 6238 two-factor auth in front of an existing login; HTTP app (otp-app) + Rust proxy-wasm enforcement filter (otp-filter) |

## Repo Structure

```
FastEdge-templates/
├── AGENTS.md              ← repo-wide agent rules (this file's sibling)
├── CLAUDE.md              ← this file
├── README.md              ← public-facing overview
├── LICENSE
├── assets/                ← shared marketing assets (deploy buttons, etc.)
├── .github/workflows/     ← CI/CD: builds and publishes all templates to Gcore portal
├── harden-cookies/        ← standalone Rust/WASM template
├── graphql-protection/    ← standalone Rust/WASM template
├── html2md/               ← standalone Rust/WASM template
├── edge-sso/              ← standalone mixed Rust+TypeScript SSO template
└── edge-totp/             ← standalone mixed Rust+TypeScript TOTP MFA template
```

## Standalone Principle

Each template directory is fully self-contained:

- Its own build toolchain config (`rust-toolchain.toml`, `.cargo/config.toml`, `package.json`, etc.). CI builds Rust in the shared FastEdge build image named in `.github/build-image` (pinned by digest); the `rust-toolchain.toml` picks the Rust version there and on your machine
- Its own lockfiles
- Its own `README.md` for public consumers
- Its own `registry.json` for the Gcore portal
- Its own `CLAUDE.md` and `AGENTS.md` for developers and AI agents
- Its own `context/` folder with architecture and design docs
- Its own `LICENSE`

**Do not** add cross-template dependencies or shared root-level build config.

## Working in This Repo

**Determine scope first:**

| Task                        | Where to work     | What to read first                                     |
| --------------------------- | ----------------- | ------------------------------------------------------ |
| CI/CD pipeline, root docs   | Repo root         | This file                                              |
| Working on `html2md`        | `html2md/`        | `html2md/README.md`                                    |
| Working on `harden-cookies` | `harden-cookies/` | `harden-cookies/README.md`                             |
| Working on `graphql-protection` | `graphql-protection/` | `graphql-protection/README.md` |
| Working on `edge-sso`       | `edge-sso/`       | `edge-sso/CLAUDE.md`, then `edge-sso/context/INDEX.md` |

When working inside a template, treat it as a standalone project. The root context
does not apply to template internals.

## Security review

Any change to a filter, auth app, or request/response handling must be checked
against `SECURITY-REVIEW.md` (repo root) before it is proposed or merged — these
are published products on customer edge traffic. It leads with the path-gating /
auth-bypass invariant and ends with the cross-template rule: a guard in one
template does not protect the others, so port it.

## CI/CD

`.github/workflows/` at the repo root builds and publishes all templates to the
Gcore portal on `workflow_dispatch`. Each template's build steps are independent
within the single workflow.
