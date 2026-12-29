import { SignJWT, jwtVerify } from "jose";

function encodeUtf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export async function importEs256PrivateKey(pem: string): Promise<CryptoKey> {
  const b64 = pem
    .replace(/-----BEGIN PRIVATE KEY-----/, "")
    .replace(/-----END PRIVATE KEY-----/, "")
    .replace(/\s+/g, "");
  const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey(
    "pkcs8",
    der,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
}

// --- Handoff ticket (HS256, signed by origin, verified by edge) ---

export interface HandoffClaims {
  sub: string;
  next: string;
}

export async function verifyHandoffTicket(
  token: string,
  secret: string,
  opts: { iss?: string; aud?: string } = {},
): Promise<HandoffClaims | null> {
  try {
    const { payload } = await jwtVerify(token, encodeUtf8(secret), {
      algorithms: ["HS256"],
      // A handoff ticket MUST carry exp. jose validates exp only when present,
      // so without this an origin that forgets to set exp would mint a ticket
      // that never expires and can be replayed indefinitely (it rides in the
      // URL). Require it and cap the absolute age as defence-in-depth.
      requiredClaims: ["exp"],
      maxTokenAge: "10 minutes",
      ...(opts.iss ? { issuer: opts.iss } : {}),
      ...(opts.aud ? { audience: opts.aud } : {}),
    });
    // A handoff ticket is minted by the origin and never carries a seed. Reject
    // any token that does — it would be an enroll cookie (same key, overlapping
    // claims) being replayed through the handoff path.
    if (typeof payload.sub !== "string" || typeof payload["next"] !== "string") {
      return null;
    }
    if ("seed" in payload) return null;
    return { sub: payload.sub, next: payload["next"] as string };
  } catch {
    return null;
  }
}

/**
 * Stable fingerprint of a handoff ticket, derived from the *decoded* signature
 * bytes. Used as a Cache key to enforce single-use. The signature is unique per
 * minted ticket, but one signature has several valid spellings (`=` padding,
 * ASCII whitespace, the unused trailing bits of the last base64url character
 * and the standard '+' '/' alphabet are all tolerated by the verifier), so hashing
 * the text would let a consumed ticket come back under a different key. Hashing the
 * bytes gives every spelling the same key.
 */
export async function ticketFingerprint(token: string): Promise<string> {
  const sig = token.slice(token.lastIndexOf(".") + 1);
  // Drop everything the verifier tolerates around the signature (ASCII whitespace,
  // '=' padding) so it cannot change the length arithmetic below and with it the key.
  // Both base64 alphabets are kept: '+' and '/' are accepted for '-' and '_'.
  const b64 = sig.replace(/[^A-Za-z0-9_+/-]/g, "").replace(/-/g, "+").replace(/_/g, "/");
  let bytesIn: Uint8Array;
  try {
    const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
    bytesIn = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    bytesIn = new TextEncoder().encode(sig); // unreachable for a verified ticket
  }
  const digest = await crypto.subtle.digest("SHA-256", bytesIn);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex.slice(0, 32);
}

// --- __Host-mfa_session (HS256, edge-internal: HTTP app ↔ Rust filter) ---

export async function signMfaSession(
  sub: string,
  secret: string,
  ttlSeconds: number,
  opts: { iss?: string; aud?: string } = {},
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  let builder = new SignJWT({ sub, amr: ["otp"] })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuedAt(now)
    .setExpirationTime(now + ttlSeconds);
  if (opts.iss) builder = builder.setIssuer(opts.iss);
  if (opts.aud) builder = builder.setAudience(opts.aud);
  return builder.sign(encodeUtf8(secret));
}

// __Host-mfa_session is verified in production by the Rust filter (otp-filter), not
// here — the app only signs it. No TS verifier is kept to avoid a second,
// untested verification path drifting from the filter's.

// --- ES256 one-time proof + JWKS (Profile B) ---

export async function signProof(
  sub: string,
  privateKey: CryptoKey,
  ttlSeconds: number,
  jti: string,
  opts: { iss?: string; aud?: string } = {},
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  let builder = new SignJWT({ sub, amr: ["otp"], jti })
    .setProtectedHeader({ alg: "ES256", typ: "JWT" })
    .setIssuedAt(now)
    .setExpirationTime(now + ttlSeconds);
  if (opts.iss) builder = builder.setIssuer(opts.iss);
  if (opts.aud) builder = builder.setAudience(opts.aud);
  return builder.sign(privateKey);
}

// --- Enrollment cookie (HS256, short-lived, carries pending seed + next) ---
// Written during GET /activate (before KV write); verified during POST /activate.
// Avoids persisting an unconfirmed seed to KV — the seed is only written after
// the user proves they scanned correctly.

export interface EnrollClaims {
  sub: string;
  seed: string;
  next: string;
}

// The enroll cookie shares HANDOFF_KEY with the handoff ticket and has
// overlapping claims. A `purpose` marker (asserted on verify, and rejected on
// the handoff path) makes the two token types non-interchangeable.
const ENROLL_PURPOSE = "totp-enroll";

export async function signEnrollCookie(
  sub: string,
  seed: string,
  next: string,
  secret: string,
  ttlSeconds: number,
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ sub, seed, next, purpose: ENROLL_PURPOSE })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuedAt(now)
    .setExpirationTime(now + ttlSeconds)
    .sign(encodeUtf8(secret));
}

export async function verifyEnrollCookie(
  token: string,
  secret: string,
): Promise<EnrollClaims | null> {
  try {
    const { payload } = await jwtVerify(token, encodeUtf8(secret), {
      algorithms: ["HS256"],
      // jose checks exp only when present; the cookie holds an unconfirmed seed, so
      // one without exp must never be accepted.
      // signEnrollCookie always sets iat, as it does for the other tokens.
      requiredClaims: ["exp", "iat"],
    });
    if (payload["purpose"] !== ENROLL_PURPOSE) return null;
    if (
      typeof payload.sub !== "string" ||
      typeof payload["seed"] !== "string" ||
      typeof payload["next"] !== "string"
    ) return null;
    return {
      sub: payload.sub,
      seed: payload["seed"] as string,
      next: payload["next"] as string,
    };
  } catch {
    return null;
  }
}

// --- JWKS ---

/**
 * Build the JWKS response body from the pre-computed public JWK env var.
 * exportKey is unavailable in the FastEdge runtime — the keypair is generated
 * offline (scripts/gen-ec-keypair.mjs) and the public JWK stored in
 * MFA_PROOF_PUBLIC_JWK (see storage-and-secrets.md).
 */
export function buildJwks(publicJwkJson: string): { keys: unknown[] } {
  const parsed: unknown = JSON.parse(publicJwkJson);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("JWK must be an object");
  }
  // Defence in depth: publish only public JWK members. If an operator pastes a JWK
  // that still carries private key material (EC/RSA `d`, CRT factors, symmetric `k`),
  // drop it so the public endpoint can never leak the key.
  const publicJwk: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(parsed)) {
    if (PUBLIC_JWK_FIELDS.has(k)) publicJwk[k] = v;
  }
  return { keys: [publicJwk] };
}

const PUBLIC_JWK_FIELDS = new Set(["kty", "crv", "x", "y", "n", "e", "kid", "use", "alg"]);
