// Dependency-free so it is unit-testable under plain Node.
const MIN_BYTES = 32;

/**
 * What is wrong with SESSION_SECRET, or null. It signs the OAuth state and SAML
 * relay cookies and, in gate-only/header, the HS256 session itself, so a short
 * key can be brute-forced offline from one captured token. Unset is not this
 * check's concern (each route already refuses without it). Generate one with
 * `openssl rand -base64 32`.
 */
export function sessionSecretProblem(secret: string | null | undefined): string | null {
  if (!secret) return null;
  if (secret.startsWith("change-me")) return "SESSION_SECRET is still the .env.example placeholder";
  if (new TextEncoder().encode(secret).length < MIN_BYTES) {
    return `SESSION_SECRET must be at least ${MIN_BYTES} bytes (openssl rand -base64 32)`;
  }
  return null;
}
