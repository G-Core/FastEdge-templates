// Dependency-free so it is unit-testable under plain Node.
export interface KeyedSecrets {
  handoffKey: string | null;
  mfaSessionKey: string | null;
  enrollApiKey: string | null;
}

const MIN_BYTES = 32;

/**
 * Refuse weak or reused signing keys. A short HS256 key can be brute-forced
 * offline from one captured token, and two token types signed with the same key
 * can stand in for each other. Unset keys are skipped (each route already
 * refuses when its own key is missing). Generate one with `openssl rand -base64 32`.
 */
export function checkSecrets(s: KeyedSecrets): void {
  const named: [string, string][] = [
    ["HANDOFF_KEY", s.handoffKey],
    ["MFA_SESSION_KEY", s.mfaSessionKey],
    ["ENROLL_API_KEY", s.enrollApiKey],
  ].filter((e): e is [string, string] => !!e[1]);

  for (const [name, value] of named) {
    if (value.startsWith("change-me")) {
      throw new Error(`Config error: ${name} is still the .env.example placeholder`);
    }
    if (new TextEncoder().encode(value).length < MIN_BYTES) {
      throw new Error(`Config error: ${name} must be at least ${MIN_BYTES} bytes (openssl rand -base64 32)`);
    }
  }
  for (let i = 0; i < named.length; i++) {
    for (let j = i + 1; j < named.length; j++) {
      if (named[i][1] === named[j][1]) {
        throw new Error(`Config error: ${named[i][0]} and ${named[j][0]} must be distinct`);
      }
    }
  }
}
