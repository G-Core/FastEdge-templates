// Shared mutable platform state: tests set env/secrets and inspect the KV map.
export const state = globalThis.__fe ??= { env: {}, secrets: {}, kv: new Map() };

export const getEnv = (k) => state.env[k] ?? null;
export const getSecret = (k) => state.secrets[k] ?? null;
export const KvStore = {
  open: () => ({
    get: (k) => (state.kv.has(k) ? new TextEncoder().encode(state.kv.get(k)).buffer : null),
  }),
};
export const Cache = {};
