// Shared mutable platform state: tests set env/secrets and inspect the KV map.
export const state = globalThis.__fe ??= { env: {}, secrets: {}, kv: new Map() };

export const getEnv = (k) => state.env[k] ?? null;
export const getSecret = (k) => state.secrets[k] ?? null;
export const KvStore = {
  open: () => ({
    get: (k) => (state.kv.has(k) ? new TextEncoder().encode(state.kv.get(k)).buffer : null),
  }),
};
// Per-test Cache: incr/exists/set/delete/expire on a shared map (TTL ignored).
const cache = (state.cache ??= new Map());
export const Cache = {
  incr: async (k) => { const n = (cache.get(k) ?? 0) + 1; cache.set(k, n); return n; },
  exists: async (k) => cache.has(k),
  set: async (k, v) => { cache.set(k, v); },
  delete: async (k) => { cache.delete(k); },
  expire: async () => {},
};
