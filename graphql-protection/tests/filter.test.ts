/**
 * Black-box acceptance suite for the graphql-protection filter.
 *
 * Drives the *compiled wasm* through @gcoredev/fastedge-test, so it exercises
 * the artifact that ships: the onRequestBody hook, env wiring, request.path
 * (which includes the query string, as in production) and the local 400/403
 * responses. Allowed requests go to the runner's built-in responder, so no
 * network is needed.
 */
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createResource,
  defineTestSuite,
  runTestSuite,
  runFlow,
} from "@gcoredev/fastedge-test/test";

const WASM = "target/wasm32-wasip1/release/graphql_protection.wasm";
const ORIGIN = "http://fastedge-builtin.debug";
const JSON_CT = { "content-type": "application/json" };

type Runner = Parameters<Parameters<typeof defineTestSuite>[0]["tests"][number]["run"]>[0];
type Flow = Awaited<ReturnType<typeof runFlow>>;

interface SuiteResult {
  passed: number;
  total: number;
  failed: number;
  durationMs: number;
  results: { name: string; passed: boolean; error?: string; durationMs: number }[];
}

function report(label: string, result: SuiteResult): void {
  console.log(`\n${label}`);
  for (const r of result.results) {
    const mark = r.passed ? "\x1b[32m✓\x1b[0m" : "\x1b[31m✗\x1b[0m";
    console.log(`  ${mark} ${r.name} (${r.durationMs.toFixed(1)}ms)`);
    if (!r.passed && r.error) console.log(`      ${r.error}`);
  }
  console.log(`  ${result.passed}/${result.total} passed in ${result.durationMs.toFixed(1)}ms`);
}

function headerValue(v: string | string[] | undefined): string {
  return Array.isArray(v) ? (v[0] ?? "") : (v ?? "");
}

// The filter allows via Action::Continue (request reaches the built-in origin,
// 200) and blocks via a local response.
function assertAllowed(r: Flow): void {
  if (r.finalResponse.status !== 200) {
    throw new Error(`expected request to reach origin (200), got ${r.finalResponse.status}`);
  }
}
function assertStatus(r: Flow, status: number, reason?: string): void {
  if (r.finalResponse.status !== status) {
    throw new Error(`expected ${status}, got ${r.finalResponse.status}`);
  }
  if (reason !== undefined) {
    const got = headerValue(r.finalResponse.headers["x-reject-reason"]);
    if (got !== reason) throw new Error(`expected X-Reject-Reason '${reason}', got '${got}'`);
  }
}
const blocked = (r: Flow) => assertStatus(r, 403, "GraphQL request blocked");
const invalid = (r: Flow) => assertStatus(r, 400, "Invalid GraphQL request");

function post(runner: Runner, path: string, body: string, headers: Record<string, string> = JSON_CT): Promise<Flow> {
  return runFlow(runner, { url: `${ORIGIN}${path}`, method: "POST", requestHeaders: headers, requestBody: body });
}
const gql = (query: string, variables?: unknown) => JSON.stringify({ query, variables });
const FORM = { "content-type": "application/x-www-form-urlencoded" };

// GraphQL over GET: query/variables ride in the URL query string.
function get(runner: Runner, path: string): Promise<Flow> {
  return runFlow(runner, { url: `${ORIGIN}${path}`, method: "GET" });
}
function gqlGetPath(query: string, variables?: unknown): string {
  let p = `/graphql?query=${encodeURIComponent(query)}`;
  if (variables !== undefined) p += `&variables=${encodeURIComponent(JSON.stringify(variables))}`;
  return p;
}

const tempDirs: string[] = [];
let totalFailed = 0;

async function suite(label: string, env: string[], tests: { name: string; run: (runner: Runner) => Promise<void> }[]): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "graphql-protection-"));
  tempDirs.push(dir);
  await writeFile(join(dir, ".env"), [...env, ""].join("\n"));
  const result = (await runTestSuite(
    defineTestSuite({ wasmPath: WASM, runnerConfig: { dotenv: { enabled: true, path: dir } }, tests }),
  )) as SuiteResult;
  report(label, result);
  totalFailed += result.failed;
}

const OK = "{ user(id: 1) { name } }";
const INTROSPECTION = "{ __schema { types { name } } }";
// A block string whose second line starts with a two-byte character and whose third
// is indented by one byte: the GraphQL parser cuts the second line inside the character.
const blockString = (text: string) => `{ user(name: """\n${text}\n x\n""") { id } }`;
const TRAP = blockString("\u00e9\u00e9");
const TRAP_INTROSPECTION = `{ __schema { types(a: """\n\u00e9\u00e9\n x\n""") { name } } }`;
// A selection nested `depth` levels deep, with `leaf` innermost. Some thousands of
// levels overflow the stack of the recursive GraphQL parser.
const nested = (depth: number, leaf = "a") => `${"{a".repeat(depth - 1)}{${leaf}${"}".repeat(depth)}`;
// An operation selecting `first`, plus `links` fragments that each spread the next,
// the last one selecting `last`. The depth check has to follow the whole chain.
const fragmentChain = (links: number, first: string, last: string) =>
  `{ ...F0 ${first} } ${Array.from({ length: links }, (_, i) => `fragment F${i} on Q{...F${i + 1}}`).join(" ")} fragment F${links} on Q{${last}}`;

await suite(
  "All checks enabled:",
  [
    "FASTEDGE_VAR_ENV_MAX_BODY_SIZE=2000",
    "FASTEDGE_VAR_ENV_MAX_QUERY_DEPTH=3",
    "FASTEDGE_VAR_ENV_MAX_BATCH_SIZE=2",
    "FASTEDGE_VAR_ENV_MAX_VALUE_SIZE=10",
    "FASTEDGE_VAR_ENV_BLOCKED_FIELDS=__schema,__type",
    "FASTEDGE_VAR_ENV_BLOCK_DEBUG=true",
  ],
  [
    { name: "valid query → allowed", run: async (r) => assertAllowed(await post(r, "/graphql", gql(OK))) },
    { name: "depth over limit → 403", run: async (r) => blocked(await post(r, "/graphql", gql("{ a { b { c { d } } } }"))) },
    { name: "depth via fragment spread → 403", run: async (r) => blocked(await post(r, "/graphql", gql("{ a { ...F } } fragment F on A { b { c { d } } }"))) },
    { name: "batch over limit → 403", run: async (r) => blocked(await post(r, "/graphql", JSON.stringify([{ query: OK }, { query: OK }, { query: OK }]))) },
    { name: "batch within limit → allowed", run: async (r) => assertAllowed(await post(r, "/graphql", JSON.stringify([{ query: OK }, { query: OK }]))) },
    { name: "long string argument → 403", run: async (r) => blocked(await post(r, "/graphql", gql('{ user(name: "aaaaaaaaaaaaaaaa") { id } }'))) },
    { name: "long nested variable → 403", run: async (r) => blocked(await post(r, "/graphql", gql(OK, { filter: { name: "aaaaaaaaaaaaaaaa" } }))) },
    { name: "blocked field (__schema) → 403", run: async (r) => blocked(await post(r, "/graphql", gql(INTROSPECTION))) },
    { name: "blocked field behind alias → 403", run: async (r) => blocked(await post(r, "/graphql", gql("{ s: __schema { types { name } } }"))) },
    { name: "oversized variable default value → 403", run: async (r) => blocked(await post(r, "/graphql", gql('query Q($s: String = "aaaaaaaaaaaaaaaa") { user(name: $s) { id } }'))) },
    {
      // Each fragment spreads the next twice: 2^40 walks without memoisation.
      name: "shared fragment chain completes quickly → allowed",
      run: async (r) => {
        const n = 40;
        const frags = Array.from({ length: n }, (_, i) => `fragment F${i} on Query { ...F${i + 1} ...F${i + 1} }`).join(" ");
        const start = Date.now();
        assertAllowed(await post(r, "/graphql", gql(`{ ...F0 } ${frags} fragment F${n} on Query { ok }`)));
        if (Date.now() - start > 2000) throw new Error(`took ${Date.now() - start}ms`);
      },
    },
    { name: "debug: true argument → 403", run: async (r) => blocked(await post(r, "/graphql", gql("{ user(id: 1, debug: true) { name } }"))) },
    { name: "debug variable → 403", run: async (r) => blocked(await post(r, "/graphql", gql(OK, { debug: true }))) },
    { name: "debug in JSON-string-encoded variables → 403", run: async (r) => blocked(await post(r, "/graphql", JSON.stringify({ query: OK, variables: '{"debug":true}' }))) },
    { name: "body over MAX_BODY_SIZE → 403", run: async (r) => assertStatus(await post(r, "/graphql", gql(OK, { pad: "x".repeat(2500) })), 403) },
    { name: "invalid JSON → 400", run: async (r) => invalid(await post(r, "/graphql", "{not json")) },
    { name: "invalid GraphQL → 400", run: async (r) => invalid(await post(r, "/graphql", gql("{ user("))) },
    { name: "unsupported content type → 400", run: async (r) => invalid(await post(r, "/graphql", gql(OK), { "content-type": "text/plain" })) },
    { name: "uppercase content type still inspected → 403", run: async (r) => blocked(await post(r, "/graphql", gql(INTROSPECTION), { "content-type": "Application/JSON" })) },
    { name: "application/graphql body → 403 on introspection", run: async (r) => blocked(await post(r, "/graphql", INTROSPECTION, { "content-type": "application/graphql" })) },
    { name: "form body valid → allowed", run: async (r) => assertAllowed(await post(r, "/graphql", `query=${encodeURIComponent(OK)}`, FORM)) },
    { name: "form body introspection → 403", run: async (r) => blocked(await post(r, "/graphql", `query=${encodeURIComponent(INTROSPECTION)}`, FORM)) },
    { name: "form invalid variables JSON → 400", run: async (r) => invalid(await post(r, "/graphql", `query=${encodeURIComponent(OK)}&variables=%7Bdebug`, FORM)) },
    {
      name: "form duplicate query key → 400",
      run: async (r) => invalid(await post(r, "/graphql", `query=${encodeURIComponent(OK)}&query=${encodeURIComponent(INTROSPECTION)}`, FORM)),
    },
    // Path variants the CDN passes through un-normalised: all must be inspected.
    // Includes double-encoded `..` (%252e%252e): a single decode leaves %2e%2e,
    // which an origin re-decodes to `..` and resolves to /graphql.
    ...["/graphql?x=1", "/graphql/", "//graphql", "/GraphQL", "/%67raphql", "/api/../graphql", "/graphql;jsessionid=1", "/graphql%3Bjsessionid=1", "/graphql%3Fx", "/x%3F/../graphql", "/x%23/../graphql", "/./graphql", "/%252e%252e/graphql", "/foo/%252e%252e/graphql"].map((p) => ({
      name: `path variant ${p} → inspected (403)`,
      run: async (r: Runner) => blocked(await post(r, p, gql(INTROSPECTION))),
    })),
    { name: "other path → not inspected", run: async (r) => assertAllowed(await post(r, "/other", gql(INTROSPECTION))) },
    { name: "/graphql-v2 → not inspected", run: async (r) => assertAllowed(await post(r, "/graphql-v2", gql(INTROSPECTION))) },
    { name: "/graphqlx/y → not inspected", run: async (r) => assertAllowed(await post(r, "/graphqlx/y", gql(INTROSPECTION))) },
    // A path below the endpoint: an origin that mounts its handler on a prefix
    // (Express app.use("/graphql", ...)) serves it with the same handler.
    ...["/graphql/x", "/graphql/x/y", "/GraphQL/x", "/graphql/x?y=1", "/graphql//x", "/graphql/%78"].map((p) => ({
      name: `path below the endpoint ${p} → inspected (403)`,
      run: async (r: Runner) => blocked(await post(r, p, gql(INTROSPECTION))),
    })),
    { name: "GET query below the endpoint → 403", run: async (r) => blocked(await get(r, `/graphql/x?query=${encodeURIComponent(INTROSPECTION)}`)) },
    { name: "valid query below the endpoint → allowed", run: async (r) => assertAllowed(await post(r, "/graphql/x", gql(OK))) },
    { name: "GET below the endpoint without a query → allowed", run: async (r) => assertAllowed(await get(r, "/graphql/static/app.js")) },
    // A request key an origin could read as a GraphQL one. Go matches JSON keys
    // without regard to case and takes the last match; other parsers differ on which
    // of a repeated key they keep.
    { name: "JSON key Query next to query → 400", run: async (r) => invalid(await post(r, "/graphql", `{"query":${JSON.stringify(OK)},"Query":${JSON.stringify(INTROSPECTION)}}`)) },
    { name: "JSON key Variables next to variables → 400", run: async (r) => invalid(await post(r, "/graphql", `{"query":${JSON.stringify(OK)},"variables":{},"Variables":{"debug":true}}`)) },
    { name: "JSON key Query in a batch item → 400", run: async (r) => invalid(await post(r, "/graphql", `[{"query":${JSON.stringify(OK)},"Query":${JSON.stringify(INTROSPECTION)}}]`)) },
    { name: "non-ASCII JSON request key → 400", run: async (r) => invalid(await post(r, "/graphql", `{"query":${JSON.stringify(OK)},"variable\u017f":{"debug":true}}`)) },
    { name: "repeated JSON key query, blocked one first → 400", run: async (r) => invalid(await post(r, "/graphql", `{"query":${JSON.stringify(INTROSPECTION)},"query":${JSON.stringify(OK)}}`)) },
    { name: "repeated JSON key query, blocked one last → 400", run: async (r) => invalid(await post(r, "/graphql", `{"query":${JSON.stringify(OK)},"query":${JSON.stringify(INTROSPECTION)}}`)) },
    { name: "repeated key inside variables → 400", run: async (r) => invalid(await post(r, "/graphql", `{"query":${JSON.stringify(OK)},"variables":{"debug":true,"debug":false}}`)) },
    { name: "unrelated extra JSON key → allowed", run: async (r) => assertAllowed(await post(r, "/graphql", JSON.stringify({ query: OK, id: "abc", operationName: null }))) },
    // The body is read as UTF-8, so a charset that says otherwise is refused:
    // express.json() decodes utf-7, in which +AHE-uery spells "query".
    { name: "charset=utf-7 with a UTF-7 query key → 400", run: async (r) => invalid(await post(r, "/graphql", `{"query":${JSON.stringify(OK)},"+AHE-uery":${JSON.stringify(INTROSPECTION)}}`, { "content-type": "application/json; charset=utf-7" })) },
    ...["application/json; charset=utf-7", "application/json;charset=UTF-16", 'application/json; charset="utf-7"', "application/json; charset=utf-8; charset=utf-7", "application/json; charset*=utf-8''utf-7"].map((ct) => ({
      name: `content type ${ct} → 400`,
      run: async (r: Runner) => invalid(await post(r, "/graphql", gql(OK), { "content-type": ct })),
    })),
    { name: "application/graphql; charset=utf-7 → 400", run: async (r) => invalid(await post(r, "/graphql", OK, { "content-type": "application/graphql; charset=utf-7" })) },
    { name: "form body; charset=utf-7 → 400", run: async (r) => invalid(await post(r, "/graphql", `query=${encodeURIComponent(OK)}`, { "content-type": "application/x-www-form-urlencoded; charset=utf-7" })) },
    { name: "charset=utf-8 valid → allowed", run: async (r) => assertAllowed(await post(r, "/graphql", gql(OK), { "content-type": "application/json; charset=utf-8" })) },
    { name: "charset=UTF-8 introspection → 403", run: async (r) => blocked(await post(r, "/graphql", gql(INTROSPECTION), { "content-type": "application/json; charset=UTF-8" })) },
    // A document the GraphQL parser would panic on is refused before it is parsed.
    { name: "non-ASCII block string (JSON) → 400", run: async (r) => invalid(await post(r, "/graphql", gql(TRAP))) },
    { name: "non-ASCII block string (application/graphql) → 400", run: async (r) => invalid(await post(r, "/graphql", TRAP, { "content-type": "application/graphql" })) },
    { name: "non-ASCII block string (form) → 400", run: async (r) => invalid(await post(r, "/graphql", `query=${encodeURIComponent(TRAP)}`, FORM)) },
    { name: "non-ASCII block string (GET) → 400", run: async (r) => invalid(await get(r, gqlGetPath(TRAP))) },
    { name: "non-ASCII block string in a batch → 400", run: async (r) => invalid(await post(r, "/graphql", JSON.stringify([{ query: OK }, { query: TRAP }]))) },
    { name: "ASCII block string → allowed", run: async (r) => assertAllowed(await post(r, "/graphql", gql(blockString("ab")))) },
    { name: "non-ASCII plain string → allowed", run: async (r) => assertAllowed(await post(r, "/graphql", gql('{ user(name: "\u00e9 \u2713") { id } }'))) },
    // GraphQL over GET: the query rides in the URL query string, which the body
    // hook never sees. These must be inspected, not waved through.
    { name: "GET introspection → 403", run: async (r) => blocked(await get(r, gqlGetPath(INTROSPECTION))) },
    { name: "GET depth over limit → 403", run: async (r) => blocked(await get(r, gqlGetPath("{ a { b { c { d } } } }"))) },
    { name: "GET blocked field via variables debug → 403", run: async (r) => blocked(await get(r, gqlGetPath("{ user(id: 1, debug: true) { name } }"))) },
    { name: "GET valid query → allowed", run: async (r) => assertAllowed(await get(r, gqlGetPath(OK))) },
    { name: "GET without query param (GraphiQL) → allowed", run: async (r) => assertAllowed(await get(r, "/graphql")) },
    { name: "GET duplicate query key → 400", run: async (r) => invalid(await get(r, `/graphql?query=${encodeURIComponent(OK)}&query=${encodeURIComponent(INTROSPECTION)}`)) },
    { name: "GET query over MAX_BODY_SIZE → 403", run: async (r) => assertStatus(await get(r, gqlGetPath(`{ user(name: "${"a".repeat(2500)}") { id } }`)), 403) },
    { name: "GET oversized non-query param still capped → 403", run: async (r) => assertStatus(await get(r, `/graphql?pad=${"a".repeat(2500)}`), 403) },
    // A literal `?` inside the query string must not hide params from inspection.
    { name: "GET query behind a literal ? → 403", run: async (r) => blocked(await get(r, `/graphql?pad=?&query=${encodeURIComponent(INTROSPECTION)}`)) },
    // Encoded `?` delimiter: no literal `?`, but a re-decoding origin would run it.
    { name: "GET query behind encoded ? (%3F) → 403", run: async (r) => blocked(await get(r, `/graphql%3Fquery=${encodeURIComponent(INTROSPECTION)}`)) },
    { name: "GET query behind double-encoded ? (%253F) → 403", run: async (r) => blocked(await get(r, `/graphql%253Fquery=${encodeURIComponent(INTROSPECTION)}`)) },
    // Legit query whose value contains an encoded `&` must NOT be mis-split → allowed.
    { name: "GET query with encoded & in a value → allowed", run: async (r) => assertAllowed(await get(r, gqlGetPath('{ user(x: "a&b") { id } }'))) },
    { name: "GET oversized param behind a literal ? → 403", run: async (r) => assertStatus(await get(r, `/graphql?z=?&pad=${"a".repeat(2500)}`), 403) },
    { name: "GET other path → not inspected", run: async (r) => assertAllowed(await get(r, `/other?query=${encodeURIComponent(INTROSPECTION)}`)) },
    { name: "GET path variant //graphql → inspected (403)", run: async (r) => blocked(await get(r, `//graphql?query=${encodeURIComponent(INTROSPECTION)}`)) },
    // Non-GET, non-POST methods that carry a GraphQL body must also be inspected.
    { name: "PUT introspection body → 403", run: async (r) => blocked(await runFlow(r, { url: `${ORIGIN}/graphql`, method: "PUT", requestHeaders: JSON_CT, requestBody: gql(INTROSPECTION) })) },
    { name: "PATCH introspection body → 403", run: async (r) => blocked(await runFlow(r, { url: `${ORIGIN}/graphql`, method: "PATCH", requestHeaders: JSON_CT, requestBody: gql(INTROSPECTION) })) },
    // A GET that carries a body is abnormal, but an origin (or a method-override
    // header) can still act on it, so the body is inspected like any other.
    { name: "GET with introspection body → 403", run: async (r) => blocked(await runFlow(r, { url: `${ORIGIN}/graphql`, method: "GET", requestHeaders: JSON_CT, requestBody: gql(INTROSPECTION) })) },
    { name: "GET with body + X-HTTP-Method-Override: POST → 403", run: async (r) => blocked(await runFlow(r, { url: `${ORIGIN}/graphql`, method: "GET", requestHeaders: { ...JSON_CT, "x-http-method-override": "POST" }, requestBody: gql(INTROSPECTION) })) },
    { name: "GET with valid body → allowed", run: async (r) => assertAllowed(await runFlow(r, { url: `${ORIGIN}/graphql`, method: "GET", requestHeaders: JSON_CT, requestBody: gql(OK) })) },
    { name: "GET other path with body → not inspected", run: async (r) => assertAllowed(await runFlow(r, { url: `${ORIGIN}/other`, method: "GET", requestHeaders: JSON_CT, requestBody: gql(INTROSPECTION) })) },
    // An origin that truncates at NUL / trims whitespace or control characters
    // routes these to the endpoint, so they must be inspected as the endpoint.
    ...["%00", "%20", "%09", "%0a", "%0d", "%7f"].map((suffix) => ({
      name: `path /graphql${suffix} → inspected (403)`,
      run: async (r: Runner) => blocked(await post(r, `/graphql${suffix}`, gql(INTROSPECTION))),
    })),
    // A query in the URL of a non-GET request: an origin that honours a method
    // override (or serves HEAD like GET) still runs it.
    { name: "POST without body, ?query= introspection → 403", run: async (r) => blocked(await runFlow(r, { url: `${ORIGIN}${gqlGetPath(INTROSPECTION)}`, method: "POST", requestHeaders: { "x-http-method-override": "GET" } })) },
    { name: "HEAD ?query= introspection → 403", run: async (r) => blocked(await runFlow(r, { url: `${ORIGIN}${gqlGetPath(INTROSPECTION)}`, method: "HEAD" })) },
    { name: "POST body plus valid ?query= → allowed", run: async (r) => assertAllowed(await post(r, gqlGetPath(OK), gql(OK))) },
    // Whole-path truncation at a NUL / control character, including C1.
    ...["%00/other", "%0a/x", "%c2%85/x", "%00%2fother"].map((suffix) => ({
      name: `path /graphql${suffix} → inspected (403)`,
      run: async (r: Runner) => blocked(await post(r, `/graphql${suffix}`, gql(INTROSPECTION))),
    })),
    // An origin that drops control characters still reaches the endpoint. (Dot
    // segments resolved before decoding are covered by the native unit tests: the
    // runner resolves them in the URL before the request is sent.)
    // Readings can combine: TAB stripped, then NUL truncating. (Dots decoded and then
    // resolved are covered by the native unit tests: the runner rewrites those paths.)
    // A decoded `?` or `#` ends the path for an origin that decodes before it splits the query.
    ...["/graphql%3Fx=1&pad=/x", "/graphql%23/other"].map((path) => ({
      name: `path ${path} → inspected (403)`,
      run: async (r: Runner) => blocked(await post(r, path, gql(INTROSPECTION))),
    })),
    // An origin that decodes before it splits the query reads everything after the
    // encoded `?` as the query, a later literal `?` included.
    ...["GET", "HEAD"].map((method) => ({
      name: `${method} with an encoded ? then a literal ? → the query behind it is inspected (403)`,
      run: async (r: Runner) => blocked(await runFlow(r, { url: `${ORIGIN}/graphql%3Fquery=%7B__schema%7Btypes%7Bname%7D%7D%7D&pad=x?unused=1`, method })),
    })),
    // More encoding layers than any origin decodes: refused outright, never waved through.
    { name: "GET behind 18 encoding layers → not allowed", run: async (r) => { const f = await runFlow(r, { url: `${ORIGIN}/graphql%25252525252525253Fquery=%7B__schema%7D`, method: "GET" }); if (f.finalResponse.status < 400) throw new Error(`status ${f.finalResponse.status}`); } },
    { name: "path /gra%09phql%00/other → inspected (403)", run: async (r) => blocked(await post(r, "/gra%09phql%00/other", gql(INTROSPECTION))) },
    ...["/gra%00phql", "/gra%0aphql"].map((path) => ({
      name: `path ${path} → inspected (403)`,
      run: async (r: Runner) => blocked(await post(r, path, gql(INTROSPECTION))),
    })),
    // A NUL that an origin strips instead of truncating at must not hide the endpoint.
    { name: "path /%00/graphql → inspected (403)", run: async (r) => blocked(await post(r, "/%00/graphql", gql(INTROSPECTION))) },
    { name: "path /other%00/graphql → not the endpoint → allowed or inspected, never 5xx", run: async (r) => { const f = await post(r, "/other%00/graphql", gql(INTROSPECTION)); if (f.finalResponse.status >= 500) throw new Error("5xx"); } },
    // MAX_BODY_SIZE is a body limit: unrelated URL parameters on a POST do not count.
    { name: "POST within body limit, long unrelated URL param → allowed", run: async (r) => assertAllowed(await post(r, `/graphql?utm=${"a".repeat(2500)}`, gql(OK))) },
    { name: "OPTIONS preflight (no body) → allowed", run: async (r) => assertAllowed(await runFlow(r, { url: `${ORIGIN}/graphql`, method: "OPTIONS" })) },
  ],
);

await suite("No limits configured (defaults):", [], [
  { name: "introspection allowed when BLOCKED_FIELDS unset", run: async (r) => assertAllowed(await post(r, "/graphql", gql(INTROSPECTION))) },
  { name: "deep query allowed when MAX_QUERY_DEPTH unset", run: async (r) => assertAllowed(await post(r, "/graphql", gql("{ a { b { c { d { e } } } } }"))) },
  { name: "unparseable body still → 400", run: async (r) => invalid(await post(r, "/graphql", "{not json")) },
  // The nesting cap is not a setting: it keeps the parser from running out of stack.
  { name: "nesting 200 deep → allowed", run: async (r) => assertAllowed(await post(r, "/graphql", gql(nested(200)))) },
  { name: "nesting 201 deep → 400", run: async (r) => invalid(await post(r, "/graphql", gql(nested(201)))) },
  { name: "nesting 10000 deep → 400", run: async (r) => invalid(await post(r, "/graphql", gql(nested(10000)))) },
  { name: "nesting 10000 deep (application/graphql) → 400", run: async (r) => invalid(await post(r, "/graphql", nested(10000), { "content-type": "application/graphql" })) },
  { name: "nesting 10000 deep (GET) → 400", run: async (r) => invalid(await get(r, gqlGetPath(nested(10000)))) },
  { name: "list value nested 10000 deep → 400", run: async (r) => invalid(await post(r, "/graphql", gql(`{ f(a: ${"[".repeat(10000)}1${"]".repeat(10000)}) }`))) },
  { name: "brackets inside a string do not count → allowed", run: async (r) => assertAllowed(await post(r, "/graphql", gql(`{ f(a: "${"{[".repeat(2000)}") }`))) },
  { name: "JSON variables nested 10000 deep → 400", run: async (r) => invalid(await post(r, "/graphql", `{"query":${JSON.stringify(OK)},"variables":${"[".repeat(10000)}${"]".repeat(10000)}}`)) },
]);

// No body limit, so a document can be long. The depth check follows fragment spreads
// and must not run out of stack on a long chain of them.
await suite("Depth limit without a body limit:", ["FASTEDGE_VAR_ENV_MAX_QUERY_DEPTH=3"], [
  { name: "chain of 20000 fragments, shallow → allowed", run: async (r) => assertAllowed(await post(r, "/graphql", gql(fragmentChain(20000, "a", "b { c { d } }")))) },
  { name: "chain of 20000 fragments ending too deep → 403", run: async (r) => blocked(await post(r, "/graphql", gql(fragmentChain(20000, "a", "b { c { d { e } } }")))) },
  { name: "chain of 20000 fragments, too deep in the operation → 403", run: async (r) => blocked(await post(r, "/graphql", gql(fragmentChain(20000, "a { b { c { d } } }", "e")))) },
]);

await suite("Custom ENDPOINT=/api/gql:", ["FASTEDGE_VAR_ENV_ENDPOINT=/api/gql", "FASTEDGE_VAR_ENV_BLOCKED_FIELDS=__schema"], [
  { name: "custom endpoint inspected → 403", run: async (r) => blocked(await post(r, "/api/gql", gql(INTROSPECTION))) },
  { name: "per-segment ;params /api;v=1/gql → inspected (403)", run: async (r) => blocked(await post(r, "/api;v=1/gql", gql(INTROSPECTION))) },
  { name: "default /graphql not inspected", run: async (r) => assertAllowed(await post(r, "/graphql", gql(INTROSPECTION))) },
]);

// A limit that is set but not a number must not silently turn the check off.
for (const [name, value] of [["MAX_QUERY_DEPTH", "abc"], ["MAX_BATCH_SIZE", "-1"], ["MAX_VALUE_SIZE", "10kb"], ["MAX_BODY_SIZE", "1e3"]]) {
  await suite(`Invalid ${name}=${value} fails closed:`, [`FASTEDGE_VAR_ENV_${name}=${value}`, "FASTEDGE_VAR_ENV_BLOCKED_FIELDS=__schema"], [
    { name: "POST at endpoint → 500", run: async (r) => assertStatus(await post(r, "/graphql", gql(OK)), 500) },
    { name: "GET query at endpoint → 500", run: async (r) => assertStatus(await get(r, gqlGetPath(OK)), 500) },
    { name: "other path unaffected → allowed", run: async (r) => assertAllowed(await post(r, "/other", gql(OK))) },
  ]);
}
await suite("Blank limits are treated as unset:", ["FASTEDGE_VAR_ENV_MAX_QUERY_DEPTH=", "FASTEDGE_VAR_ENV_MAX_BODY_SIZE= "], [
  { name: "POST allowed", run: async (r) => assertAllowed(await post(r, "/graphql", gql(OK))) },
]);

await suite("Blank ENDPOINT falls back to /graphql:", ["FASTEDGE_VAR_ENV_ENDPOINT=", "FASTEDGE_VAR_ENV_BLOCKED_FIELDS=__schema"], [
  { name: "/graphql inspected → 403", run: async (r) => blocked(await post(r, "/graphql", gql(INTROSPECTION))) },
]);

// Whole-resource checks: the filter in front of the echo origin, which reports the request it got.
{
  const dir = await mkdtemp(join(tmpdir(), "graphql-protection-"));
  tempDirs.push(dir);
  await writeFile(join(dir, ".env"), ["FASTEDGE_VAR_ENV_BLOCKED_FIELDS=__schema", "FASTEDGE_VAR_ENV_MAX_BODY_SIZE=2000", ""].join("\n"));
  const resource = await createResource({
    apps: { filter: { wasm: WASM, dotenv: { enabled: true, path: dir } } },
    main: { hooks: { onRequestHeaders: "filter", onRequestBody: "filter" }, origin: { url: "built-in" } },
    request: { url: `${ORIGIN}/graphql` },
  });
  const post = (body: string) =>
    resource.request({ url: `${ORIGIN}/graphql`, method: "POST", headers: JSON_CT, body });
  console.log("\nResource (filter in front of the echo origin):");
  const checks: [string, () => Promise<void>][] = [
    ["an allowed request reaches the origin with its body byte-identical", async () => {
      const body = gql(OK, { id: 1, name: "é ü ✓" });
      const r = await post(body);
      if (r.finalResponse.status !== 200) throw new Error(`status ${r.finalResponse.status}`);
      const got = JSON.parse(r.origin!.response.body!).reqBody;
      if (got !== body) throw new Error(`origin received ${String(got).slice(0, 80)}`);
    }],
    ["a blocked request never reaches the origin", async () => {
      const r = await post(gql(INTROSPECTION));
      if (r.finalResponse.status !== 403) throw new Error(`status ${r.finalResponse.status}`);
      if (r.origin) throw new Error("origin was reached");
    }],
    ["an oversized request never reaches the origin", async () => {
      const r = await post(gql(OK, { pad: "x".repeat(2500) }));
      if (r.finalResponse.status !== 403) throw new Error(`status ${r.finalResponse.status}`);
      if (r.origin) throw new Error("origin was reached");
    }],
  ];
  let failed = 0;
  for (const [name, run] of checks) {
    try {
      await run();
      console.log(`  \x1b[32m✓\x1b[0m ${name}`);
    } catch (e) {
      failed++;
      console.log(`  \x1b[31m✗\x1b[0m ${name}\n      ${(e as Error).message}`);
    }
  }
  console.log(`  ${checks.length - failed}/${checks.length} passed`);
  totalFailed += failed;
  await resource.cleanup();
}

// A CDN rule can be set not to interrupt the request when the app fails. A trap in a
// hook then forwards the request as if the hook had not run, so no request may trap.
{
  const dir = await mkdtemp(join(tmpdir(), "graphql-protection-"));
  tempDirs.push(dir);
  await writeFile(join(dir, ".env"), ["FASTEDGE_VAR_ENV_BLOCKED_FIELDS=__schema", "FASTEDGE_VAR_ENV_MAX_QUERY_DEPTH=10", ""].join("\n"));
  const hook = { app: "filter", interruptOnError: false };
  const resource = await createResource({
    apps: { filter: { wasm: WASM, dotenv: { enabled: true, path: dir } } },
    main: { hooks: { onRequestHeaders: hook, onRequestBody: hook }, origin: { url: "built-in" } },
    request: { url: `${ORIGIN}/graphql` },
  });
  console.log("\nResource with interruptOnError off:");
  const checks: [string, number, () => Promise<{ finalResponse: { status: number }; origin?: unknown }>][] = [
    ["a blocked field next to a non-ASCII block string (POST)", 400, () =>
      resource.request({ url: `${ORIGIN}/graphql`, method: "POST", headers: JSON_CT, body: gql(TRAP_INTROSPECTION) })],
    ["a blocked field next to a non-ASCII block string (GET)", 400, () =>
      resource.request({ url: `${ORIGIN}${gqlGetPath(TRAP_INTROSPECTION)}`, method: "GET" })],
    ["a blocked field nested 10000 deep (POST)", 400, () =>
      resource.request({ url: `${ORIGIN}/graphql`, method: "POST", headers: JSON_CT, body: gql(nested(10000, "__schema")) })],
    ["a blocked field nested 10000 deep (GET)", 400, () =>
      resource.request({ url: `${ORIGIN}${gqlGetPath(nested(10000, "__schema"))}`, method: "GET" })],
    ["a blocked field next to a chain of 20000 fragments (POST)", 403, () =>
      resource.request({ url: `${ORIGIN}/graphql`, method: "POST", headers: JSON_CT, body: gql(fragmentChain(20000, "__schema", "a")) })],
  ];
  let failed = 0;
  for (const [name, status, run] of checks) {
    try {
      const r = await run();
      if (r.origin) throw new Error(`origin was reached (status ${r.finalResponse.status})`);
      if (r.finalResponse.status !== status) throw new Error(`expected ${status}, got ${r.finalResponse.status}`);
      console.log(`  \x1b[32m✓\x1b[0m ${name} never reaches the origin`);
    } catch (e) {
      failed++;
      console.log(`  \x1b[31m✗\x1b[0m ${name} never reaches the origin\n      ${(e as Error).message}`);
    }
  }
  console.log(`  ${checks.length - failed}/${checks.length} passed`);
  totalFailed += failed;
  await resource.cleanup();
}

for (const dir of tempDirs) await rm(dir, { recursive: true, force: true }).catch(() => {});
console.log("");
process.exit(totalFailed > 0 ? 1 : 0);
