/**
 * Black-box suite for the html2md filter.
 *
 * Drives the compiled wasm through @gcoredev/fastedge-test as a one-app CDN resource with the
 * filter on the request-header, response-header and response-body hooks. The origin is a
 * declared fixed response, or the echo origin to see the request the origin received.
 */
import { createResource } from "@gcoredev/fastedge-test/test";

const WASM = "target/wasm32-wasip1/release/html2md.wasm";
const URL_ = "https://example.com/page";
const HTML = "<html><head><style>p{color:red}</style><script>alert(1)</script></head><body><h1>Title</h1><p>Hello <strong>world</strong></p></body></html>";
const hooks = { onRequestHeaders: "filter", onResponseHeaders: "filter", onResponseBody: "filter" };

type Origin = { status?: number; headers?: Record<string, string>; body?: string };
type Out = { status: number; headers: Record<string, unknown>; body: string; origin?: { response: { body?: string } } };

async function run(origin: Origin | "echo", request: { headers?: Record<string, string> }): Promise<Out> {
  const res = await createResource({
    apps: { filter: { wasm: WASM } },
    main: { hooks, origin: origin === "echo" ? { url: "built-in" } : { builtIn: { status: 200, ...origin } } },
    request: { url: URL_ },
  });
  try {
    const r = await res.request({ url: URL_, headers: request.headers });
    return { ...r.finalResponse, origin: r.origin } as Out;
  } finally {
    await res.cleanup();
  }
}

const HTML_ORIGIN: Origin = { headers: { "content-type": "text/html; charset=utf-8" }, body: HTML };
const MD = { accept: "text/markdown" };
const first = (v: unknown): string => (Array.isArray(v) ? String(v[0] ?? "") : String(v ?? ""));
const seenByOrigin = (o: Out): Record<string, string | string[]> => JSON.parse(o.origin!.response.body!).reqHeaders;

let failed = 0;
let total = 0;
async function check(name: string, fn: () => Promise<void>): Promise<void> {
  total++;
  try {
    await fn();
    console.log(`  \x1b[32m✓\x1b[0m ${name}`);
  } catch (e) {
    failed++;
    console.log(`  \x1b[31m✗\x1b[0m ${name}\n      ${(e as Error).message}`);
  }
}
function expect(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}
const HTML_TYPE = "text/html; charset=utf-8";
const unchanged = (o: Out, body = HTML, type = HTML_TYPE) => {
  expect(o.body === body, `body changed: ${o.body.slice(0, 80)}`);
  expect(first(o.headers["content-type"]) === type, `content-type ${first(o.headers["content-type"])}`);
};

console.log("\nhtml2md:");
await check("Accept: text/markdown converts an HTML response", async () => {
  const o = await run(HTML_ORIGIN, { headers: MD });
  expect(o.status === 200, `status ${o.status}`);
  expect(first(o.headers["content-type"]) === "text/markdown; charset=utf-8", `content-type ${first(o.headers["content-type"])}`);
  expect(o.body.includes("# Title") && o.body.includes("**world**"), `body ${o.body}`);
  expect(!/<\/?(h1|p|strong)>/.test(o.body), "markup left in the body");
});
await check("script and style content is dropped", async () => {
  const o = await run(HTML_ORIGIN, { headers: MD });
  expect(!o.body.includes("alert(1)") && !o.body.includes("color:red"), `body ${o.body}`);
});
await check("Content-Length is removed from a converted response", async () => {
  const o = await run({ ...HTML_ORIGIN, headers: { ...HTML_ORIGIN.headers, "content-length": String(HTML.length) } }, { headers: MD });
  const len = first(o.headers["content-length"]);
  // Gone, or the length of the converted body (a runner may recompute it); never the origin's.
  expect(len === "" || len === String(Buffer.byteLength(o.body)), `content-length ${len} for a ${Buffer.byteLength(o.body)}-byte body`);
});
await check("no Accept header: the HTML passes through unchanged", async () => unchanged(await run(HTML_ORIGIN, {})));
await check("Accept: text/html: unchanged", async () => unchanged(await run(HTML_ORIGIN, { headers: { accept: "text/html" } })));
await check("Accept: text/markdown;q=0 means not acceptable: unchanged", async () =>
  unchanged(await run(HTML_ORIGIN, { headers: { accept: "text/markdown;q=0" } })));
await check("Accept list that includes text/markdown converts", async () => {
  const o = await run(HTML_ORIGIN, { headers: { accept: "text/html, text/markdown;q=0.9" } });
  expect(o.body.includes("# Title"), `body ${o.body}`);
});
await check("Accept: text/markdown with a non-utf-8 charset: unchanged", async () =>
  unchanged(await run(HTML_ORIGIN, { headers: { accept: "text/markdown; charset=iso-8859-1" } })));
await check("origin HTML in a non-utf-8 charset: unchanged", async () =>
  unchanged(await run({ ...HTML_ORIGIN, headers: { "content-type": "text/html; charset=iso-8859-1" } }, { headers: MD }), HTML, "text/html; charset=iso-8859-1"));
await check("a non-HTML response is passed through unchanged", async () => {
  const body = '{"a":1}';
  const o = await run({ headers: { "content-type": "application/json" }, body }, { headers: MD });
  unchanged(o, body, "application/json");
});
await check("Vary: Convert is added when the origin sends none", async () => {
  expect(first((await run(HTML_ORIGIN, {})).headers["vary"]) === "Convert", "no Vary: Convert");
});
await check("Vary: Convert is merged with the origin's Vary", async () => {
  const o = await run({ ...HTML_ORIGIN, headers: { ...HTML_ORIGIN.headers, vary: "Accept-Encoding" } }, {});
  expect(first(o.headers["vary"]) === "Convert, Accept-Encoding", `vary ${first(o.headers["vary"])}`);
});
await check("Vary: * is left alone", async () => {
  const o = await run({ ...HTML_ORIGIN, headers: { ...HTML_ORIGIN.headers, vary: "*" } }, {});
  expect(first(o.headers["vary"]) === "*", `vary ${first(o.headers["vary"])}`);
});
await check("an existing Vary: Convert is not duplicated", async () => {
  const o = await run({ ...HTML_ORIGIN, headers: { ...HTML_ORIGIN.headers, vary: "Accept, convert" } }, {});
  expect(first(o.headers["vary"]) === "Accept, convert", `vary ${first(o.headers["vary"])}`);
});
await check("the origin gets Convert: markdown and no Accept-Encoding when markdown is asked for", async () => {
  const seen = seenByOrigin(await run("echo", { headers: { ...MD, "accept-encoding": "gzip" } }));
  expect(first(seen["convert"]) === "markdown", `convert ${first(seen["convert"])}`);
  expect(seen["accept-encoding"] === undefined, "accept-encoding forwarded");
});
await check("a client-supplied Convert header is removed before the origin sees it", async () => {
  const seen = seenByOrigin(await run("echo", { headers: { convert: "markdown", accept: "text/html", "accept-encoding": "gzip" } }));
  expect(seen["convert"] === undefined, `origin saw convert=${first(seen["convert"])}`);
  expect(first(seen["accept-encoding"]) === "gzip", "accept-encoding was touched without a markdown request");
});
await check("a client-supplied Convert header does not convert HTML on its own", async () =>
  unchanged(await run(HTML_ORIGIN, { headers: { convert: "markdown" } })));
// Not covered: an origin body that is not valid UTF-8 (the filter answers 500). The runner decodes
// the origin body to text before the response-body hook, so the invalid bytes never reach the filter.

console.log(`\n  ${total - failed}/${total} passed\n`);
process.exit(failed > 0 ? 1 : 0);
