# graphql-protection FastEdge Template

Proxy-Wasm template that inspects GraphQL requests at the edge and rejects abusive queries — excessive depth, oversized batches, huge string values, blocked fields (e.g. introspection) — before they reach the origin.

[![Deploy Now](../assets/button_deploy-now.png)](https://portal.gcore.com/fastedge/create-template-app/132)

## What It Does

The filter runs in two hooks, and the application must be attached to both: **On request headers** (reads the `query` in the URL) and **On request body** (buffers the body). For requests whose path is `ENDPOINT` or lies below it (see [Endpoint matching](#endpoint-matching)), it parses the GraphQL and applies the configured checks. Other requests pass through untouched. Attaching only the body hook leaves a `HEAD` or method-override request with a URL `query` unchecked; if you are upgrading from a deployment that used the body hook alone, add the headers hook.

Supported request encodings (by `Content-Type`):

- `application/json` — single `{"query", "variables"}` object or a batch array of them
- `application/graphql` — raw query document
- `application/x-www-form-urlencoded` — `query` and optional `variables` form fields

Content types are matched case-insensitively. Any other content type on the endpoint is rejected with `400`. The body is always read as UTF-8, so a `charset` parameter that names anything other than `utf-8` is rejected with `400` as well.

`variables` sent as a JSON-encoded string (accepted by some GraphQL servers) are decoded before checking.

## Configuration

Behavior is controlled through environment variables. Every limit is optional; unset means not enforced.

| Variable | Description |
| --- | --- |
| `ENDPOINT` | Request path to inspect, together with every path below it (`/graphql/...`). Default `/graphql` (also used when set to an empty value). |
| `MAX_BODY_SIZE` | Maximum request body size in bytes. For a `GET` it caps the URL query string instead; the URL of other methods is not capped. |
| `MAX_QUERY_DEPTH` | Maximum selection-set nesting depth (fragment spreads are followed, with a cycle guard). The same value caps how many times one field name may appear directly on a single selection level (see Notes). |
| `MAX_BATCH_SIZE` | Maximum number of operations in a JSON batch array. |
| `MAX_VALUE_SIZE` | Maximum size in bytes of any string literal field argument or string variable value (nested lists/objects included). |
| `BLOCKED_FIELDS` | Comma-separated field names rejected anywhere in the document, e.g. `__schema,__type`. Matched on the field name, so aliases do not bypass it. |
| `BLOCK_DEBUG` | When exactly `true`, rejects a literal field argument `debug: true` (not `debug: $var`) or a top-level variable `"debug": true`. |

## Responses

| Status | When |
| --- | --- |
| `400` | Body is not valid UTF-8 / JSON / GraphQL, `query` is missing, `variables` is not valid JSON, a form field or a JSON key is repeated, a JSON request key is not ASCII or differs from `query`, `variables`, `operationName` or `extensions` only by case, the document has a block string together with a non-ASCII character, the document nests `{` / `[` more than 200 deep, or the content type or its charset is unsupported. `X-Reject-Reason: Invalid GraphQL request`. |
| `403` | `MAX_BODY_SIZE` is exceeded (`X-Reject-Reason: Request body size exceeds limit`) or any other configured check fails (`X-Reject-Reason: GraphQL request blocked`). |
| `500` | A limit (`MAX_BODY_SIZE`, `MAX_QUERY_DEPTH`, `MAX_BATCH_SIZE`, `MAX_VALUE_SIZE`) is set to something that is not a non-negative integer. Requests to the endpoint are refused rather than left unchecked; fix the value. A blank value means "not set". `X-Reject-Reason: Server misconfigured`. |

`X-Reject-Reason` is deliberately generic so it doesn't reveal the configured limits. The detailed reason is written to the app log.

## Endpoint matching

The CDN passes the request path to the filter un-normalised, with the query string attached. To stop variants from skipping inspection, both the request path and `ENDPOINT` are normalised before comparing: the query string is dropped, percent-encoding is decoded, anything after `;`, `?`, `#`, a NUL, a space or another control character within a segment is removed (`/api;v=1/graphql` → `/api/graphql`, `/x%3F/../graphql` → `/graphql`), `\` is treated as `/`, empty, `.` and `..` segments are resolved, a trailing slash is removed, and the result is lower-cased. `.`/`..` segments are also resolved before decoding, and the path is read at every decode depth (an origin may decode it once, twice or more, which changes where `%252f` splits). A path whose meaning depends on the origin is inspected without guessing which way it reads: any control character after decoding (an origin may end the path there, drop it or keep it as a segment), an encoded `?` or `#` (an origin that decodes before it splits the query ends the path there), or a `.`/`..` segment next to a space, `;` or `\` (an origin may trim, strip or keep it before resolving the dots), so `/graphql/a/%00/../..`, `/graphql%3Fx=1&pad=/y` and `/graphql/a/%20/%2e%2e;v=1/%2e%2e` are inspected. For a request that carries an encoded `?` in its path, the query is also read the way an origin that decodes before splitting would read it (everything after the encoded `?`, a later literal `?` included), and each reading is inspected. A path that is still changing after eight decodes is more than any origin performs: it is treated as the endpoint and a request to it is refused with 400. So `/graphql?x=1`, `/graphql/`, `//graphql`, `/GraphQL`, `/%67raphql` and `/api/../graphql` are all inspected as `/graphql`.

A path below the endpoint is inspected as well: an origin that mounts its GraphQL handler on a prefix (Express `app.use("/graphql", ...)`) serves `/graphql/x` with the same handler. Only whole segments count, so `/graphql-v2` is a different path. `ENDPOINT=/` therefore inspects every path.

This matches more broadly than most origins route. That is intentional: an extra match only means a request body gets inspected. The cost is that a request with a body to anything else below the endpoint (an upload at `/graphql/upload`, say) is read as GraphQL and refused with `400`; serve such a route from a path outside `ENDPOINT`.

## Notes

- Every method is inspected: the `query`/`variables` of a `GET` come from the URL, and any request that carries a body (`POST`, `PUT`, `PATCH`, or a `GET` with a body that an origin or `X-HTTP-Method-Override` might act on) has its body inspected. The `query` in the URL is read for every method, so a `HEAD`, or a `POST` with `X-HTTP-Method-Override: GET`, cannot carry a query unchecked. A bodyless request without a `query` in the URL is passed through.
- Repeated `query` or `variables` fields in a form body are rejected, since origins disagree on which one wins. For the same reason a JSON body that repeats a key in any object, at any depth, is rejected.
- A JSON request key that differs from `query`, `variables`, `operationName` or `extensions` only by case (`Query`), or that is not ASCII, is rejected. Go's `encoding/json` matches keys without regard to case and takes the last match, so it would run a `Query` the filter never looked at. Other extra keys are ignored.
- A document that has a block string (`"""`) and a non-ASCII character anywhere is rejected: such input can make the GraphQL parser fail. Send that text as a variable or in an ordinary string instead.
- A document that nests `{` and `[` more than 200 levels deep is rejected, whatever `MAX_QUERY_DEPTH` is set to (the full introspection query nests 13 deep). The GraphQL parser is recursive and a few thousand levels exhaust its stack. Brackets inside strings and comments are not counted. A block string that contains four or more `"` in a row is rejected too, because the count cannot tell where it ends.
- Leave `interrupt_on_error` enabled (the default) for both hooks on the CDN resource and on every rule that attaches this application. With it disabled, a request on which the application fails is forwarded to the origin unchecked.
- Double percent-encoding (`%2567`) is decoded only once.
- The per-level field repetition cap counts each inline fragment separately and does not count fields reached through named fragment spreads, so repeats can be spread across fragments.
- `MAX_VALUE_SIZE` checks field arguments, variables and variable default values, not directive arguments (e.g. a string passed to a custom `@directive(...)`).

## Testing

Black-box tests drive the compiled wasm through [`@gcoredev/fastedge-test`](https://www.npmjs.com/package/@gcoredev/fastedge-test):

```bash
pnpm install
cargo build --release
pnpm test
```
