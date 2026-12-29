In CDN resource configuration assign the application to both `On request headers` and `On request body`, and leave `interrupt_on_error` enabled for both (the default): with it disabled, a request on which the application fails is forwarded to the origin unchecked. The headers hook reads a `query` in the URL (including a `HEAD`, or a `POST` with `X-HTTP-Method-Override: GET`), so a deployment that only has `On request body` leaves those requests unchecked. If you are upgrading from a version that asked for `On request body` only, add `On request headers`.

Set `ENDPOINT` to the path of your GraphQL endpoint (default `/graphql`). Every request to this path, or to a path below it such as `/graphql/x`, is inspected: the body of any request that has one, and the `query` in the URL of any request. Other paths pass through. The path is matched after normalisation, so variants such as `/graphql?x=1`, `/graphql/` or `/GraphQL` are inspected too.

Enable the checks you need — any limit left unset is not enforced:

- `MAX_BODY_SIZE` — maximum request body size, in bytes
- `MAX_QUERY_DEPTH` — maximum query nesting depth (the same value also caps how many times one field may repeat directly on a single level; repeats inside separate fragments are counted separately)
- `MAX_BATCH_SIZE` — maximum number of queries in a JSON batch request
- `MAX_VALUE_SIZE` — maximum size, in bytes, of any string field argument or variable value
- `BLOCKED_FIELDS` — comma-separated field names to reject, e.g. `__schema,__type` to disable introspection
- `BLOCK_DEBUG` — set to `true` to reject a literal `debug: true` field argument or a top-level `"debug": true` variable

Supported request content types are `application/json` (single or batch), `application/graphql` and `application/x-www-form-urlencoded`. Requests with another content type, with a charset other than `utf-8`, or that cannot be parsed, are rejected with `400`; requests that fail a check are rejected with `403`. The `X-Reject-Reason` response header gives a generic reason; the detailed reason is written to the application log.

Template source is available here: [FastEdge-templates/graphql-protection](https://github.com/G-Core/FastEdge-templates/tree/main/graphql-protection)
