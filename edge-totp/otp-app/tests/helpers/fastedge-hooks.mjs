// Node resolve hook: maps the `fastedge::*` platform specifiers to in-memory
// mocks (tests/helpers/fastedge-mocks.mjs) so the real handler can run under node:test.
export async function resolve(specifier, context, next) {
  if (specifier.startsWith("fastedge::")) {
    return {
      url: new URL(`./fastedge-mocks.mjs?m=${specifier.slice(10)}`, import.meta.url).href,
      shortCircuit: true,
    };
  }
  return next(specifier, context);
}
