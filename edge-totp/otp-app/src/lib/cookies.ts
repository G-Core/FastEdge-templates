import type { Context } from "hono";

/**
 * Append a Set-Cookie header to a Hono context.
 * Uses c.header(..., { append: true }) so multiple cookies can be set in one
 * response.
 */
export function appendCookie(
  c: Context,
  name: string,
  value: string,
  opts: {
    maxAge: number;
    path?: string;
    httpOnly?: boolean;
    secure?: boolean;
    sameSite?: "Lax" | "Strict" | "None";
  },
): void {
  const path = opts.path ?? "/";
  const parts = [`${name}=${value}`, `Path=${path}`, `Max-Age=${opts.maxAge}`];
  if (opts.httpOnly !== false) parts.push("HttpOnly");
  if (opts.secure !== false) parts.push("Secure");
  parts.push(`SameSite=${opts.sameSite ?? "Lax"}`);
  c.header("Set-Cookie", parts.join("; "), { append: true });
}

/**
 * The value of cookie `name`, or `undefined` unless the header carries it exactly
 * once. A sibling subdomain can add a second cookie of the same name and choose
 * which one arrives first, so neither is trusted.
 */
export function singleCookie(header: string, name: string): string | undefined {
  const values = header
    .split(";")
    .map((pair) => pair.trim())
    .filter((pair) => pair.startsWith(`${name}=`))
    .map((pair) => pair.slice(name.length + 1));
  return values.length === 1 && values[0] ? values[0] : undefined;
}
