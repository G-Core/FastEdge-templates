/**
 * The value of cookie `name`, or `null` unless the header carries it exactly
 * once. A sibling subdomain can add a second cookie of the same name and choose
 * which one arrives first, so neither is trusted.
 */
export function singleCookie(header: string, name: string): string | null {
  const values = header
    .split(";")
    .map((pair) => pair.trim())
    .filter((pair) => pair.startsWith(`${name}=`))
    .map((pair) => pair.slice(name.length + 1));
  return values.length === 1 && values[0] ? values[0] : null;
}
