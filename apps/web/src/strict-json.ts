import type { JsonObject } from "./types";

export function parseJsonObject(
  source: string,
  field = "Input",
): { ok: true; value: JsonObject } | { error: string; ok: false } {
  try {
    // JSON.parse keeps only the last value of repeated fields. Each colon
    // outside a string must correspond to one retained object member.
    let fields = 0;
    let quoted = false;
    for (let i = 0; i < source.length; i++) {
      if (quoted && source[i] === "\\") i++;
      else if (source[i] === '"') quoted = !quoted;
      else if (!quoted && source[i] === ":") fields++;
    }
    let outOfRange = false;
    const value = JSON.parse(
      source,
      (_key, item: unknown, context?: { source?: string }) => {
        if (item && typeof item === "object" && !Array.isArray(item))
          fields -= Object.keys(item).length;
        if (
          typeof item === "number" &&
          (!Number.isFinite(item) ||
            (Number.isInteger(item) && !Number.isSafeInteger(item)) ||
            (item === 0 && /^-?[0.]*[1-9]/u.test(context?.source ?? "")))
        )
          outOfRange = true;
        return item;
      },
    ) as unknown;
    if (fields)
      return { error: `${field} JSON contains duplicate keys.`, ok: false };
    if (outOfRange)
      return {
        error: `A number in the ${field.toLowerCase()} is out of range.`,
        ok: false,
      };
    if (!value || typeof value !== "object" || Array.isArray(value))
      return { error: `${field} JSON must be an object.`, ok: false };
    return { ok: true, value: value as JsonObject };
  } catch {
    return { error: `${field} JSON is invalid.`, ok: false };
  }
}
