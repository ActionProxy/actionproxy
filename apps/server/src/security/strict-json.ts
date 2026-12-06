/** Reject ambiguous duplicate members (including escaped names), invalid UTF-8 and deep nesting. */
export function parseStrictJson(raw: string | Buffer, maxBytes: number): unknown {
  const bytes = typeof raw === 'string' ? Buffer.from(raw) : raw;
  if (bytes.length > maxBytes) throw new Error('JSON input exceeds its size limit.');
  const source = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  // JSON.parse remains the syntax authority. This pass only detects duplicate names and depth.
  const parsed: unknown = JSON.parse(source);
  let cursor = 0;
  const whitespace = () => { while (/\s/u.test(source[cursor] ?? '') && cursor < source.length) cursor++; };
  const string = (): string => {
    const start = cursor++;
    while (cursor < source.length) {
      const char = source[cursor++];
      if (char === '\\') cursor++;
      else if (char === '"') return JSON.parse(source.slice(start, cursor)) as string;
    }
    throw new Error('Invalid JSON string.');
  };
  const value = (depth: number): void => {
    if (depth > 32) throw new Error('JSON nesting limit exceeded.');
    whitespace();
    if (source[cursor] === '{') {
      cursor++;
      whitespace();
      const names = new Set<string>();
      if (source[cursor] !== '}') {
        while (true) {
          whitespace();
          const name = string();
          if (names.has(name)) throw new Error('Duplicate JSON member.');
          names.add(name);
          whitespace();
          cursor++; // colon; syntax already checked by JSON.parse
          value(depth + 1);
          whitespace();
          if (source[cursor] !== ',') break;
          cursor++;
        }
      }
      cursor++;
    } else if (source[cursor] === '[') {
      cursor++;
      whitespace();
      if (source[cursor] !== ']') {
        while (true) {
          value(depth + 1);
          whitespace();
          if (source[cursor] !== ',') break;
          cursor++;
        }
      }
      cursor++;
    } else if (source[cursor] === '"') string();
    else while (cursor < source.length && !/[\s,\]}]/u.test(source[cursor]!)) cursor++;
  };
  value(0);
  return parsed;
}
