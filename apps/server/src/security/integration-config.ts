import fs from 'node:fs';
import path from 'node:path';

// A profile is always one direct child of the configured directory.
export function isMcpProfileId(value: unknown): value is string {
  return typeof value === 'string' && value !== '.' && value !== '..' &&
    value.length >= 1 && value.length <= 80 && !/[^A-Za-z0-9._-]/u.test(value);
}

export function mcpProfileYamlPath(root: string, id: string): string {
  if (!isMcpProfileId(id)) throw new Error('Invalid MCP profile ID.');
  const directory = path.resolve(root, id);
  if (path.dirname(directory) !== path.resolve(root)) throw new Error('Invalid MCP profile directory.');
  return path.join(directory, 'actionproxy.mcp.yaml');
}

export function writeMcpProfileYaml(root: string, id: string, yaml: string): void {
  const target = mcpProfileYamlPath(root, id);
  const directory = path.dirname(target);
  fs.mkdirSync(directory, { recursive: true });
  if (!fs.lstatSync(directory).isDirectory() ||
      path.dirname(fs.realpathSync(directory)) !== fs.realpathSync(root)) {
    throw new Error('Invalid MCP profile directory.');
  }
  const { O_CREAT, O_WRONLY, O_TRUNC, O_NOFOLLOW } = fs.constants;
  const file = fs.openSync(target, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW, 0o600);
  try {
    fs.writeFileSync(file, yaml, 'utf8');
  } finally {
    fs.closeSync(file);
  }
}

export function trimTrailingSlash(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end--;
  return value.slice(0, end);
}
