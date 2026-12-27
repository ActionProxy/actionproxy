import { spawn, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { on, once } from 'node:events';
import fs from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { createInterface } from 'node:readline';
import { text } from 'node:stream/consumers';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const repositoryRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../..',
);
const corepack = process.platform === 'win32' ? 'corepack.cmd' : 'corepack';
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const expectedVersion = String(
  readJson(path.join(repositoryRoot, 'package.json')).version,
);
const expectedPackageMetadata = {
  'mcp-wrapper': {
    homepage: 'https://actionproxy.com/quickstart/',
    keywords: [
      'actionproxy',
      'ai-agents',
      'agent-security',
      'ai-governance',
      'approval-gateway',
      'audit',
      'human-in-the-loop',
      'mcp',
      'mcp-proxy',
      'mcp-server',
      'model-context-protocol',
      'tool-calling',
      'tool-governance',
    ],
  },
  'sdk-js': {
    homepage: 'https://actionproxy.com/quickstart/',
    keywords: [
      'actionproxy',
      'ai-agents',
      'agent-security',
      'ai-governance',
      'approval-gateway',
      'audit',
      'human-in-the-loop',
      'tool-calling',
      'tool-governance',
    ],
  },
} as const;
const expectedPackageFiles = [
  'LICENSE',
  'README.md',
  'dist/index.d.ts',
  'dist/index.js',
  'package.json',
];

describe('independently packed npm artifacts', () => {
  it('installs SDK and MCP tarballs into an isolated consumer and exercises their public surfaces', async () => {
    const temporaryRoot = fs.mkdtempSync(
      path.join(os.tmpdir(), 'actionproxy-package-consumer-'),
    );

    try {
      assertCanonicalPackageManifests();

      const artifactsDirectory = path.join(temporaryRoot, 'artifacts');
      const consumerDirectory = path.join(temporaryRoot, 'consumer');
      fs.mkdirSync(artifactsDirectory, { recursive: true, mode: 0o700 });
      fs.mkdirSync(consumerDirectory, { recursive: true, mode: 0o700 });

      const sdkTarball = path.join(
        artifactsDirectory,
        `actionproxy-sdk-js-${expectedVersion}.tgz`,
      );
      const mcpTarball = path.join(
        artifactsDirectory,
        `actionproxy-mcp-wrapper-${expectedVersion}.tgz`,
      );
      const yamlTarball = path.join(artifactsDirectory, 'yaml.tgz');
      const sdkReport = pack('@actionproxy/sdk-js', sdkTarball);
      const mcpReport = pack('@actionproxy/mcp-wrapper', mcpTarball);
      const npmCacheDirectory = path.join(temporaryRoot, 'npm-cache');
      const sdkNpmReport = npmPackDryRun('sdk-js', npmCacheDirectory);
      const mcpNpmReport = npmPackDryRun('mcp-wrapper', npmCacheDirectory);
      const yamlPackageRoot = path.dirname(
        createRequire(import.meta.url).resolve('yaml/package.json'),
      );
      run(corepack, ['pnpm', 'pack', '--out', yamlTarball], yamlPackageRoot);

      assertExactPackageInventory(sdkReport.files);
      assertExactPackageInventory(mcpReport.files);
      assertExactPackageInventory(sdkNpmReport.files);
      assertExactPackageInventory(mcpNpmReport.files);
      expect(sdkNpmReport.entryCount).toBe(5);
      expect(mcpNpmReport.entryCount).toBe(5);
      expect(
        mcpNpmReport.files.find(
          ({ path: filePath }) => filePath === 'dist/index.js',
        )?.mode,
      ).toBe(0o755);

      const configPath = path.join(consumerDirectory, 'actionproxy.mcp.yaml');
      fs.writeFileSync(
        configPath,
        [
          'actionproxy:',
          '  baseUrl: http://127.0.0.1:8787',
          '  requestedBy: packed-consumer@example.com',
          '  agentId: packed-consumer',
          'servers:',
          '  fixture:',
          `    command: ${JSON.stringify(process.execPath)}`,
          '    args: ["./fixture.mjs"]',
          '    stdioFraming: newline',
          '',
        ].join('\n'),
        'utf8',
      );
      fs.writeFileSync(
        path.join(consumerDirectory, 'package.json'),
        `${JSON.stringify(
          {
            name: 'actionproxy-isolated-package-consumer',
            version: '1.0.0',
            private: true,
            type: 'module',
            packageManager: 'pnpm@11.10.0',
            dependencies: {
              '@actionproxy/mcp-wrapper': `file:${mcpTarball}`,
              '@actionproxy/sdk-js': `file:${sdkTarball}`,
            },
          },
          null,
          2,
        )}\n`,
        'utf8',
      );
      fs.writeFileSync(
        path.join(consumerDirectory, 'pnpm-workspace.yaml'),
        [
          'packages:',
          '  - .',
          'overrides:',
          `  yaml: ${JSON.stringify(`file:${yamlTarball}`)}`,
          '',
        ].join('\n'),
        'utf8',
      );
      fs.writeFileSync(
        path.join(consumerDirectory, 'consumer.mjs'),
        consumerSource(),
        'utf8',
      );

      expect(
        run(corepack, ['pnpm', '--version'], consumerDirectory).stdout.trim(),
      ).toBe('11.10.0');

      run(
        corepack,
        [
          'pnpm',
          'install',
          '--offline',
          '--ignore-scripts',
          '--store-dir',
          path.join(temporaryRoot, 'pnpm-store'),
        ],
        consumerDirectory,
      );

      for (const packageName of [
        '@actionproxy/sdk-js',
        '@actionproxy/mcp-wrapper',
      ]) {
        const canonicalConsumerDirectory = fs.realpathSync(consumerDirectory);
        const canonicalRepositoryRoot = fs.realpathSync(repositoryRoot);
        const installedRoot = fs.realpathSync(
          path.join(consumerDirectory, 'node_modules', packageName),
        );
        expect(
          installedRoot.startsWith(`${canonicalConsumerDirectory}${path.sep}`),
        ).toBe(true);
        expect(
          installedRoot.startsWith(`${canonicalRepositoryRoot}${path.sep}`),
        ).toBe(false);
        assertInstalledManifest(packageName, installedRoot);
      }

      const sdkDeclarations = fs.readFileSync(
        path.join(
          consumerDirectory,
          'node_modules/@actionproxy/sdk-js/dist/index.d.ts',
        ),
        'utf8',
      );
      expect(sdkDeclarations).toContain('ActionProxyDecisionV1');
      expect(sdkDeclarations).toContain('runExternalAction');
      const mcpDeclarations = fs.readFileSync(
        path.join(
          consumerDirectory,
          'node_modules/@actionproxy/mcp-wrapper/dist/index.d.ts',
        ),
        'utf8',
      );
      expect(mcpDeclarations).toContain('ConfiguredMcpWrapperReportV1');
      expect(mcpDeclarations).toContain('runMcpWrapperCli');

      const consumer = run(
        process.execPath,
        ['consumer.mjs'],
        consumerDirectory,
      );
      expect(JSON.parse(consumer.stdout)).toEqual({
        mcpContract: 'actionproxy.tool-plane-report.v1',
        sdkCalls: 1,
        sdkOutcome: 'executed',
        unknownOutcome: true,
      });

      const binary = path.join(
        consumerDirectory,
        'node_modules',
        '.bin',
        process.platform === 'win32'
          ? 'actionproxy-mcp.cmd'
          : 'actionproxy-mcp',
      );
      expect(fs.existsSync(binary)).toBe(true);
      const doctor = run(
        binary,
        ['doctor', '--config', configPath, '--json'],
        consumerDirectory,
      );
      const report = JSON.parse(doctor.stdout) as {
        coverage?: string;
        mode?: string;
        ok?: boolean;
        version?: string;
      };
      expect(report).toMatchObject({
        coverage: 'configured_mcp_wrapper',
        mode: 'static',
        ok: true,
        version: 'actionproxy.tool-plane-report.v1',
      });
      // Exercise the installed CLI independently of the wrapper's own framing
      // helpers. The pipe closes after the requests, so a leaked child hangs.
      fs.writeFileSync(path.join(consumerDirectory, 'fixture.mjs'), `
        import { createInterface } from 'node:readline';
        for await (const line of createInterface({ input: process.stdin })) {
          const { id, method } = JSON.parse(line);
          if (id === undefined) continue;
          const result = method === 'initialize'
            ? { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'fixture', version: '1' } }
            : { tools: [{ name: 'fixture.search', inputSchema: { type: 'object' } }] };
          console.log(JSON.stringify({ id, jsonrpc: '2.0', result }));
        }
      `);
      const host = spawnSync(process.execPath, [
        'node_modules/@actionproxy/mcp-wrapper/dist/index.js', 'wrap', '--config', configPath,
      ], {
        cwd: consumerDirectory,
        encoding: 'utf8',
        timeout: 10_000,
        input: [
          '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"host","version":"1"}}}',
          '{"jsonrpc":"2.0","method":"notifications/initialized"}',
          '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
          '',
        ].join('\n'),
      });
      expect(host.error).toBeUndefined();
      expect(host.status, host.stderr).toBe(0);
      expect(host.stdout.endsWith('\n')).toBe(true);
      expect(host.stdout.trimEnd().split('\n').map((line) => JSON.parse(line))).toMatchObject([
        { id: 0, result: { protocolVersion: '2025-06-18' } },
        { id: 1, result: { tools: [{ name: 'fixture.search' }] } },
      ]);
      await verifyTunnelProfile(consumerDirectory);
    } finally {
      fs.rmSync(temporaryRoot, { force: true, recursive: true });
    }
  }, 120_000);
});

// Exercise the launcher's actual profile and its Content-Length demo child.
// Stand in for Docker, the newline IOTransport host and the local HTTP gateway.
async function verifyTunnelProfile(consumerDirectory: string) {
  const launcher = await import(new URL('../../../scripts/first-run.mjs', import.meta.url).href);
  const project = 'actionproxy-first-run-0123456789';
  const command = launcher.mcpCommand(project).split(' ') as string[];
  expect(command).toEqual([
    'docker', 'compose', '--project-name', project, '-f', 'docker-compose.yml',
    'exec', '-T', 'actionproxy', 'node', 'packages/mcp-wrapper/dist/index.js',
    'wrap', '--config', 'examples/chatgpt-tunnel/actionproxy.mcp.yaml',
  ]);
  const gateway = createServer();
  gateway.listen(0, '127.0.0.1');
  await once(gateway, 'listening');
  const address = gateway.address();
  if (!address || typeof address === 'string') throw new Error('Missing test gateway port');
  const signal = AbortSignal.timeout(10_000);
  const requests = on(gateway, 'request', { signal });
  const origin = randomUUID();
  const cli = path.join(consumerDirectory, 'node_modules/@actionproxy/mcp-wrapper/dist/index.js');
  const child = spawn(process.execPath, [cli, ...command.slice(11)], {
    cwd: repositoryRoot,
    env: {
      PATH: path.dirname(process.execPath),
      ACTIONPROXY_BASE_URL: `http://127.0.0.1:${address.port}`,
      ACTIONPROXY_QUICKSTART_ORIGIN_TOKEN: origin,
    },
    timeout: 10_000,
  });
  const closed = once(child, 'close');
  const stderr = text(child.stderr);
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const write = (method: string, id?: number, params?: object) =>
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  const read = async (id: number) => {
    const line = await lines.next();
    if (line.done) throw new Error(`Wrapper exited before reply ${id}: ${await stderr}`);
    const reply = JSON.parse(line.value);
    expect(reply).toMatchObject({ jsonrpc: '2.0', id, result: expect.any(Object) });
    return reply.result;
  };
  const request = async (url: string, method = 'POST') => {
    const [req, res] = (await requests.next()).value as [IncomingMessage, ServerResponse];
    expect([req.method, req.url]).toEqual([method, url]);
    expect(req.headers['x-actionproxy-quickstart-origin-token']).toBe(origin);
    const body = JSON.parse((await text(req)) || '{}');
    return { body, reply: (data: object) => res.end(JSON.stringify(data)) };
  };
  try {
    write('initialize', 0, {
      protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'fixture', version: '1' },
    });
    expect(await read(0)).toMatchObject({ protocolVersion: '2025-06-18', capabilities: { tools: {} } });
    write('notifications/initialized');
    write('tools/list', 1);
    expect((await read(1)).tools.map(({ name }: { name: string }) => name)).toEqual(launcher.EXPECTED_DEMO_TOOLS);

    const toolName = 'gmail.send_email';
    const input = { to: 'demo@example.invalid', subject: 'Test', body: 'Mock only' };
    write('tools/call', 2, { name: toolName, arguments: input });
    const submit = await request('/v1/mcp/tool-calls');
    expect(submit.body).toMatchObject({
      agentId: 'actionproxy-chatgpt-tunnel-demo', input, toolName,
      metadata: { mcpServer: 'chatgpt-tunnel-demo' },
    });
    const pending = { id: 'email', status: 'pending_approval', input };
    submit.reply({ ...pending, toolCall: pending, approval: { id: 'review', status: 'pending' } });
    const poll = await request('/v1/mcp/tool-calls/email', 'GET');
    // The pending call must not finish or block other protocol messages.
    write('ping', 3);
    expect(await read(3)).toEqual({});
    poll.reply({ ...pending, status: 'authorized', policyVersionHash: 'policy',
      result: { externalExecution: true, grant: { id: 'grant', policyVersionHash: 'policy' }, ok: true } });
    const consume = await request('/v1/execution-grants/grant/consume');
    expect(consume.body).toEqual({ input, toolName, policyVersionHash: 'policy', toolCallId: 'email' });
    const grant = {
      consumedAt: '2026-06-18T10:00:00.000Z',
      expiresAt: '2026-06-18T10:05:00.000Z',
      id: 'grant',
      inputHash: 'hash',
      policyVersionHash: 'policy',
      toolCallId: 'email',
      toolName,
    };
    consume.reply({ grant, ok: true });
    const outcome = await request('/v1/execution-grants/grant/outcome');
    expect(outcome.body.status).toBe('succeeded');
    outcome.reply({ grant, ok: true, toolCall: { ...pending, toolName, status: 'executed' } });
    const result = await read(2);
    expect(result).toEqual(outcome.body.result);
    expect(JSON.parse(result.content[0].text)).toMatchObject({ ok: true, tool: toolName, to: input.to });

    write('tools/call', 4, { name: 'dangerous.delete_customer', arguments: { customerId: 'test' } });
    const deny = await request('/v1/mcp/tool-calls');
    expect(deny.body.toolName).toBe('dangerous.delete_customer');
    deny.reply({ id: 'delete', status: 'blocked', decision: 'deny', toolCall: { id: 'delete', status: 'blocked' } });
    expect(await read(4)).toMatchObject({ isError: true, content: [{ text: expect.stringContaining('blocked') }] });
    child.stdin.end();
    expect(await closed).toEqual([0, null]);
  } finally {
    child.kill();
    await requests.return?.();
    gateway.closeAllConnections();
    gateway.close();
  }
}

interface PackReport {
  files: Array<{ path: string }>;
  name: string;
  version: string;
}

interface NpmPackReport extends PackReport {
  entryCount: number;
  files: Array<{ mode: number; path: string }>;
}

function pack(packageName: string, outputPath: string): PackReport {
  const result = run(
    corepack,
    ['pnpm', '--filter', packageName, 'pack', '--out', outputPath, '--json'],
    repositoryRoot,
  );
  const jsonStart = result.stdout.lastIndexOf('\n{');
  if (jsonStart === -1) {
    throw new Error(
      `pnpm pack did not return its JSON report:\n${result.stdout}`,
    );
  }
  const report = JSON.parse(result.stdout.slice(jsonStart + 1)) as PackReport;
  expect(report.name).toBe(packageName);
  expect(report.version).toBe(expectedVersion);
  expect(fs.existsSync(outputPath)).toBe(true);
  return report;
}

function npmPackDryRun(
  packageDirectory: string,
  npmCacheDirectory: string,
): NpmPackReport {
  const result = run(
    npm,
    ['pack', '--dry-run', '--json'],
    path.join(repositoryRoot, 'packages', packageDirectory),
    { npm_config_cache: npmCacheDirectory },
  );
  const jsonStart = result.stdout.lastIndexOf('\n[');
  if (jsonStart === -1 && !result.stdout.startsWith('[')) {
    throw new Error(
      `npm pack --dry-run did not return its JSON report:\n${result.stdout}`,
    );
  }
  const reports = JSON.parse(
    result.stdout.slice(jsonStart === -1 ? 0 : jsonStart + 1),
  ) as NpmPackReport[];
  expect(reports).toHaveLength(1);
  const report = reports[0];
  if (!report) {
    throw new Error('npm pack --dry-run returned an empty JSON report');
  }
  expect(report.name).toBe(`@actionproxy/${packageDirectory}`);
  expect(report.version).toBe(expectedVersion);
  return report;
}

function assertExactPackageInventory(files: Array<{ path: string }>): void {
  const actual = files
    .map(({ path: filePath }) => filePath)
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
  expect(actual).toEqual(expectedPackageFiles);
  expect(new Set(actual).size).toBe(5);
}

function assertCanonicalPackageManifests(): void {
  for (const packageName of ['sdk-js', 'mcp-wrapper']) {
    const workspacePath = path.join(
      repositoryRoot,
      'packages',
      packageName,
      'package.json',
    );
    const workspace = readJson(workspacePath);
    const publicCanonicalPath = path.join(
      repositoryRoot,
      'scripts/public-repo',
      `${packageName}.package.json`,
    );
    if (fs.existsSync(publicCanonicalPath)) {
      expect(
        Buffer.compare(
          fs.readFileSync(publicCanonicalPath),
          fs.readFileSync(workspacePath),
        ),
      ).toBe(0);
      expect(readJson(publicCanonicalPath)).toEqual(workspace);
    }
    expect(workspace.private).toBeUndefined();
    expect(workspace.version).toBe(expectedVersion);
    expect(workspace.files).toEqual(['dist']);
    expect(workspace.engines).toEqual({ node: '>=24.23.0 <25' });
    expect(workspace.repository).toEqual({
      type: 'git',
      url: 'git+https://github.com/ActionProxy/actionproxy.git',
      directory: `packages/${packageName}`,
    });
    expect(workspace.homepage).toBe(
      expectedPackageMetadata[
        packageName as keyof typeof expectedPackageMetadata
      ].homepage,
    );
    expect(workspace.bugs).toEqual({
      url: 'https://github.com/ActionProxy/actionproxy/issues',
    });
    expect(workspace.keywords).toEqual(
      expectedPackageMetadata[
        packageName as keyof typeof expectedPackageMetadata
      ].keywords,
    );
    expect(workspace.publishConfig).toEqual({
      access: 'public',
      registry: 'https://registry.npmjs.org/',
    });
    expect(workspace.scripts?.prepack).toBe('npm run build');
    expect(
      Buffer.compare(
        fs.readFileSync(path.join(repositoryRoot, 'LICENSE')),
        fs.readFileSync(
          path.join(repositoryRoot, 'packages', packageName, 'LICENSE'),
        ),
      ),
    ).toBe(0);
    const readme = fs.readFileSync(
      path.join(repositoryRoot, 'packages', packageName, 'README.md'),
      'utf8',
    );
    expect(readme).toContain(
      'https://github.com/ActionProxy/actionproxy/issues',
    );
    expect(readme).toContain(
      'https://github.com/ActionProxy/actionproxy/security/policy',
    );
  }
}

function assertInstalledManifest(
  packageName: string,
  installedRoot: string,
): void {
  const manifest = readJson(path.join(installedRoot, 'package.json'));
  expect(manifest.name).toBe(packageName);
  expect(manifest.version).toBe(expectedVersion);
  expect(manifest.private).toBeUndefined();
  expect(manifest.files).toEqual(['dist']);
  expect(manifest.engines).toEqual({ node: '>=24.23.0 <25' });
  expect(manifest.publishConfig).toEqual({
    access: 'public',
    registry: 'https://registry.npmjs.org/',
  });
  expect(fs.existsSync(path.join(installedRoot, 'README.md'))).toBe(true);
  expect(fs.existsSync(path.join(installedRoot, 'LICENSE'))).toBe(true);
  expect(fs.existsSync(path.join(installedRoot, 'dist/index.js'))).toBe(true);
  expect(fs.existsSync(path.join(installedRoot, 'dist/index.d.ts'))).toBe(true);
  expect(fs.existsSync(path.join(installedRoot, 'src'))).toBe(false);
}

function readJson(filePath: string): Record<string, any> {
  return JSON.parse(fs.readFileSync(filePath, 'utf8')) as Record<string, any>;
}

function run(
  command: string,
  args: string[],
  cwd: string,
  environment: Record<string, string | undefined> = {},
): { stderr: string; stdout: string } {
  const result = spawnSync(command, args, {
    cwd,
    encoding: 'utf8',
    env: {
      ...process.env,
      NODE_PATH: undefined,
      npm_config_audit: 'false',
      npm_config_fund: 'false',
      ...environment,
    },
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    const detail = [
      result.error?.message,
      result.stderr,
      result.stdout,
      `exit ${String(result.status)}`,
    ]
      .filter(Boolean)
      .join('\n');
    throw new Error(`${command} ${args.join(' ')} failed: ${detail}`);
  }
  return { stderr: result.stderr, stdout: result.stdout };
}

function consumerSource(): string {
  return `import assert from 'node:assert/strict';
import {
  ActionProxyClient,
  ActionProxyExternalActionError,
  runExternalAction,
} from '@actionproxy/sdk-js';
import {
  TOOL_PLANE_REPORT_VERSION,
  loadMcpWrapperConfig,
} from '@actionproxy/mcp-wrapper';

const requests = [];
let currentFlow = 'success';
let downstreamCalls = 0;
const toolCall = () => ({
  decision: 'allow',
  id: 'tc_' + currentFlow,
  input: { customerId: 'cus_123' },
  policyVersionHash: 'policy_v1',
  result: { grant: { id: 'grant_' + currentFlow } },
  status: 'authorized',
  toolName: 'crm.update_customer',
});
const json = (body, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  text: async () => JSON.stringify(body),
});
const client = new ActionProxyClient({
  baseUrl: 'http://127.0.0.1:8787',
  fetch: async (url, init = {}) => {
    const route = new URL(url).pathname;
    const body = init.body ? JSON.parse(init.body) : undefined;
    requests.push({ body, method: init.method ?? 'GET', route });
    if (route === '/v1/tool-calls' && init.method === 'POST') {
      return json({ id: toolCall().id, status: 'authorized', toolCall: toolCall() });
    }
    if (route === '/v1/tool-calls/' + toolCall().id) return json(toolCall());
    const grant = {
      consumedAt: '2026-06-18T10:00:00.000Z',
      expiresAt: '2026-06-18T10:05:00.000Z',
      id: 'grant_' + currentFlow,
      inputHash: 'hash',
      policyVersionHash: 'policy_v1',
      toolCallId: toolCall().id,
      toolName: toolCall().toolName,
    };
    if (route.endsWith('/consume')) return json({ grant, ok: true });
    if (route.endsWith('/outcome')) {
      return json({ grant, ok: true, toolCall: { ...toolCall(), status: body.status === 'succeeded' ? 'executed' : 'failed' } });
    }
    return json({ error: 'unexpected_route' }, 404);
  },
});

const succeeded = await runExternalAction({
  agentId: 'packed-consumer',
  client,
  execute: async (input) => {
    downstreamCalls += 1;
    return { updatedCustomerId: input.customerId };
  },
  idempotencyKey: 'packed-consumer-success',
  input: { customerId: 'cus_123' },
  reason: 'Exercise the packed SDK external-runner boundary.',
  requestedBy: 'packed-consumer@example.com',
  toolName: 'crm.update_customer',
});
assert.equal(succeeded.toolCall.status, 'executed');
assert.equal(downstreamCalls, 1);

currentFlow = 'unknown';
let unknownOutcome = false;
try {
  await runExternalAction({
    agentId: 'packed-consumer',
    client,
    execute: async () => {
      throw new Error('ambiguous provider response');
    },
    idempotencyKey: 'packed-consumer-unknown',
    input: { customerId: 'cus_123' },
    reason: 'Prove ambiguous outcomes do not become success.',
    requestedBy: 'packed-consumer@example.com',
    toolName: 'crm.update_customer',
  });
} catch (error) {
  assert.ok(error instanceof ActionProxyExternalActionError);
  unknownOutcome = true;
}
assert.equal(requests.at(-1).body.status, 'unknown_outcome');
assert.equal(requests.filter(({ route }) => route.endsWith('/consume')).length, 2);

const config = loadMcpWrapperConfig('./actionproxy.mcp.yaml', {});
assert.equal(config.actionproxy.baseUrl, 'http://127.0.0.1:8787');
assert.equal(config.servers.fixture.command, process.execPath);

process.stdout.write(JSON.stringify({
  mcpContract: TOOL_PLANE_REPORT_VERSION,
  sdkCalls: downstreamCalls,
  sdkOutcome: succeeded.toolCall.status,
  unknownOutcome,
}));
`;
}
