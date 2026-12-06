/** Measured comparative experiment, not a production SLO or a constant-time claim. */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { setImmediate } from 'node:timers/promises';
import { buildApp } from '../../apps/server/src/app';
import { syntheticFixture } from './fixture';

async function main(): Promise<void> {
  const iterations = Number(process.env.PQC_BENCH_ITERATIONS ?? 1000);
  assert.ok(Number.isInteger(iterations) && iterations >= 100 && iterations <= 100000);
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-pqc-bench-'));
  const fixture = syntheticFixture(directory);
  fixture.config.auth!.pqc = { ...fixture.config.auth!.pqc!, profile: 'migration', allowedAlgorithms: ['RS256', 'ML-DSA-65'], jwksSha384: undefined };
  fixture.config.auth!.oidc.jwksJson = JSON.stringify({ keys: [JSON.parse(fixture.jwks).keys[0], { ...fixture.rsa.publicKey.export({ format: 'jwk' }), kid: 'synthetic-rsa', alg: 'RS256', use: 'sig' }] });
  const app = await buildApp(fixture.config);
  const results: unknown[] = [];
  try {
    for (const claimPaddingBytes of [256, 4096]) for (const concurrency of [1, 32]) for (const algorithm of ['RS256', 'ML-DSA-65']) for (const valid of [true, false]) {
      let token = fixture.token('synthetic-agent', { padding: 'x'.repeat(claimPaddingBytes) }, algorithm === 'RS256');
      if (!valid) {
        const parts = token.split('.'); const signature = Buffer.from(parts[2]!, 'base64url'); signature[17] = signature[17]! ^ 1;
        token = `${parts[0]}.${parts[1]}.${signature.toString('base64url')}`;
      }
      const expected = valid ? 200 : 401;
      const request = async () => {
        const started = performance.now();
        const response = await app.inject({ method: 'GET', url: '/v1/me', headers: { authorization: `Bearer ${token}` } });
        assert.equal(response.statusCode, expected);
        return performance.now() - started;
      };
      for (let warmup = 0; warmup < 50; warmup++) await request();
      const before = process.memoryUsage();
      const latencies: number[] = []; const start = performance.now();
      let peakRss = before.rss;
      for (let completed = 0; completed < iterations; completed += concurrency) {
        latencies.push(...await Promise.all(Array.from({ length: Math.min(concurrency, iterations - completed) }, request)));
        // Injection resolves in microtasks; yield like real network I/O so request cleanup can run.
        await setImmediate();
        peakRss = Math.max(peakRss, process.memoryUsage().rss);
      }
      const elapsedMs = performance.now() - start;
      latencies.sort((a, b) => a - b);
      results.push({ algorithm, valid, claimPaddingBytes, tokenBytes: Buffer.byteLength(token), concurrency, iterations,
        requestsPerSecond: Math.round(iterations * 1000 / elapsedMs), p50Ms: +latencies[Math.floor(iterations * .50)]!.toFixed(3),
        p95Ms: +latencies[Math.floor(iterations * .95)]!.toFixed(3), rssBeforeMiB: +(before.rss / 1048576).toFixed(1), peakRssMiB: +(peakRss / 1048576).toFixed(1),
        heapAfterMiB: +(process.memoryUsage().heapUsed / 1048576).toFixed(1) });
    }
    console.log(JSON.stringify({ version: 'actionproxy.pqc-benchmark.v1', measuredAt: new Date().toISOString(),
      node: process.versions.node, openssl: process.versions.openssl, platform: process.platform, arch: process.arch,
      execArgv: process.execArgv.filter((arg) => arg.startsWith('--max-old-space-size')), cpu: os.cpus()[0]?.model, cpuCount: os.cpus().length, memoryGiB: +(os.totalmem() / 2 ** 30).toFixed(1),
      method: 'Fastify injection into /v1/me; shared migration verifier, warmup50; no network, TLS, IdP, or GC forcing; one event-loop yield per concurrent batch',
      budget: 'No authentication SLO specified; comparative measurement only.', results }, null, 2));
  } finally { await app.close(); fs.rmSync(directory, { recursive: true, force: true }); }
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'PQC reference command failed.');
  process.exitCode = 1;
});
