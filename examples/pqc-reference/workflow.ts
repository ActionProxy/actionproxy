/** Reproducible local authorization proof. All identities and actions are synthetic. */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import https from 'node:https';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { buildApp } from '../../apps/server/src/app';
import { signAuditCheckpoint, auditCheckpointAnchor, verifyAuditCheckpoint, type AuditExportRecord } from '../../apps/server/src/security/audit-checkpoints';
import { syntheticFixture } from './fixture';

async function main(): Promise<void> {
  const { startTlsProxy, createTestCertificate, TLS_GROUP } = await import('./tls.mjs');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-pqc-workflow-'));
  const external = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-pqc-anchor-'));
  const fixture = syntheticFixture(directory);
  const app = await buildApp(fixture.config);
  const agent = fixture.token();
  const approver = fixture.token('synthetic-approver');
  const transportEnabled = process.argv.includes('--tls');
  const certificate = transportEnabled ? createTestCertificate(directory) : undefined;
  const proxy = transportEnabled ? await startTlsProxy({ target: await app.listen({ host: '127.0.0.1', port: 0 }), ...certificate! }) : undefined;
  if (proxy) fixture.config.mcp!.streamableHttp!.resourceUrl = `${proxy.url}/mcp`;
  const groups = new Set<string>();
  async function request(options: { method: 'GET' | 'POST'; url: string; payload?: Record<string, unknown>; headers: Record<string, string> }) {
    if (!proxy) return app.inject(options);
    return new Promise<{ statusCode: number; body: string; headers: Record<string, string | string[] | undefined>; json(): any }>((resolve, reject) => {
      const body = options.payload === undefined ? undefined : JSON.stringify(options.payload);
      const req = https.request(new URL(options.url, proxy.url), { method: options.method, ca: certificate!.cert, rejectUnauthorized: true,
        ecdhCurve: TLS_GROUP, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', agent: false,
        headers: { ...options.headers, ...(body === undefined ? {} : { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) }) } }, (response) => {
        const chunks: Buffer[] = []; response.on('data', (chunk) => chunks.push(chunk)); response.on('end', () => {
          const text = Buffer.concat(chunks).toString(); resolve({ statusCode: response.statusCode!, body: text, headers: response.headers, json: () => JSON.parse(text) });
        });
      });
      req.on('socket', (socket: any) => socket.once('secureConnect', () => groups.add(socket.getEphemeralKeyInfo().name)));
      req.on('error', reject); req.end(body);
    });
  }
  async function call(method: 'GET' | 'POST', url: string, payload?: unknown, bearer = agent, expected = 200) {
    const response = await request({ method, url, ...(payload === undefined ? {} : { payload: payload as Record<string, unknown> }), headers: { authorization: `Bearer ${bearer}` } });
    assert.equal(response.statusCode, expected, `${method} ${url}: ${response.statusCode} ${response.body}`);
    return response.json();
  }
  try {
    await call('POST', '/v1/approvers/users', { displayName: 'Synthetic Approver', principalId: 'synthetic-approver', defaultApprover: true }, approver, 201);
    const input = { message: 'Synthetic locally executed action' };
    const proposal = { agentId: 'synthetic-agent', toolName: 'reference.append', input, reason: 'PQC authorization integration proof', metadata: { actionproxyExecution: 'external' } };
    await call('POST', '/v1/tool-calls', proposal, fixture.token('forged-classical', {}, true), 401);
    const submitted = await call('POST', '/v1/tool-calls', proposal);
    assert.equal(submitted.status, 'pending_approval');
    const id = submitted.approval.id;
    const review = await call('GET', `/v1/approvals/${id}/review`, undefined, approver);
    await call('POST', `/v1/approvals/${id}/approve`, { reviewHash: review.reviewHash }, fixture.token('classical-approver', {}, true), 401);
    const approved = await call('POST', `/v1/approvals/${id}/approve`, { inputDecision: { mode: 'original' }, reviewHash: review.reviewHash }, approver);
    const grant = approved.toolCall.result.grant;
    const consume = { toolCallId: approved.toolCall.id, toolName: proposal.toolName, input, policyVersionHash: grant.policyVersionHash };
    await call('POST', `/v1/execution-grants/${grant.id}/consume`, { ...consume, input: { message: 'changed' } }, agent, 403);
    const race = await Promise.all(Array.from({ length: 8 }, () => request({ method: 'POST', url: `/v1/execution-grants/${grant.id}/consume`, payload: consume, headers: { authorization: `Bearer ${agent}` } })));
    assert.equal(race.filter((r) => r.statusCode === 200).length, 1);
    // The external runner performs its one local side effect only after winning dispatch.
    fs.appendFileSync(path.join(directory, 'synthetic-result.txt'), `${input.message}\n`, { mode: 0o600 });
    await call('POST', `/v1/execution-grants/${grant.id}/outcome`, { status: 'succeeded', result: { writes: 1 } });
    assert.equal(fs.readFileSync(path.join(directory, 'synthetic-result.txt'), 'utf8').trim().split('\n').length, 1);
    const mcp = await request({ method: 'POST', url: '/mcp', headers: { authorization: `Bearer ${fixture.token('mcp-client', { aud: fixture.config.mcp!.streamableHttp!.resourceUrl })}`, accept: 'application/json, text/event-stream' }, payload: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'pqc-reference', version: '1' } } } });
    assert.equal(mcp.statusCode, 200, mcp.body);
    assert.ok(mcp.headers['mcp-session-id']);
    const readiness = await call('GET', '/v1/security/pqc-readiness');
    assert.equal(readiness.deploymentReadiness, 'incomplete');
    const auditFile = fs.readdirSync(directory).find((filename) => filename.endsWith('.jsonl'));
    assert.ok(auditFile, 'Raw local audit JSONL must exist.');
    const records = fs.readFileSync(path.join(directory, auditFile), 'utf8').trim().split('\n').map((line) => JSON.parse(line)) as AuditExportRecord[];
    const signer = generateKeyPairSync('ml-dsa-65');
    const checkpoint = signAuditCheckpoint({ records, workspaceId: 'pqc-reference', keyId: 'synthetic-audit-1', privateKey: signer.privateKey, representation: 'stored-records' });
    const anchor = auditCheckpointAnchor(checkpoint);
    fs.writeFileSync(path.join(external, 'anchor.json'), JSON.stringify(anchor), { mode: 0o600 });
    fs.writeFileSync(path.join(external, 'trust.pem'), signer.publicKey.export({ format: 'pem', type: 'spki' }), { mode: 0o600 });
    const evidence = verifyAuditCheckpoint(checkpoint, { trustedKey: signer.publicKey, trustedKeyId: 'synthetic-audit-1', expectedAnchor: JSON.parse(fs.readFileSync(path.join(external, 'anchor.json'), 'utf8')) });
    const tampered = structuredClone(checkpoint); tampered.records.reverse();
    assert.throws(() => verifyAuditCheckpoint(tampered, { trustedKey: signer.publicKey, trustedKeyId: 'synthetic-audit-1', expectedAnchor: anchor }));
    console.log(JSON.stringify({ version: 'actionproxy.pqc-workflow-result.v1', runtime: process.versions.node, openssl: process.versions.openssl,
      synthetic: true, oidc: 'passed', mcp: 'passed', rsaSubmissionAndApproval: 'rejected', editedDispatch: 'rejected', concurrentDispatchWinners: 1,
      executions: 1, checkpoint: evidence, realIssuer: 'unrun', transport: proxy ? { actualGroups: [...groups], certificateAuthentication: 'classical ECDSA', certificateValidation: true } : 'unmeasured; run --tls', readiness: readiness.deploymentReadiness }, null, 2));
  } finally { await proxy?.close(); await app.close(); fs.rmSync(directory, { recursive: true, force: true }); fs.rmSync(external, { recursive: true, force: true }); }
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'PQC reference command failed.');
  process.exitCode = 1;
});
