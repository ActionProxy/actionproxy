import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { X509Certificate } from 'node:crypto';

export const TLS_GROUP = 'X25519MLKEM768';
export const HEADER_LIMIT = 32 * 1024;
export const BODY_LIMIT = 1024 * 1024;
const PINNED_NODE = '24.23.0';
const HOP_HEADERS = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade']);

/** Reference only: same-host backend, no proxy identity assertions, no token logging. */
export async function startTlsProxy({ target, cert, key, port = 0, host = '127.0.0.1' }) {
  assertRuntime();
  const upstream = new URL(target);
  if (upstream.protocol !== 'http:' || !['127.0.0.1', '[::1]'].includes(upstream.hostname) ||
      upstream.username || upstream.password || upstream.pathname !== '/' || upstream.search || upstream.hash) {
    throw new Error('Reference gateway target must be a credential-free loopback HTTP origin.');
  }
  if (!['127.0.0.1', '::1'].includes(host)) throw new Error('Reference terminator listens only on loopback.');
  const stats = { requests: 0, rejectedBodies: 0, backendFailures: 0, tlsFailures: 0 };
  const server = https.createServer({
    cert, key,
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: TLS_GROUP,
    maxHeaderSize: HEADER_LIMIT,
    requestTimeout: 15_000, headersTimeout: 10_000, keepAliveTimeout: 1_000,
    handshakeTimeout: 5_000,
  }, async (request, response) => {
    stats.requests++;
    if (!request.url?.startsWith('/') || request.url.startsWith('//')) return fail(response, 400);
    let body;
    try { body = await readBounded(request); } catch {
      stats.rejectedBodies++;
      request.resume();
      return fail(response, 413);
    }
    const headers = filteredHeaders(request.headers);
    headers.host = upstream.host;
    headers['content-length'] = String(body.length);
    const backend = http.request({
      hostname: upstream.hostname.replace(/^\[|\]$/gu, ''), port: upstream.port || 80,
      method: request.method, path: request.url, headers,
      maxHeaderSize: HEADER_LIMIT, agent: false, timeout: 10_000,
    }, async (received) => {
      try {
        const content = await readBounded(received);
        const outgoing = filteredHeaders(received.headers);
        outgoing['content-length'] = String(content.length);
        response.writeHead(received.statusCode ?? 502, outgoing);
        response.end(content);
      } catch {
        stats.backendFailures++;
        received.destroy();
        fail(response, 502);
      } finally {
        clearTimeout(deadline);
      }
    });
    // Socket inactivity timeouts alone would permit an unbounded trickle response.
    const deadline = setTimeout(() => backend.destroy(new Error('backend_deadline')), 10_000);
    deadline.unref();
    backend.once('timeout', () => backend.destroy(new Error('backend_timeout')));
    backend.once('error', () => { clearTimeout(deadline); stats.backendFailures++; fail(response, 502); });
    response.once('close', () => { clearTimeout(deadline); backend.destroy(); });
    backend.end(body);
  });
  server.maxHeadersCount = 128;
  server.on('tlsClientError', () => { stats.tlsFailures++; });
  await listen(server, port, host);
  const address = server.address();
  const url = `https://${host === '::1' ? '[::1]' : host}:${address.port}`;
  return { server, url, stats, close: () => close(server) };
}

/** Generates a one-day synthetic ECDSA certificate in a caller-owned private directory. */
export function createTestCertificate(directory) {
  const keyPath = path.join(directory, 'tls-key.pem');
  const certPath = path.join(directory, 'tls-cert.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-nodes', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1',
    '-keyout', keyPath, '-out', certPath,
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  fs.chmodSync(keyPath, 0o600);
  return { cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) };
}

export async function probeTlsReference() {
  assertRuntime();
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-pqc-tls-'));
  fs.chmodSync(directory, 0o700);
  let proxy;
  let backend;
  try {
    const credentials = createTestCertificate(directory);
    let backendRequests = 0;
    backend = http.createServer({ maxHeaderSize: HEADER_LIMIT }, async (request, response) => {
      backendRequests++;
      const body = await readBounded(request);
      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify({
        bodyBytes: body.length,
        authorizationBytes: Buffer.byteLength(request.headers.authorization ?? ''),
        forwardedIdentityPresent: Object.keys(request.headers).some((name) => name === 'forwarded' || name.startsWith('x-forwarded-') || name === 'x-real-ip'),
      }));
    });
    await listen(backend, 0, '127.0.0.1');
    proxy = await startTlsProxy({ target: `http://127.0.0.1:${backend.address().port}`, ...credentials });
    const accepted = await probeRequest(proxy.url, {
      ca: credentials.cert,
      headers: { authorization: `Bearer ${'s'.repeat(8192)}`, 'x-forwarded-proto': 'https', forwarded: 'for=synthetic', 'x-real-ip': 'synthetic' },
    });
    assert.equal(accepted.status, 200);
    assert.equal(accepted.transport.protocol, 'TLSv1.3');
    assert.equal(accepted.transport.group.name, TLS_GROUP);
    assert.equal(accepted.transport.certificateAuthorized, true);
    assert.equal(JSON.parse(accepted.body).forwardedIdentityPresent, false);

    const classical = await expectRejected(proxy.url, { ca: credentials.cert, ecdhCurve: 'X25519' });
    const untrustedCertificate = await expectRejected(proxy.url, {});
    const wrongHostname = await expectRejected(proxy.url, { ca: credentials.cert, servername: 'wrong.example' });
    const oversizeHeaders = await probeRequest(proxy.url, { ca: credentials.cert, headers: { authorization: 's'.repeat(HEADER_LIMIT + 1) } });
    assert.equal(oversizeHeaders.status, 431);
    // A server can reject a declared length before reading the body. Sending
    // a megabyte concurrently races that early response with a broken pipe.
    const oversizeDeclaration = await probeRequest(proxy.url, {
      ca: credentials.cert, headers: { 'content-length': String(BODY_LIMIT + 1) },
    });
    assert.equal(oversizeDeclaration.status, 413);
    // Also send every byte without a length so the streaming limit is tested.
    const oversizeBody = await probeRequest(proxy.url, {
      ca: credentials.cert, chunked: true, body: Buffer.alloc(BODY_LIMIT + 1),
    });
    assert.equal(oversizeBody.status, 413);
    assert.equal(proxy.stats.rejectedBodies, 2);
    assert.equal(backendRequests, 1);
    return {
      version: 'actionproxy.pqc-tls-evidence.v1',
      measuredAt: new Date().toISOString(),
      node: process.versions.node, openssl: process.versions.openssl, platform: process.platform, architecture: process.arch,
      configuredGroup: TLS_GROUP, negotiated: accepted.transport,
      classicalOnlyPeer: { result: 'rejected', code: classical },
      untrustedCertificate: { result: 'rejected', code: untrustedCertificate },
      wrongHostname: { result: 'rejected', code: wrongHostname },
      bounds: { headerBytes: HEADER_LIMIT, bodyBytes: BODY_LIMIT, testedBearerHeaderBytes: 8199, oversizedHeaderStatus: oversizeHeaders.status, oversizedDeclarationStatus: oversizeDeclaration.status, oversizedBodyStatus: oversizeBody.status },
      forwardedIdentityHeaders: 'stripped; gateway must not trust forwarded transport claims',
      certificateAuthentication: { algorithm: new X509Certificate(credentials.cert).publicKey.asymmetricKeyType, assurance: 'classical ECDSA; local trust anchor explicitly supplied, NOT PQ peer authentication' },
      backendTransport: 'plaintext same-host loopback; isolate the gateway from other networks and untrusted local principals',
      deploymentReadiness: 'incomplete: this proves reference TLS key establishment only; issuer/production clients/PQ peer authentication remain external gates',
    };
  } finally {
    await proxy?.close();
    if (backend) await close(backend);
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

export function probeRequest(url, options = {}) {
  return new Promise((resolve, reject) => {
    const body = options.body ?? Buffer.alloc(0);
    const request = https.request(new URL(url), {
      method: 'POST', agent: false, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
      ecdhCurve: options.ecdhCurve ?? TLS_GROUP, ca: options.ca, servername: options.servername ?? 'localhost',
      rejectUnauthorized: true, maxHeaderSize: HEADER_LIMIT, timeout: 8_000,
      headers: {
        ...(options.chunked ? { 'transfer-encoding': 'chunked' } : { 'content-length': String(body.length) }),
        ...options.headers,
      },
    }, async (response) => {
      try { resolve({ status: response.statusCode, body: (await readBounded(response)).toString('utf8'), transport }); }
      catch (error) { reject(error); }
    });
    let transport;
    request.once('socket', (socket) => socket.once('secureConnect', () => {
      transport = { protocol: socket.getProtocol(), group: socket.getEphemeralKeyInfo(), certificateAuthorized: socket.authorized, cipher: socket.getCipher().standardName };
    }));
    request.once('timeout', () => request.destroy(new Error('probe_timeout')));
    request.once('error', reject);
    request.end(body);
  });
}

async function expectRejected(url, options) {
  try { await probeRequest(url, options); } catch (error) { return error.code ?? 'handshake_rejected'; }
  throw new Error('Expected TLS handshake rejection; reference policy was bypassed.');
}
function assertRuntime() {
  if (process.versions.node !== PINNED_NODE) throw new Error(`Reference TLS validation requires pinned Node ${PINNED_NODE}; do not infer compatibility from the major version.`);
}
async function readBounded(message) {
  const declared = message.headers['content-length'];
  if (declared !== undefined && (!/^\d+$/u.test(declared) || Number(declared) > BODY_LIMIT)) throw new Error('body_limit');
  const parts = [];
  let length = 0;
  for await (const part of message) {
    length += part.length;
    if (length > BODY_LIMIT) throw new Error('body_limit');
    parts.push(part);
  }
  return Buffer.concat(parts, length);
}
function filteredHeaders(headers) {
  const nominated = new Set(String(headers.connection ?? '').split(',').map((name) => name.trim().toLowerCase()));
  return Object.fromEntries(Object.entries(headers).filter(([name]) => !HOP_HEADERS.has(name) && !nominated.has(name) &&
    name !== 'forwarded' && !name.startsWith('x-forwarded-') && name !== 'x-real-ip'));
}
function fail(response, status) {
  if (response.destroyed || response.writableEnded) return;
  response.writeHead(status, { 'content-type': 'application/json', connection: 'close' });
  response.end(JSON.stringify({ error: `reference_proxy_${status}` }));
}
function listen(server, port, host) {
  return new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, host, resolve); });
}
function close(server) {
  server.closeAllConnections();
  return new Promise((resolve) => server.close(resolve));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [mode, ...args] = process.argv.slice(2);
  if (mode === '--probe' && args.length === 0) {
    process.stdout.write(`${JSON.stringify(await probeTlsReference(), null, 2)}\n`);
  } else if (mode === '--serve' && args.length === 4) {
    const [target, certificatePath, privateKeyPath, port] = args;
    if (!/^\d+$/u.test(port) || Number(port) < 1 || Number(port) > 65535) throw new Error('Invalid loopback TLS port.');
    const proxy = await startTlsProxy({ target, cert: fs.readFileSync(certificatePath), key: fs.readFileSync(privateKeyPath), port: Number(port) });
    process.stdout.write(`Reference TLS proxy listening at ${proxy.url}; hybrid key establishment configured, classical certificate authentication.\n`);
    for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, async () => { await proxy.close(); process.exit(0); });
  } else {
    throw new Error('Usage: node examples/pqc-reference/tls.mjs --probe | --serve LOOPBACK_HTTP_ORIGIN CERT_FILE KEY_FILE PORT');
  }
}
