#!/usr/bin/env node
/** Offline operator tool. No network, implicit trust discovery, or production configuration writes. */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import {
  AUDIT_CHECKPOINT_MAX_BYTES,
  auditCheckpointAnchor,
  importAuditSigningKey,
  importAuditTrustKey,
  parseAuditCheckpointJson,
  signAuditCheckpoint,
  verifyAuditCheckpoint,
  type AuditCheckpointAnchor,
  type AuditExportRecord,
} from '../apps/server/src/security/audit-checkpoints';
import { ChainedAuditStore, verifyAuditEvents } from '../apps/server/src/security/audit-chain';
import { JsonlAuditStore } from '../apps/server/src/storage/jsonl-audit-store';

const usage = `Offline ML-DSA-65 audit checkpoints (run with the pinned Node runtime):
  pqc-audit.ts generate-key --private-key PATH --public-key PATH
  pqc-audit.ts sign --input JSON --workspace ID --key-id ID --private-key PEM --output JSON --anchor-output JSON [--previous-anchor JSON] [--reverse] [--representation stored-records|redacted-export]
  pqc-audit.ts verify --input JSON --key-id ID --public-key PEM (--anchor JSON | --unanchored) [--previous-anchor JSON]
  pqc-audit.ts demo [--directory NEW_DIRECTORY]

The public key and expected anchor must be independently provisioned. Output anchor
files are candidates until retained outside the mutable application database.
The sign command accepts an array or /v1/audit/export JSON. Pass --reverse for the
API's newest-first export; records must have strictly increasing timestamps.
Use redacted-export for API exports. Private keys are never printed.`;

function parseArgs(): { command: string; flags: Map<string, string> } {
  const [command = 'help', ...args] = process.argv.slice(2);
  const allowed: Record<string, string[]> = {
    'generate-key': ['private-key', 'public-key'],
    sign: ['input', 'workspace', 'key-id', 'private-key', 'output', 'anchor-output', 'previous-anchor', 'reverse', 'representation'],
    verify: ['input', 'key-id', 'public-key', 'anchor', 'unanchored', 'previous-anchor'],
    demo: ['directory'],
    help: [],
  };
  if (!(command in allowed)) throw new Error('Unknown command. Run with help.');
  const flags = new Map<string, string>();
  for (let index = 0; index < args.length; index += 1) {
    const flag = args[index]?.slice(2);
    if (!args[index]?.startsWith('--') || !flag || !allowed[command]!.includes(flag) || flags.has(flag)) {
      throw new Error('Invalid or duplicate command option. Run with help.');
    }
    const boolean = flag === 'reverse' || flag === 'unanchored';
    const value = boolean ? 'true' : args[++index];
    if (!value || value.startsWith('--')) throw new Error(`Missing value for --${flag}.`);
    flags.set(flag, value);
  }
  return { command, flags };
}

function required(flags: Map<string, string>, key: string): string {
  const value = flags.get(key);
  if (!value) throw new Error(`--${key} is required.`);
  return value;
}

function readBounded(filename: string, maxBytes = AUDIT_CHECKPOINT_MAX_BYTES): string {
  const descriptor = fs.openSync(filename, 'r');
  try {
    const stat = fs.fstatSync(descriptor);
    if (!stat.isFile() || stat.size > maxBytes) throw new Error('Input must be a bounded regular file.');
    // Read at most the limit even if another process grows the file after fstat.
    const buffer = Buffer.alloc(stat.size + 1);
    const count = fs.readSync(descriptor, buffer, 0, buffer.length, 0);
    if (count > stat.size) throw new Error('Input changed while reading.');
    return buffer.subarray(0, count).toString('utf8');
  } finally {
    fs.closeSync(descriptor);
  }
}

function readJson(filename: string): unknown {
  return parseAuditCheckpointJson(readBounded(filename));
}

function writeNew(filename: string, value: unknown): void {
  fs.writeFileSync(filename, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
}

function generateKeys(privatePath: string, publicPath: string): void {
  if (fs.existsSync(privatePath) || fs.existsSync(publicPath)) throw new Error('Key output files must not already exist.');
  const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-65');
  fs.writeFileSync(privatePath, privateKey.export({ format: 'pem', type: 'pkcs8' }), { flag: 'wx', mode: 0o600 });
  fs.writeFileSync(publicPath, publicKey.export({ format: 'pem', type: 'spki' }), { flag: 'wx', mode: 0o600 });
}

async function demo(directory?: string): Promise<void> {
  const root = directory ? path.resolve(directory) : fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-pqc-audit-'));
  if (directory) fs.mkdirSync(root, { recursive: false, mode: 0o700 });
  const mutable = path.join(root, 'mutable-application');
  const retained = path.join(root, 'operator-retained');
  const secrets = path.join(root, 'private-keys');
  for (const destination of [mutable, retained, secrets]) fs.mkdirSync(destination, { mode: 0o700 });
  const privatePath = path.join(secrets, 'audit-signing.pem');
  const publicPath = path.join(retained, 'audit-trust.pem');
  generateKeys(privatePath, publicPath);
  const store = new ChainedAuditStore(new JsonlAuditStore(mutable));
  for (let index = 0; index < 3; index += 1) {
    await store.append({
      actor: 'synthetic-audit-operator',
      data: { synthetic: true, ordinal: index + 1 },
      id: `synthetic-audit-${index + 1}`,
      timestamp: new Date(Date.UTC(2026, 11, 6, 0, 0, index)).toISOString(),
      type: 'tool_call.submitted',
      workspaceId: 'pqc-reference',
    });
  }
  const records = (await store.list('all')).reverse();
  if (!verifyAuditEvents(records).valid) throw new Error('Synthetic historical v1 chain did not verify.');
  const checkpoint = signAuditCheckpoint({
    records: JSON.parse(JSON.stringify(records)) as AuditExportRecord[],
    workspaceId: 'pqc-reference',
    keyId: 'synthetic-audit-key-1',
    privateKey: importAuditSigningKey(readBounded(privatePath, 64 * 1024)),
    representation: 'stored-records',
  });
  const exportPath = path.join(mutable, 'checkpoint.json');
  writeNew(exportPath, checkpoint);
  const anchorPath = path.join(retained, 'checkpoint.anchor.json');
  writeNew(anchorPath, auditCheckpointAnchor(checkpoint));
  const options = {
    trustedKey: importAuditTrustKey(readBounded(publicPath, 64 * 1024)),
    trustedKeyId: 'synthetic-audit-key-1',
    expectedAnchor: readJson(anchorPath) as AuditCheckpointAnchor,
  };
  const result = verifyAuditCheckpoint(readJson(exportPath), options);
  let tamperRejected = false;
  try { verifyAuditCheckpoint({ ...checkpoint, records: checkpoint.records.slice(0, -1) }, options); }
  catch { tamperRejected = true; }
  if (!tamperRejected) throw new Error('Missing-record demonstration failed.');
  console.log(JSON.stringify({
    ...result,
    historicalV1Chain: 'verified-before-export',
    missingRecordRejected: tamperRejected,
    anchorRetention: 'separate-local-directory-demonstration-only',
    productionExternalAnchor: 'unverified',
    directory: root,
    runtime: process.version,
    openssl: process.versions.openssl,
  }, null, 2));
}

async function main(): Promise<void> {
  const { command, flags } = parseArgs();
  if (command === 'help') return console.log(usage);
  if (command === 'generate-key') {
    generateKeys(required(flags, 'private-key'), required(flags, 'public-key'));
    console.log(JSON.stringify({ generated: true, algorithm: 'ML-DSA-65', trustProvisioning: 'operator-required' }));
    return;
  }
  if (command === 'demo') return demo(flags.get('directory'));
  if (command === 'sign') {
    const input = readJson(required(flags, 'input'));
    const records = Array.isArray(input) ? input : (input as { events?: unknown } | null)?.events;
    if (!Array.isArray(records)) throw new Error('Input must contain an audit event array.');
    const representation = required(flags, 'representation');
    if (representation !== 'stored-records' && representation !== 'redacted-export') throw new Error('Unknown record representation.');
    const output = required(flags, 'output');
    const anchorOutput = required(flags, 'anchor-output');
    if (fs.existsSync(output) || fs.existsSync(anchorOutput) || path.resolve(output) === path.resolve(anchorOutput)) {
      throw new Error('Checkpoint and anchor output files must be distinct and new.');
    }
    const checkpoint = signAuditCheckpoint({
      records: flags.has('reverse') ? records.slice().reverse() : records,
      workspaceId: required(flags, 'workspace'),
      keyId: required(flags, 'key-id'),
      privateKey: importAuditSigningKey(readBounded(required(flags, 'private-key'), 64 * 1024)),
      representation,
      predecessor: flags.has('previous-anchor') ? readJson(required(flags, 'previous-anchor')) as AuditCheckpointAnchor : undefined,
    });
    writeNew(output, checkpoint);
    writeNew(anchorOutput, auditCheckpointAnchor(checkpoint));
    console.log(JSON.stringify({ signed: true, recordCount: checkpoint.records.length, externalAnchoring: 'operator-retention-required' }));
    return;
  }
  if (flags.has('anchor') === flags.has('unanchored')) throw new Error('Choose exactly one of --anchor or --unanchored.');
  const result = verifyAuditCheckpoint(readJson(required(flags, 'input')), {
    trustedKey: importAuditTrustKey(readBounded(required(flags, 'public-key'), 64 * 1024)),
    trustedKeyId: required(flags, 'key-id'),
    expectedAnchor: flags.has('anchor') ? readJson(required(flags, 'anchor')) as AuditCheckpointAnchor : undefined,
    expectedPredecessor: flags.has('previous-anchor') ? readJson(required(flags, 'previous-anchor')) as AuditCheckpointAnchor : undefined,
  });
  console.log(JSON.stringify(result, null, 2));
}

main().catch((error: unknown) => {
  // Never print key input, records, signatures, or arbitrary provider error objects.
  console.error(error instanceof Error && !(error.name === 'ZodError') ? error.message : 'Audit checkpoint validation failed.');
  process.exitCode = 1;
});
