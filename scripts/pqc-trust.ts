#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { importAuditSigningKey, importAuditTrustKey } from '../apps/server/src/security/audit-checkpoints';
import { initializeTrustLedger, signTrustBundle, stageTrustBundle } from '../apps/server/src/security/pqc-trust-updates';
import { parseStrictJson } from '../apps/server/src/security/strict-json';

const usage = `Offline authenticated strict-profile trust updates; no automatic server config writes.
  pqc-trust.ts init --state FILE --issuer URL --audience ID --key-id ID --public-key PEM
  pqc-trust.ts sign --input BUNDLE_JSON --key-id ID --private-key PEM --output JWS
  pqc-trust.ts stage --input JWS --state FILE --public-key PEM --directory NEW_DIRECTORY

Independently provision the ML-DSA-65 administrator public key before init. The
ledger must remain outside mutable application/database backups. Never delete,
reset or roll back it to accept an older update. stage writes bounded files and
advances the ledger; applying staged configuration requires an operator restart.
Generate an independent administrator key using pqc-audit.ts generate-key.`;

function parseArgs(): { command: string; flags: Map<string, string> } {
  const [command = 'help', ...args] = process.argv.slice(2);
  const allowed: Record<string, string[]> = {
    init: ['state', 'issuer', 'audience', 'key-id', 'public-key'],
    sign: ['input', 'key-id', 'private-key', 'output'],
    stage: ['input', 'state', 'public-key', 'directory'], help: [],
  };
  if (!(command in allowed)) throw new Error('Unknown command. Run with help.');
  const flags = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i]?.slice(2);
    const value = args[i + 1];
    if (!args[i]?.startsWith('--') || !flag || !allowed[command]!.includes(flag) || flags.has(flag) || !value || value.startsWith('--')) throw new Error('Invalid, duplicate or missing command option.');
    flags.set(flag, value);
  }
  return { command, flags };
}
function required(flags: Map<string, string>, flag: string): string {
  const value = flags.get(flag);
  if (!value) throw new Error(`--${flag} is required.`);
  return value;
}
function read(filename: string, max = 512 * 1024): string {
  if (fs.lstatSync(filename).isSymbolicLink()) throw new Error('Trust inputs must be regular files, not symbolic links.');
  const descriptor = fs.openSync(filename, 'r');
  try {
    const stat = fs.fstatSync(descriptor);
    if (!stat.isFile() || stat.size > max) throw new Error('Trust input exceeds its size limit or is not a regular file.');
    const bytes = Buffer.alloc(stat.size + 1);
    const count = fs.readSync(descriptor, bytes, 0, bytes.length, 0);
    if (count > stat.size) throw new Error('Trust input changed while reading.');
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, count));
  } finally { fs.closeSync(descriptor); }
}
function json(filename: string): unknown { return parseStrictJson(read(filename), 512 * 1024); }
function write(filename: string, text: string): void {
  const descriptor = fs.openSync(filename, 'wx', 0o600);
  try { fs.writeFileSync(descriptor, text, 'utf8'); fs.fsyncSync(descriptor); }
  finally { fs.closeSync(descriptor); }
}
function writeJson(filename: string, value: unknown): void { write(filename, `${JSON.stringify(value, null, 2)}\n`); }
function syncDirectory(directory: string): void {
  const descriptor = fs.openSync(directory, 'r');
  try { fs.fsyncSync(descriptor); } finally { fs.closeSync(descriptor); }
}

function main(): void {
  const { command, flags } = parseArgs();
  if (command === 'help') return console.log(usage);
  if (command === 'init') {
    const state = required(flags, 'state');
    const ledger = initializeTrustLedger({
      issuer: required(flags, 'issuer'), audience: required(flags, 'audience'), administratorKeyId: required(flags, 'key-id'),
      publicKey: importAuditTrustKey(read(required(flags, 'public-key'), 64 * 1024)),
    });
    writeJson(state, ledger);
    syncDirectory(path.dirname(path.resolve(state)));
    console.log(JSON.stringify({ initialized: true, revision: 0, deploymentReadiness: 'not-established' }));
    return;
  }
  if (command === 'sign') {
    const signed = signTrustBundle(json(required(flags, 'input')), required(flags, 'key-id'), importAuditSigningKey(read(required(flags, 'private-key'), 64 * 1024)));
    write(required(flags, 'output'), `${signed}\n`);
    console.log(JSON.stringify({ signed: true, algorithm: 'ML-DSA-65' }));
    return;
  }
  const state = path.resolve(required(flags, 'state'));
  const directory = path.resolve(required(flags, 'directory'));
  if (fs.existsSync(directory)) throw new Error('Staging directory must not already exist.');
  // Exclusive operator lock prevents concurrent updates from both passing the revision check.
  const lockPath = `${state}.lock`;
  const lock = fs.openSync(lockPath, 'wx', 0o600);
  try {
    const staged = stageTrustBundle(read(required(flags, 'input')).trim(), json(state), importAuditTrustKey(read(required(flags, 'public-key'), 64 * 1024)));
    fs.mkdirSync(directory, { mode: 0o700 });
    write(path.join(directory, 'jwks.json'), staged.jwks);
    writeJson(path.join(directory, 'configuration.json'), staged.configuration);
    syncDirectory(directory);
    const temporaryState = `${state}.${randomUUID()}.tmp`;
    writeJson(temporaryState, staged.ledger);
    fs.renameSync(temporaryState, state);
    syncDirectory(path.dirname(state));
    // The ready marker is last. Incomplete/crashed stages must never be applied.
    writeJson(path.join(directory, 'READY.json'), { revision: staged.ledger.revision, bundleSha384: staged.ledger.bundleSha384 });
    syncDirectory(directory);
    console.log(JSON.stringify(staged.configuration, null, 2));
  } finally {
    fs.closeSync(lock);
    fs.unlinkSync(lockPath);
  }
}

try { main(); }
catch (error: unknown) {
  console.error(error instanceof Error && error.name !== 'ZodError' ? error.message : 'Trust update validation failed.');
  process.exitCode = 1;
}
