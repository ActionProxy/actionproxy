import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { initializeTrustLedger, signTrustBundle, stageTrustBundle, type PqcTrustBundle } from './pqc-trust-updates';

let administratorPrivate: KeyObject;
let administratorPublic: KeyObject;
let issuerPublic: KeyObject;
beforeAll(() => {
  ({ privateKey: administratorPrivate, publicKey: administratorPublic } = generateKeyPairSync('ml-dsa-65'));
  issuerPublic = generateKeyPairSync('ml-dsa-65').publicKey;
});
const ledger = () => initializeTrustLedger({ issuer: 'https://issuer.example', audience: 'gateway', administratorKeyId: 'admin-1', publicKey: administratorPublic });
const bundle = (revision = 1, kid = 'issuer-1'): PqcTrustBundle => ({
  version: 'actionproxy.oidc-trust.v1', revision, issuer: 'https://issuer.example', audience: 'gateway',
  keys: [{ ...issuerPublic.export({ format: 'jwk' }), kid }], retiredKeyIds: [],
});
const signed = (value: PqcTrustBundle) => signTrustBundle(value, 'admin-1', administratorPrivate);

describe('operator trust updates', () => {
  it('stages a standard ML-DSA compact JWS with an independently pinned administrator and content pin', () => {
    const stage = stageTrustBundle(signed(bundle()), ledger(), administratorPublic);
    expect(stage.ledger.revision).toBe(1);
    expect(stage.configuration).toMatchObject({ revision: 1, status: 'staged-not-applied', issuer: 'https://issuer.example' });
    expect(stage.configuration.jwksSha384).toMatch(/^[a-f0-9]{96}$/);
    expect(JSON.parse(stage.jwks).keys[0].kid).toBe('issuer-1');
  });
  it('rejects replay or rollback after a persisted restart ledger', () => {
    const first = stageTrustBundle(signed(bundle()), ledger(), administratorPublic);
    const restart = JSON.parse(JSON.stringify(first.ledger));
    expect(() => stageTrustBundle(signed(bundle()), restart, administratorPublic)).toThrow('rollback/replay');
    const second = stageTrustBundle(signed(bundle(3)), restart, administratorPublic);
    expect(() => stageTrustBundle(signed(bundle(2)), second.ledger, administratorPublic)).toThrow('rollback/replay');
  });
  it('retains cumulative retirements and rejects reintroduction even when omitted from later signed updates', () => {
    const first = stageTrustBundle(signed({ ...bundle(1, 'issuer-2'), retiredKeyIds: ['issuer-1'] }), ledger(), administratorPublic);
    const next = stageTrustBundle(signed(bundle(2, 'issuer-3')), first.ledger, administratorPublic);
    expect(next.ledger.retiredKeyIds).toEqual(['issuer-1']);
    expect(() => stageTrustBundle(signed(bundle(3, 'issuer-1')), next.ledger, administratorPublic)).toThrow('retired');
  });
  it('rejects wrong signer, parameter set, issuer and audience without a fallback', () => {
    const wrong = generateKeyPairSync('ml-dsa-65');
    expect(() => stageTrustBundle(signed(bundle()), ledger(), wrong.publicKey)).toThrow('trust key');
    expect(() => stageTrustBundle(signTrustBundle(bundle(), 'admin-1', wrong.privateKey), ledger(), administratorPublic)).toThrow('signature');
    expect(() => stageTrustBundle(signed({ ...bundle(), issuer: 'https://other.example' }), ledger(), administratorPublic)).toThrow('issuer/audience');
    expect(() => stageTrustBundle(signed({ ...bundle(), audience: 'other' }), ledger(), administratorPublic)).toThrow('issuer/audience');
    expect(() => signTrustBundle(bundle(), 'admin-1', generateKeyPairSync('ed25519').privateKey)).toThrow('ML-DSA-65');
  });
  it('rejects private JWKS material, duplicate IDs, unsupported critical headers and modified signatures', () => {
    const original = bundle();
    expect(() => signed({ ...original, keys: [{ ...original.keys[0], priv: 'AA' }] })).toThrow('Private');
    expect(() => signed({ ...original, keys: [original.keys[0]!, original.keys[0]!] })).toThrow('Duplicate key');
    const token = signed(original).split('.');
    token[0] = Buffer.from(JSON.stringify({ alg: 'ML-DSA-65', kid: 'admin-1', typ: 'actionproxy-trust+jws', crit: ['bad'] })).toString('base64url');
    expect(() => stageTrustBundle(token.join('.'), ledger(), administratorPublic)).toThrow();
    const valid = signed(original);
    expect(() => stageTrustBundle(`${valid.slice(0, -4)}AAAA`, ledger(), administratorPublic)).toThrow();
  });

  it('executes init/sign/stage with durable files and rejects replay across CLI processes', () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-trust-cli-'));
    try {
      const publicPath = path.join(directory, 'admin-public.pem');
      const privatePath = path.join(directory, 'admin-private.pem');
      const statePath = path.join(directory, 'operator-ledger.json');
      const bundlePath = path.join(directory, 'bundle.json');
      const signedPath = path.join(directory, 'bundle.jws');
      const staging = path.join(directory, 'staged-revision-1');
      fs.writeFileSync(publicPath, administratorPublic.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });
      fs.writeFileSync(privatePath, administratorPrivate.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
      fs.writeFileSync(bundlePath, JSON.stringify(bundle()), { mode: 0o600 });
      const cli = (...args: string[]) => spawnSync(process.execPath, ['--import', 'tsx', '../../scripts/pqc-trust.ts', ...args], { encoding: 'utf8' });
      expect(cli('init', '--state', statePath, '--issuer', 'https://issuer.example', '--audience', 'gateway', '--key-id', 'admin-1', '--public-key', publicPath).status).toBe(0);
      expect(cli('sign', '--input', bundlePath, '--key-id', 'admin-1', '--private-key', privatePath, '--output', signedPath).status).toBe(0);
      const stage = cli('stage', '--input', signedPath, '--state', statePath, '--public-key', publicPath, '--directory', staging);
      expect(stage.stderr).toBe('');
      expect(stage.status).toBe(0);
      expect(JSON.parse(fs.readFileSync(statePath, 'utf8')).revision).toBe(1);
      expect(JSON.parse(fs.readFileSync(path.join(staging, 'READY.json'), 'utf8')).revision).toBe(1);
      expect(fs.statSync(statePath).mode & 0o777).toBe(0o600);
      const replay = cli('stage', '--input', signedPath, '--state', statePath, '--public-key', publicPath, '--directory', path.join(directory, 'replayed'));
      expect(replay.status).toBe(1);
      expect(replay.stderr).toContain('rollback/replay');
      expect(fs.existsSync(path.join(directory, 'replayed'))).toBe(false);
      expect(fs.existsSync(`${statePath}.lock`)).toBe(false);
      expect(stage.stdout).not.toContain('PRIVATE KEY');
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  });
});
