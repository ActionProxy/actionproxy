import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { hashJson } from '../security/crypto';
import { loadPolicy, parsePolicy, writePolicy } from './load-policy';
import { hashPolicy } from './policy-provider';
import { contentIntegrityValues } from './policy-types';

describe('policy persistence', () => {
  it('preserves the active file through an interrupted write and a subsequent save via a symlink', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ap-policy-replace-'));
    const target = path.join(dir, 'active.yaml');
    const link = path.join(dir, 'policy.yaml');
    const initial = 'version: 1\ndefault: { approval: deny }\n';
    fs.writeFileSync(target, initial, { mode: 0o600 });
    fs.symlinkSync(target, link);
    const next = { version: 2, default: { approval: 'required' }, tools: {} };
    const write = fs.writeFileSync;
    const failure = vi.spyOn(fs, 'writeFileSync').mockImplementationOnce((file) => {
      write(file, 'version: 2\n');
      throw new Error('Simulated full disk');
    });
    try {
      expect(() => writePolicy(link, next)).toThrow('Simulated full disk');
    } finally {
      failure.mockRestore();
    }
    expect(fs.readFileSync(target, 'utf8')).toBe(initial);
    expect(fs.readdirSync(dir).sort()).toEqual(['active.yaml', 'policy.yaml']);
    writePolicy(link, next);
    expect(fs.lstatSync(link).isSymbolicLink()).toBe(true);
    expect(fs.statSync(target).mode & 0o777).toBe(0o600);
    expect(loadPolicy(link)).toEqual(next);
  });
});

describe('content-aware policy parsing', () => {
  it('does not silently discard a tool rule with a reserved name', () => {
    expect(() => parsePolicy({
      version: 1, default: { approval: 'never' }, tools: { ['__proto__']: { approval: 'deny' } },
    })).toThrow(/__proto__/u);
  });

  it('preserves quoted decimal bounds and legacy condition aliases', () => {
    const conditions = { amountThreshold: { gt: '0', lte: '50.50' }, operation: ['read', 'write'], riskKind: 'low' };
    const policy = { version: 1, default: { approval: 'required' }, tools: { demo: { approval: 'never', conditions } } };
    expect(parsePolicy(policy)).toEqual(policy);
  });

  it.each([
    { amount: { gte: 0, let: 50 } },
    { amount: { gte: 0, lte: 'fifty' } },
    { amount: {} },
    { amountThreshold: { lt: Number.POSITIVE_INFINITY } },
    { customerVisible: 'false' },
    { recipientDomain: [] },
    { currnecy: 'USD' },
  ])('rejects invalid conditions with the rule path instead of silently changing enforcement (%j)', (conditions) => {
    expect(() => parsePolicy({
      version: 1, default: { approval: 'required' },
      tools: { 'payments.refund': { approval: 'never', conditions } },
    })).toThrow(/payments\.refund[\s\S]*conditions/u);
  });

  it('rejects conditions on the unconditional default', () => {
    expect(() => parsePolicy({
      version: 1, default: { approval: 'never', conditions: { currency: 'USD' } },
    })).toThrow(/default[\s\S]*conditions/u);
  });

  it('round-trips every supported result source and influence source/outcome', () => {
    const influenceSources = ['none', ...contentIntegrityValues] as const;
    const policy = {
      default: { approval: 'required' as const, risk: 'unknown' },
      tools: {
        ...Object.fromEntries(contentIntegrityValues.map((integrity) => [
          `result.${integrity}`,
          {
            approval: 'never' as const,
            resultSource: { integrity, sourceId: `source:${integrity}` },
            risk: 'read',
          },
        ])),
        'result.none': { approval: 'never' as const, resultSource: 'none' as const, risk: 'no_content' },
        ...Object.fromEntries(influenceSources.flatMap((source) =>
          (['required', 'deny'] as const).map((otherwise) => [
            `influence.${source}.${otherwise}`,
            {
              approval: 'never' as const,
              influence: { allowFrom: [source], otherwise },
              resultSource: 'none' as const,
              risk: 'guarded',
            },
          ]))),
      },
      version: 1,
    };

    expect(parsePolicy(policy)).toEqual(policy);
  });

  it('strictly parses result sources and narrowing influence guards', () => {
    expect(parsePolicy({
      default: { approval: 'required', reason: 'Unknown tools require approval.', risk: 'unknown' },
      tools: {
        'company.docs.search': {
          approval: 'never',
          resultSource: { integrity: 'organization_managed', sourceId: 'company-docs' },
          risk: 'closed_world_read',
        },
        'research.notes.append': {
          approval: 'never',
          influence: {
            allowFrom: ['none', 'organization_managed', 'verified_publisher'],
            otherwise: 'required',
          },
          resultSource: 'none',
          risk: 'low_risk_write',
        },
      },
      version: 1,
    }).tools['research.notes.append']).toMatchObject({
      influence: {
        allowFrom: ['none', 'organization_managed', 'verified_publisher'],
        otherwise: 'required',
      },
      resultSource: 'none',
    });
  });

  it('requires every open-world-read rule to classify output as public untrusted', () => {
    const validRule = {
      approval: 'required' as const,
      resultSource: { integrity: 'public_untrusted' as const, sourceId: 'public-web' },
      risk: 'open_world_read',
    };
    expect(parsePolicy({ default: validRule, tools: { 'web.fetch': validRule }, version: 1 })).toMatchObject({
      default: validRule,
      tools: { 'web.fetch': validRule },
    });

    for (const resultSource of [
      undefined,
      'none',
      { integrity: 'unknown' },
      { integrity: 'verified_publisher' },
    ]) {
      const invalidRule = {
        approval: 'required',
        ...(resultSource === undefined ? {} : { resultSource }),
        risk: 'open_world_read',
      };
      expect(() => parsePolicy({ default: invalidRule, tools: {}, version: 1 }))
        .toThrow(/open_world_read requires resultSource\.integrity public_untrusted/u);
      expect(() => parsePolicy({
        default: { approval: 'required', risk: 'unknown' },
        tools: { 'web.fetch': invalidRule },
        version: 1,
      })).toThrow(/open_world_read requires resultSource\.integrity public_untrusted/u);
    }
  });

  it.each([
    ['unknown integrity', { resultSource: { integrity: 'well_known' } }],
    ['invalid source ID', { resultSource: { integrity: 'verified_publisher', sourceId: 'https://example.com' } }],
    ['unknown result source field', { resultSource: { integrity: 'verified_publisher', trusted: true } }],
    ['empty allowFrom', { influence: { allowFrom: [], otherwise: 'required' } }],
    ['duplicate allowFrom', { influence: { allowFrom: ['none', 'none'], otherwise: 'required' } }],
    ['loosening fallback', { influence: { allowFrom: ['none'], otherwise: 'never' } }],
    ['unknown nested field', { influence: { allowFrom: ['none'], otherwise: 'required', trustMe: true } }],
  ])('rejects %s', (_name, invalidFields) => {
    expect(() => parsePolicy({
      default: { approval: 'required' },
      tools: { 'test.tool': { approval: 'never', ...invalidFields } },
      version: 1,
    })).toThrow('Invalid policy file');
  });

  it('preserves legacy parsing behavior for unrelated unknown policy fields', () => {
    expect(parsePolicy({
      default: { approval: 'required', legacyIgnoredField: true },
      tools: {},
      legacyIgnoredTopLevel: true,
      version: 1,
    })).toEqual({
      default: { approval: 'required' },
      tools: {},
      version: 1,
    });
  });

  it('does not add fields or change hashes for legacy policies', () => {
    const legacy = {
      default: { approval: 'required' as const, reason: 'Unknown tools require approval.', risk: 'unknown' },
      tools: {
        'docs.search': { approval: 'never' as const, reason: 'Reviewed read.', risk: 'read_only' },
        'docs.*': { approval: 'required' as const },
        'docs2.*': { approval: 'deny' as const },
      },
      version: 1,
    };
    const parsed = parsePolicy(legacy);
    expect(parsed).toEqual(legacy);
    expect(hashJson(parsed)).toBe(hashJson(legacy));
    expect(hashPolicy(parsed)).toBe(hashJson(legacy));
  });
});
