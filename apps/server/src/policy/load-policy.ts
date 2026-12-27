import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { z } from 'zod';
import { contentIntegrityValues, type PolicyFile } from './policy-types';

const influenceSourceValues = ['none', ...contentIntegrityValues] as const;

const resultSourceSchema = z.union([
  z.literal('none'),
  z.object({
    integrity: z.enum(contentIntegrityValues),
    sourceId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u).optional(),
  }).strict(),
]);

const influenceSchema = z.object({
  allowFrom: z.array(z.enum(influenceSourceValues)).min(1).max(influenceSourceValues.length)
    .refine((values) => new Set(values).size === values.length, 'influence.allowFrom values must be unique.'),
  otherwise: z.enum(['required', 'deny']),
}).strict();

const conditionValue = z.string().regex(/\S/u, 'Condition values cannot be blank.');
const stringCondition = z.union([conditionValue, z.array(conditionValue).min(1)], {
  error: 'Expected a string or a non-empty list of strings.',
});
// Older policies can quote decimal comparison bounds. Preserve those strings
// in the stored policy and its identity, but reject malformed bounds outright.
const amountBound = z.union([
  z.number(),
  z.string().refine(
    (value) => /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/u.test(value) && Number.isFinite(Number(value)),
    'Expected a finite decimal bound.',
  ),
], { error: 'Expected a finite number.' });
const amountCondition = z.union([
  z.number(),
  z.strictObject({
    gt: amountBound.optional(),
    gte: amountBound.optional(),
    lt: amountBound.optional(),
    lte: amountBound.optional(),
    eq: amountBound.optional(),
  }).refine((bounds) => Object.keys(bounds).length > 0, 'Specify at least one amount bound.'),
], { error: 'Expected a number or a comparison using gt, gte, lt, lte or eq.' });
const conditionsSchema = z.strictObject({
  actionId: stringCondition.optional(),
  amount: amountCondition.optional(),
  amountThreshold: amountCondition.optional(),
  approverGroup: stringCondition.optional(),
  currency: stringCondition.optional(),
  customerVisible: z.boolean().optional(),
  operation: stringCondition.optional(),
  operationKind: stringCondition.optional(),
  recipientDomain: stringCondition.optional(),
  risk: stringCondition.optional(),
  riskKind: stringCondition.optional(),
});

const ruleSchema = z.object({
  approval: z.enum(['never', 'required', 'deny']),
  approvers: z
    .object({
      groups: z.array(z.string().min(1)).optional(),
      users: z.array(z.string().min(1)).optional(),
      requiredApprovals: z.number().int().min(1).max(10).optional(),
      separationOfDuties: z.boolean().optional(),
    })
    .optional(),
  conditions: conditionsSchema.optional(),
  externalExecution: z
    .object({
      grantTtlSeconds: z.number().int().min(1).max(86_400).optional(),
      requireGrantConsumption: z.boolean().optional(),
    })
    .optional(),
  influence: influenceSchema.optional(),
  notify: z
    .object({
      channels: z.array(z.string().min(1)).optional(),
    })
    .optional(),
  redaction: z
    .object({
      fields: z.array(z.string().min(1)).optional(),
      replacement: z.string().optional(),
    })
    .optional(),
  resultSource: resultSourceSchema.optional(),
  risk: z.string().optional(),
  reason: z.string().optional(),
}).superRefine((rule, context) => {
  if (
    rule.risk === 'open_world_read' &&
    (rule.resultSource === undefined ||
      rule.resultSource === 'none' ||
      rule.resultSource.integrity !== 'public_untrusted')
  ) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: 'risk open_world_read requires resultSource.integrity public_untrusted.',
      path: ['resultSource'],
    });
  }
});

const policySchema = z.object({
  version: z.number(),
  default: ruleSchema.refine((rule) => !Object.keys(rule.conditions ?? {}).length, {
    path: ['conditions'],
    message: 'The default rule is unconditional. Put conditions on a tool or wildcard rule.',
  }),
  tools: z.unknown()
    .refine((tools) => !tools || !Object.hasOwn(tools, '__proto__'), 'The tool name __proto__ is reserved.')
    .pipe(z.record(z.string(), ruleSchema))
    .default({}),
});

export function loadPolicy(policyPath: string): PolicyFile {
  if (!fs.existsSync(policyPath)) {
    throw new Error(`Policy file not found: ${policyPath}`);
  }

  const raw = fs.readFileSync(policyPath, 'utf8');
  const parsed = YAML.parse(raw);
  return parsePolicy(parsed);
}

export function parsePolicy(parsed: unknown): PolicyFile {
  const result = policySchema.safeParse(parsed);

  if (!result.success) {
    throw new Error(`Invalid policy file: ${z.prettifyError(result.error)}`);
  }

  return result.data;
}

export function writePolicy(policyPath: string, policy: unknown): PolicyFile {
  const parsed = parsePolicy(policy);
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  // Write beside the resolved file so replacement is atomic and a configured
  // symlink remains a symlink. A failed write leaves the previous policy intact.
  const exists = fs.existsSync(policyPath);
  const target = exists ? fs.realpathSync(policyPath) : policyPath;
  if (exists) fs.accessSync(target, fs.constants.W_OK);
  const mode = exists ? fs.statSync(target).mode & 0o777 : 0o600;
  const temporary = path.join(path.dirname(target), '.policy-' + randomUUID() + '.tmp');
  const fd = fs.openSync(temporary, 'wx', 0o600);
  try {
    try {
      fs.writeFileSync(fd, YAML.stringify(parsed), 'utf8');
      fs.fchmodSync(fd, mode);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temporary, target);
  } catch (error) {
    fs.rmSync(temporary, { force: true });
    throw error;
  }
  return parsed;
}
