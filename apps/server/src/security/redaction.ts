import type { ActionReceiptRecord, JsonObject, RemediationDescriptor, ToolCallRecord } from '../models';
import type { PolicyFile } from '../policy/policy-types';
import { isModelVisibleResultWithheld, WITHHELD_MODEL_RESULT_MESSAGE } from './result-visibility';

const DEFAULT_SENSITIVE_KEYS = new Set([
  'accesstoken',
  'apikey',
  'apitoken',
  'authorization',
  'bottoken',
  'clientsecret',
  'credential',
  'credentials',
  'password',
  'privatekey',
  'refreshtoken',
  'secret',
  'sessiontoken',
  'signingsecret',
  'token',
  'webhooksecret',
]);

const TOOL_CALL_RESULT_AUTHORIZATION_PATHS = [
  'grant.nonce',
  'grant.signature',
  'receipt.signature',
] as const;

export interface RedactionOptions {
  fields?: string[];
  replacement?: string;
}

export function redactionOptionsFromPolicy(policy: PolicyFile): RedactionOptions {
  const fields = new Set<string>();
  for (const rule of [policy.default, ...Object.values(policy.tools)]) {
    for (const field of rule.redaction?.fields ?? []) fields.add(field);
  }
  return { fields: [...fields], replacement: '[REDACTED]' };
}

export function redactJsonObject(value: JsonObject, options: RedactionOptions = {}): JsonObject {
  return redactValue(value, pathSet(options.fields ?? []), options.replacement ?? '[REDACTED]', []) as JsonObject;
}

export function redactJsonObjectAtPath(
  value: JsonObject,
  rootPath: string,
  options: RedactionOptions = {},
): JsonObject {
  const path = rootPath.split('.').map((part) => part.trim()).filter(Boolean);
  return redactValue(value, pathSet(options.fields ?? []), options.replacement ?? '[REDACTED]', path) as JsonObject;
}

export function redactToolCallResult(value: JsonObject, options: RedactionOptions = {}): JsonObject {
  const fields = [...(options.fields ?? []), ...TOOL_CALL_RESULT_AUTHORIZATION_PATHS];
  // A receipt stores the outcome directly, while external tool calls wrap it
  // in externalExecutionOutcome. Keep legacy relative paths in both cases.
  for (const field of options.fields ?? []) {
    if (field.trim().startsWith('result.')) {
      const path = field.trim().slice('result.'.length);
      fields.push(path, 'externalExecutionOutcome.' + path);
    }
  }
  return redactJsonObject(value, { ...options, fields });
}

export function redactReceiptSignature<T extends { signature: string }>(
  receipt: T,
  options: RedactionOptions = {},
): T {
  return { ...receipt, signature: options.replacement ?? '[REDACTED]' };
}

// Context and rule evaluation are alternate views of the same arguments.
// Expand only the known provenance aliases so unrelated values remain visible.
export function redactPolicyEvidence<T>(value: T, options: RedactionOptions): T {
  const paths = pathSet(options.fields ?? []);
  const masked = new Set<string>();
  if (paths.has('input.amount') || paths.has('input.amountCents')) {
    masked.add('amount');
    masked.add('amountThreshold');
  }
  if (paths.has('input.currency')) masked.add('currency');
  for (const key of masked) paths.add('canonicalPolicyContext.' + key + '.value');
  if (masked.size && isRecord(value) && Array.isArray(value.ruleEvaluations)) {
    value.ruleEvaluations.forEach((rule, i) => {
      if (!isRecord(rule) || !Array.isArray(rule.conditions)) return;
      rule.conditions.forEach((condition, j) => {
        if (isRecord(condition) && typeof condition.key === 'string' && masked.has(condition.key)) {
          paths.add(`ruleEvaluations.${i}.conditions.${j}.actual`);
        }
      });
    });
  }
  return redactValue(value, paths, options.replacement ?? '[REDACTED]', []) as T;
}

export function redactEnvelope<T>(value: T, options: RedactionOptions): T {
  return redactValue(value, pathSet(options.fields ?? []), options.replacement ?? '[REDACTED]', []) as T;
}

function redactMetadata(metadata: JsonObject, options: RedactionOptions): JsonObject {
  // Retain support for older unqualified metadata paths.
  const fields = options.fields?.flatMap((field) => [field, 'metadata.' + field]);
  return redactJsonObjectAtPath(metadata, 'metadata', { ...options, fields });
}

export function redactToolCall<T extends ToolCallRecord>(
  toolCall: T,
  redaction: RedactionOptions,
): T {
  const withholdModelResult = isModelVisibleResultWithheld(toolCall);
  return {
    ...toolCall,
    actionEnvelope: redactEnvelope(toolCall.actionEnvelope, redaction),
    canonicalPolicyContext: redactPolicyEvidence({ canonicalPolicyContext: toolCall.canonicalPolicyContext }, redaction).canonicalPolicyContext,
    decisionTrace: redactPolicyEvidence(toolCall.decisionTrace, redaction),
    input: redactJsonObjectAtPath(toolCall.input, 'input', redaction),
    metadata: redactMetadata(toolCall.metadata, redaction),
    error: withholdModelResult ? WITHHELD_MODEL_RESULT_MESSAGE : toolCall.error,
    result: withholdModelResult
      ? undefined
      : isRecord(toolCall.result)
        ? redactToolCallResult(toolCall.result, redaction)
        : toolCall.result,
  };
}

export function redactReceipt(
  receipt: ActionReceiptRecord,
  redaction: RedactionOptions,
  resultWithheld = false,
): ActionReceiptRecord {
  const safeReceipt = redactReceiptSignature({
    ...receipt,
    source: redactEnvelope({ source: receipt.source }, redaction).source,
  }, redaction);
  if (!receipt.outcome) return safeReceipt;
  return {
    ...safeReceipt,
    outcome: {
      ...receipt.outcome,
      error: resultWithheld && receipt.outcome.error ? WITHHELD_MODEL_RESULT_MESSAGE : receipt.outcome.error,
      remediation: receipt.outcome.remediation ? redactRemediation(receipt.outcome.remediation, redaction) : undefined,
      result: resultWithheld
        ? undefined
        : receipt.outcome.result
          ? redactToolCallResult(receipt.outcome.result, redaction)
          : undefined,
    },
  };
}

export function redactRemediation(remediation: RemediationDescriptor, redaction: RedactionOptions): RemediationDescriptor {
  return {
    ...remediation,
    action: redactEnvelope(remediation.action, redaction),
    evidence: remediation.evidence ? redactJsonObject(remediation.evidence, redaction) : undefined,
    input: remediation.input ? redactJsonObjectAtPath(remediation.input, 'input', redaction) : undefined,
    metadata: remediation.metadata ? redactMetadata(remediation.metadata, redaction) : undefined,
  };
}

function redactValue(value: unknown, redactedPaths: Set<string>, replacement: string, path: string[]): unknown {
  if (Array.isArray(value)) {
    return value.map((item, index) => redactValue(item, redactedPaths, replacement, [...path, String(index)]));
  }

  if (!isRecord(value)) return value;

  const output: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    const childPath = [...path, key];
    if (shouldRedact(key, childPath, redactedPaths)) {
      output[key] = replacement;
      continue;
    }
    output[key] = redactValue(item, redactedPaths, replacement, childPath);
  }
  return output;
}

function shouldRedact(key: string, path: string[], redactedPaths: Set<string>): boolean {
  const normalizedKey = key.replaceAll(/[-_\s]/g, '').toLowerCase();
  if (DEFAULT_SENSITIVE_KEYS.has(normalizedKey) || DEFAULT_SENSITIVE_KEYS.has(key.toLowerCase())) return true;

  const normalizedPath = path.join('.');
  return redactedPaths.has(normalizedPath);
}

function pathSet(fields: string[]): Set<string> {
  return new Set(fields.map((field) => field.trim()).filter(Boolean));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}
