import type { ActionReceiptRecord } from '../models';
import { hashJson, hmacSha256Hex, safeEqual, stableStringify } from './crypto';
import { MacKeyring, type MacKeyringConfig } from './mac-keyring';

export const ACTION_RECEIPT_KEY_ID = 'actionproxy-local-hmac-v1';

export function signReceipt(secret: string | MacKeyringConfig, record: Omit<ActionReceiptRecord, 'receiptHash' | 'signature'>): ActionReceiptRecord {
  const keyring = typeof secret === 'string' ? undefined : new MacKeyring(secret);
  const unsigned = keyring ? { ...record, keyId: keyring.activeKeyId, version: 'actionproxy.receipt.v2' as const } : record;
  if (!keyring && unsigned.version !== 'actionproxy.receipt.v1') throw new Error('Receipt v2 requires a MAC keyring.');
  const material = receiptMaterial(unsigned);
  const receiptHash = hashJson(material);
  const message = stableStringify({ ...material, receiptHash });
  const signature = keyring ? keyring.sign('receipt', message) : hmacSha256Hex(secret as string, message);
  return {
    ...unsigned,
    receiptHash,
    signature,
  };
}

export function verifyReceipt(secret: string | MacKeyringConfig, record: ActionReceiptRecord): boolean {
  const { receiptHash, signature, ...unsigned } = record;
  const material = receiptMaterial(unsigned);
  const expectedHash = hashJson(material);
  if (!safeEqual(receiptHash, expectedHash)) return false;
  const message = stableStringify({ ...material, receiptHash });
  if (record.signatureAlg !== 'HMAC-SHA256') return false;
  if (typeof secret !== 'string') {
    const keyring = new MacKeyring(secret);
    if (record.version === 'actionproxy.receipt.v2') return keyring.verify('receipt', message, signature, record.keyId);
    return record.version === 'actionproxy.receipt.v1' && keyring.verifyLegacy('receipt', message, signature);
  }
  return record.version === 'actionproxy.receipt.v1' && safeEqual(signature, hmacSha256Hex(secret, message));
}

function receiptMaterial(record: Omit<ActionReceiptRecord, 'receiptHash' | 'signature'>): Record<string, unknown> {
  return {
    approvalId: record.approvalId,
    approvedEnvelopeHash: record.approvedEnvelopeHash,
    approvedInputHash: record.approvedInputHash,
    createdAt: record.createdAt,
    decisionActor: record.decisionActor,
    decisionAuth: record.decisionAuth,
    decisionKind: record.decisionKind,
    executionMode: record.executionMode,
    expiresAt: record.expiresAt,
    id: record.id,
    issuedAt: record.issuedAt,
    keyId: record.keyId,
    operation: record.operation,
    originalEnvelopeHash: record.originalEnvelopeHash,
    originalInputHash: record.originalInputHash,
    policyDecision: record.policyDecision,
    policyReason: record.policyReason,
    policyRisk: record.policyRisk,
    policyVersionHash: record.policyVersionHash,
    policyVersionId: record.policyVersionId,
    protocol: record.protocol,
    reviewHash: record.reviewHash,
    signatureAlg: record.signatureAlg,
    source: record.source,
    toolCallId: record.toolCallId,
    toolName: record.toolName,
    version: record.version,
    workspaceId: record.workspaceId,
  };
}
