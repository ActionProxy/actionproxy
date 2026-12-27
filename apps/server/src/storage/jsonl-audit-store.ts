import fs from 'node:fs';
import path from 'node:path';
import type { AuditEvent } from '../models';
import type { AuditListFilters, AuditListLimit, AuditStore } from './audit-store';

export class JsonlAuditStore implements AuditStore {
  private readonly auditPath: string;
  private head?: { line: string; stat: fs.BigIntStats };
  private needsSeparator = false;
  private readonly eventIds = new Set<string>();

  constructor(dataDir: string) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.auditPath = path.join(dataDir, 'audit.jsonl');
    if (!fs.existsSync(this.auditPath)) {
      fs.writeFileSync(this.auditPath, '', { flag: 'wx', mode: 0o600 });
    }
    const raw = fs.readFileSync(this.auditPath, 'utf8');
    this.needsSeparator = raw.length > 0 && !raw.endsWith('\n');
    const existing = raw.trim();
    if (existing) {
      for (const line of existing.split('\n')) {
        try {
          const event = JSON.parse(line) as Pick<AuditEvent, 'id'>;
          if (event.id) this.eventIds.add(event.id);
        } catch {
          // Preserve the existing append-only file. Verification surfaces an
          // invalid row; initialization must not silently rewrite it.
        }
      }
    }
  }

  async append(event: AuditEvent): Promise<void> {
    if (this.eventIds.has(event.id)) return;
    const line = JSON.stringify(event);
    fs.appendFileSync(this.auditPath, (this.needsSeparator ? '\n' : '') + line + '\n', 'utf8');
    this.needsSeparator = false;
    this.eventIds.add(event.id);
    try {
      this.head = { line, stat: fs.statSync(this.auditPath, { bigint: true }) };
    } catch {
      // The append already succeeded. A cache miss must not invite a retry.
      this.head = undefined;
    }
  }

  async list(limit: AuditListLimit = 100, filters: AuditListFilters = {}): Promise<AuditEvent[]> {
    // ChainedAuditStore asks for the preceding row on every append. Retain
    // just that immutable line, never a caller-owned object or a verification
    // result. Re-read after external changes. JSONL still needs a single writer.
    if (this.head && limit === 1 && !Object.keys(filters).length) {
      const current = fs.statSync(this.auditPath, { bigint: true });
      const { stat, line } = this.head;
      if (stat.dev === current.dev && stat.ino === current.ino && stat.size === current.size &&
          stat.mtimeNs === current.mtimeNs && stat.ctimeNs === current.ctimeNs) {
        return [JSON.parse(line) as AuditEvent];
      }
      this.head = undefined;
    }
    const text = fs.readFileSync(this.auditPath, 'utf8');
    this.needsSeparator = text.length > 0 && !text.endsWith('\n');
    const raw = text.trim();
    if (!raw) return [];
    const safeLimit = limit === 'all' ? undefined : Number.isFinite(limit) ? Math.max(1, Math.trunc(limit)) : 100;

    const events = raw
      .split('\n')
      .map((line) => JSON.parse(line) as AuditEvent)
      .filter((event) => auditEventInRange(event, filters));

    return (safeLimit === undefined ? events : events.slice(-safeLimit)).reverse();
  }
}

function auditEventInRange(event: AuditEvent, filters: AuditListFilters): boolean {
  if (filters.from && event.timestamp < filters.from) return false;
  if (filters.to && event.timestamp > filters.to) return false;
  if (filters.toolCallId && event.toolCallId !== filters.toolCallId) return false;
  if (filters.workspaceId && event.workspaceId !== filters.workspaceId) return false;
  return true;
}
