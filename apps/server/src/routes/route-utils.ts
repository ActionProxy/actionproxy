import { isUtf8 } from 'node:buffer';
import { Readable } from 'node:stream';
import { assertNoDuplicateJsonKeys, CanonicalizationError } from '../contracts/action-request';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { ConflictError, ForbiddenError, NotFoundError, UnauthorizedError } from '../errors';
import type { AuthContext } from '../models';
import type { HttpErrorProjector } from '../security/http-security';

// Validate the original bytes before Fastify decodes JSON and discards duplicate keys.
// Keep its parser (including prototype checks) and the configured per-route limit.
export async function rejectAmbiguousJson(request: FastifyRequest, _reply: FastifyReply, payload: NodeJS.ReadableStream) {
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of payload) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    length += buffer.byteLength;
    if (length > request.routeOptions.bodyLimit) {
      throw Object.assign(new Error('Request body is too large.'), { statusCode: 413 });
    }
    chunks.push(buffer);
  }
  const body = Buffer.concat(chunks);
  if (request.headers['content-type']?.split(';', 1)[0]?.trim().toLowerCase() === 'application/json') {
    try {
      if (!isUtf8(body)) throw new CanonicalizationError('Expected UTF-8 JSON.');
      assertNoDuplicateJsonKeys(body.toString('utf8'));
    } catch (error) {
      const message = error instanceof CanonicalizationError ? error.message : 'Invalid JSON string.';
      throw Object.assign(new Error(message), { statusCode: 400 });
    }
  }
  return Object.assign(Readable.from([body]), { receivedEncodedLength: length });
}

export function authContext(request: FastifyRequest): AuthContext {
  if (!request.authContext) return localRouteContext();
  return request.authContext;
}

export function mapKnownError(
  reply: FastifyReply,
  error: unknown,
  projectExtensionError?: HttpErrorProjector,
) {
  const projected = projectExtensionError?.(error);
  if (projected) return reply.status(projected.statusCode).send(projected.body);
  if (error instanceof NotFoundError) return reply.status(404).send({ error: 'not_found', message: error.message });
  if (error instanceof ConflictError) return reply.status(409).send({ error: 'conflict', message: error.message });
  if (error instanceof UnauthorizedError) return reply.status(401).send({ error: 'unauthorized', message: error.message });
  if (error instanceof ForbiddenError) return reply.status(403).send({ error: 'forbidden', message: error.message });
  throw error;
}

export function headerValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

function localRouteContext(): AuthContext {
  return {
    authProvider: 'none',
    displayName: 'local-admin',
    groups: ['actionproxy-admins', 'actionproxy-approvers'],
    principalId: 'local-admin',
    principalType: 'local',
    scopes: ['*'],
    workspaceId: 'default',
  };
}
