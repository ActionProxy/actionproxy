import type { FastifyInstance } from 'fastify';
import type { createPqcDiagnostics } from '../security/pqc-readiness';
import { requireScope } from '../security/scopes';

export async function registerPqcReadinessRoutes(app: FastifyInstance, report: Awaited<ReturnType<typeof createPqcDiagnostics>>): Promise<void> {
  app.get('/v1/security/pqc-readiness', async (request) => {
    requireScope(request.authContext, 'admin:integrations');
    requireScope(request.authContext, 'audit:read');
    return report();
  });
}
