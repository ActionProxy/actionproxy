import Fastify from 'fastify';
import { createPqcDiagnostics } from './security/pqc-readiness';
import { registerPqcReadinessRoutes } from './routes/pqc-readiness';
import { assertSafeStartupConfig, unsafeLocalBindWarning, withConfigDefaults, type AppConfig } from './config';
import { loadPolicy } from './policy/load-policy';
import { PolicyManager } from './policy/policy-manager';
import type { DeterministicPolicyProvider } from './policy/policy-provider';
import { LocalDevStore } from './storage/local-dev-store';
import { JsonlAuditStore } from './storage/jsonl-audit-store';
import { SqliteStore } from './storage/sqlite-store';
import { PostgresStore } from './storage/postgres-store';
import type { PolicyVersionStore } from './storage/migrate';
import type { Store } from './storage/store';
import type { AuditStore } from './storage/audit-store';
import { ToolRegistry } from './services/tool-registry';
import { registerMockTools } from './tools/mock-tools';
import { ActionProxyService } from './services/action-gate';
import { registerHealthRoutes } from './routes/health';
import { registerToolCallRoutes } from './routes/tool-calls';
import { registerApprovalRoutes } from './routes/approvals';
import type { ApprovalRouteOptions } from './routes/approvals';
import { registerAuditRoutes } from './routes/audit';
import { registerAuthorizedActionRoutes } from './routes/authorized-actions';
import type { AuthorizedActionRouteOptions } from './routes/authorized-actions';
import { registerPolicyRoutes } from './routes/policy';
import { registerPolicyDetectorRoutes } from './routes/policy-detector';
import { registerSlackRoutes } from './routes/slack';
import { registerTelegramRoutes } from './routes/telegram';
import { registerIntegrationRoutes } from './routes/integrations';
import { registerAuthRoutes } from './routes/auth';
import { registerExecutionGrantRoutes } from './routes/execution-grants';
import { registerReceiptRoutes } from './routes/receipts';
import { registerApproverRoutes } from './routes/approvers';
import { registerDashboardRoutes } from './routes/dashboard';
import { registerWebAppRoutes } from './routes/web';
import { registerMcpRoutes } from './routes/mcp';
import type { McpRouteExtensionOptions } from './routes/mcp';
import { registerQuickstartStatusRoutes } from './routes/quickstart-status';
import { IntegrationConfigService } from './integrations/integration-config';
import { ApprovalNotificationFanout } from './integrations/approval-notifications';
import { EmailService } from './integrations/email/email-service';
import { SlackService } from './integrations/slack/slack-service';
import { TelegramService } from './integrations/telegram/telegram-service';
import { ApproverDirectoryService } from './services/approver-directory';
import { PolicyDetectorService } from './services/policy-detector';
import { AuthService } from './security/auth-service';
import { ChainedAuditStore } from './security/audit-chain';
import { hashJson } from './security/crypto';
import { ExecutionGrantService } from './security/execution-grants';
import { registerSecurityHooks } from './security/http-security';
import type { HttpErrorProjector, McpRequestAuthentication } from './security/http-security';
import { redactionOptionsFromPolicy } from './security/redaction';
import { createTelemetryRecorder } from './telemetry/telemetry';
import { createExecutionAuthorizationAuthority } from './contracts/execution-authorization';
import { createNativeExecutionAuthorizationAuthority } from './contracts/native-execution-authorization';
import type { ActionProxyAppContext } from './app-context';
import { QuickstartStatusService } from './services/quickstart-status';

export interface BuildAppOverrides {
  /** Test/conformance seam; production uses the built-in deterministic YAML provider. */
  policyProvider?: DeterministicPolicyProvider;
  /** Test/conformance seam for bounded executor and failure-injection coverage. */
  registerTools?: (tools: ToolRegistry) => void;
}

export interface AppStores {
  auditStore: AuditStore;
  store: Store;
}

export interface AppExtension<Modules> {
  /** Edition-owned scopes accepted by authentication and exposed by `/v1/me`. */
  additionalScopes?: readonly string[];
  createApprovalRouteOptions?: (
    context: ActionProxyAppContext,
    modules: Modules,
  ) => ApprovalRouteOptions | Promise<ApprovalRouteOptions>;
  createAuthorizedActionRouteOptions?: (
    context: ActionProxyAppContext,
    modules: Modules,
  ) => AuthorizedActionRouteOptions | Promise<AuthorizedActionRouteOptions>;
  createIntegrationConfig?: (config: ReturnType<typeof withConfigDefaults>) => IntegrationConfigService;
  createMcpRouteOptions?: (
    context: ActionProxyAppContext,
    modules: Modules,
  ) => McpRouteExtensionOptions | Promise<McpRouteExtensionOptions>;
  /** Private-edition seam for storage implementations that extend the Community store contract. */
  createStores?: (config: ReturnType<typeof withConfigDefaults>) => Promise<AppStores>;
  createModules: (context: ActionProxyAppContext) => Modules | Promise<Modules>;
  /**
   * Declared before startup validation so a composed edition can replace MCP
   * OAuth with a server-trusted transport principal resolver.
   */
  mcpRequestAuthentication?: McpRequestAuthentication;
  /** Private-edition static HTTP projection for errors absent from Community. */
  projectHttpError?: HttpErrorProjector;
  registerIntegrationRoutes?: (context: ActionProxyAppContext, modules: Modules) => void | Promise<void>;
  registerRoutes?: (context: ActionProxyAppContext, modules: Modules) => void | Promise<void>;
}

export function buildApp(config: AppConfig, overrides: BuildAppOverrides = {}) {
  return buildComposedApp(config, overrides);
}

export function buildExtendedApp<Modules>(
  config: AppConfig,
  extension: AppExtension<Modules>,
  overrides: BuildAppOverrides = {},
) {
  return buildComposedApp(config, overrides, extension);
}

async function buildComposedApp<Modules>(
  config: AppConfig,
  overrides: BuildAppOverrides,
  extension?: AppExtension<Modules>,
) {
  const resolvedConfig = withConfigDefaults(config);
  const strictPqc = resolvedConfig.auth.pqc?.profile === 'pqc_required';
  if (strictPqc && extension) throw new Error('PQC-required currently supports the Community boundary only; platform extensions are not in the verified trust scope.');
  const extensionMcpRequestAuthentication = extension?.mcpRequestAuthentication;
  assertSafeStartupConfig(resolvedConfig, {
    injectedMcpAuthentication: extensionMcpRequestAuthentication !== undefined,
  });
  const app = Fastify({ bodyLimit: 1024 * 1024, routerOptions: { maxParamLength: 256 }, http: { maxHeaderSize: 32 * 1024 }, logger: { level: resolvedConfig.logLevel } });
  const startupWarning = unsafeLocalBindWarning(resolvedConfig);
  if (startupWarning) {
    app.log.warn(startupWarning);
  }

  const policy = loadPolicy(resolvedConfig.policyPath);
  const policyManager = new PolicyManager(resolvedConfig.policyPath, policy);
  const stores = extension?.createStores
    ? await extension.createStores(resolvedConfig)
    : await createStores(resolvedConfig);
  const store = stores.store;
  const auditStore = new ChainedAuditStore(stores.auditStore);
  const telemetry = createTelemetryRecorder(resolvedConfig.telemetry);
  const authService = new AuthService(resolvedConfig.auth, store, undefined, extension?.additionalScopes);
  authService.initialize();
  await authService.ensureWorkspace();
  const pqcDiagnostics = await createPqcDiagnostics(resolvedConfig, authService, auditStore);
  if (hasCloseHook(store)) {
    app.addHook('onClose', async () => {
      await store.close();
    });
  }
  await recordPolicyVersion(store, policy);
  const localExecutionMode = resolvedConfig.localExecution?.mode ?? 'disabled';
  const executionAuthorizations = createExecutionAuthorizationAuthority();
  const nativeExecutionAuthorizations = createNativeExecutionAuthorizationAuthority();
  const tools = new ToolRegistry(executionAuthorizations);
  if (localExecutionMode === 'mock') {
    registerMockTools(tools);
  }
  overrides.registerTools?.(tools);
  const integrationConfig = extension?.createIntegrationConfig?.(resolvedConfig)
    ?? new IntegrationConfigService(resolvedConfig);
  const approverDirectory = new ApproverDirectoryService(store);
  const policyDetector = new PolicyDetectorService(store, auditStore);
  const slackService = new SlackService(() => integrationConfig.getEffectiveSlackConfig());
  const telegramService = new TelegramService(() => integrationConfig.getEffectiveTelegramConfig());
  const emailService = new EmailService(() => integrationConfig.getEffectiveEmailConfig());
  const approvalChannels = strictPqc ? [] : [slackService, telegramService, emailService];
  const approvalNotifier = new ApprovalNotificationFanout(approvalChannels);
  let actionProxy: ActionProxyService;
  const executionGrants = new ExecutionGrantService(
    resolvedConfig.executionGrants,
    store,
    auditStore,
    telemetry,
    () => hashJson(policyManager.getPolicy()),
    executionAuthorizations,
    async (toolCall, input) => {
      await actionProxy.assertExternalDispatchCurrent(toolCall, input);
      return undefined;
    },
    nativeExecutionAuthorizations.verifier,
  );
  const redaction = redactionOptionsFromPolicy(policy);

  actionProxy = new ActionProxyService({
    approvalNotifier,
    auditStore,
    executionGrants,
    executionAuthorizations,
    policy,
    policyVersionHash: policyHash(policy),
    policyVersionId: `policy_${policyHash(policy).slice(0, 16)}`,
    policyDetector,
    policyProvider: overrides.policyProvider,
    receiptSigningSecret: resolvedConfig.executionGrants.secret,
    receiptMacKeys: resolvedConfig.macKeys,
    store,
    telemetry,
    localExecutionMode,
    approverDirectory,
    tools,
    workspaceId: resolvedConfig.auth.workspaceId,
  });
  const context: ActionProxyAppContext = {
    actionProxy,
    app,
    approverDirectory,
    auditStore,
    authService,
    config: resolvedConfig,
    executionGrants,
    integrationConfig,
    nativeExecutionAuthorizationIssuer: nativeExecutionAuthorizations.issuer,
    policyDetector,
    policyManager,
    rawAuditStore: stores.auditStore,
    redaction,
    store,
    telemetry,
  };
  const extensionModules = extension
    ? await extension.createModules(context)
    : undefined;
  const mcpExtensionOptions = extension?.createMcpRouteOptions && extensionModules !== undefined
    ? await extension.createMcpRouteOptions(context, extensionModules)
    : undefined;
  const authorizedActionRouteOptions =
    extension?.createAuthorizedActionRouteOptions && extensionModules !== undefined
      ? await extension.createAuthorizedActionRouteOptions(context, extensionModules)
      : undefined;
  const approvalRouteOptions =
    extension?.createApprovalRouteOptions && extensionModules !== undefined
      ? await extension.createApprovalRouteOptions(context, extensionModules)
      : undefined;
  if (
    extensionMcpRequestAuthentication &&
    mcpExtensionOptions?.requestAuthentication &&
    mcpExtensionOptions.requestAuthentication !== extensionMcpRequestAuthentication
  ) {
    throw new Error(
      'The composed MCP request authentication resolver must be declared once on AppExtension.',
    );
  }
  const mcpRequestAuthentication =
    extensionMcpRequestAuthentication ?? mcpExtensionOptions?.requestAuthentication;
  registerSecurityHooks(app, resolvedConfig, authService, {
    mcpRequestAuthentication,
    projectHttpError: extension?.projectHttpError,
  });
  await registerHealthRoutes(app);
  await registerPqcReadinessRoutes(app, pqcDiagnostics);
  if (resolvedConfig.quickstart.enabled) {
    const quickstartStatus = new QuickstartStatusService({
      sessionId: resolvedConfig.quickstart.sessionId!,
      updateToken: resolvedConfig.quickstart.updateToken!,
    });
    await registerQuickstartStatusRoutes(app, quickstartStatus);
  }
  await registerAuthRoutes(app, authService, auditStore);
  await registerToolCallRoutes(app, actionProxy, redaction, {
    environment: resolvedConfig.deployment?.mode ?? 'local',
    quickstart: resolvedConfig.quickstart.enabled
      ? {
          originToken: resolvedConfig.quickstart.originToken!,
          sessionId: resolvedConfig.quickstart.sessionId!,
        }
      : undefined,
  });
  await registerApprovalRoutes(app, actionProxy, redaction, approvalRouteOptions);
  await registerAuditRoutes(app, auditStore, redaction, telemetry);
  await registerAuthorizedActionRoutes(app, store, authorizedActionRouteOptions);
  await registerPolicyRoutes(app, policyManager, auditStore, {
    approverDirectory,
    environment: resolvedConfig.deployment?.mode ?? 'local',
    policyDetector,
  });
  await registerPolicyDetectorRoutes(app, policyDetector, policyManager, { approverDirectory });
  if (extension?.registerIntegrationRoutes && extensionModules !== undefined) {
    await extension.registerIntegrationRoutes(context, extensionModules);
  } else {
    await registerIntegrationRoutes(app, integrationConfig, auditStore, {
      approverDirectory,
      policyDetector,
      policyManager,
    });
  }
  await registerDashboardRoutes(app, {
    auditStore,
    config: resolvedConfig,
    integrationConfig,
    policyManager,
    redaction,
    store,
  });
  await registerExecutionGrantRoutes(app, executionGrants);
  await registerReceiptRoutes(app, store);
  await registerMcpRoutes(app, {
    actionProxy,
    config: resolvedConfig,
    redaction,
    store,
    ...mcpExtensionOptions,
    requestAuthentication: mcpRequestAuthentication,
  });
  await registerApproverRoutes(app, approverDirectory, auditStore, {
    telegram: {
      configProvider: () => integrationConfig.getEffectiveTelegramConfig(),
    },
  });
  if (!strictPqc) {
    await registerSlackRoutes(app, actionProxy, {
      approverDirectory,
      authService,
      signingSecretProvider: () => integrationConfig.getSlackSigningSecret(),
    });
    await registerTelegramRoutes(app, actionProxy, {
      approverDirectory,
      authService,
      configProvider: () => integrationConfig.getEffectiveTelegramConfig(),
    });
  }
  if (extension?.registerRoutes && extensionModules !== undefined) {
    await extension.registerRoutes(context, extensionModules);
  }
  await registerWebAppRoutes(app, resolvedConfig.webDistPath);

  return app;
}

async function createStores(config: AppConfig): Promise<AppStores> {
  if (config.storage?.mode === 'sqlite') {
    const sqliteStore = new SqliteStore(config.storage.sqlitePath);
    return { auditStore: sqliteStore, store: sqliteStore };
  }

  if (config.storage?.mode === 'postgres') {
    if (!config.storage.databaseUrl) {
      throw new Error('ACTIONPROXY_STORAGE=postgres requires DATABASE_URL.');
    }
    const postgresStore = await PostgresStore.connect(config.storage.databaseUrl);
    return { auditStore: postgresStore, store: postgresStore };
  }

  return {
    auditStore: new JsonlAuditStore(config.dataDir),
    store: new LocalDevStore(config.approverDirectoryPath ?? `${config.dataDir}/approver-directory.local.json`),
  };
}

async function recordPolicyVersion(store: Store, policy: unknown): Promise<void> {
  if (!hasPolicyVersionStore(store)) return;

  const hash = policyHash(policy).slice(0, 16);
  await store.recordPolicyVersion({
    createdAt: new Date().toISOString(),
    id: `policy_${hash}`,
    policy: policy as Parameters<PolicyVersionStore['recordPolicyVersion']>[0]['policy'],
    version: String((policy as { version?: unknown }).version ?? 'unknown'),
  });
}

function policyHash(policy: unknown): string {
  return hashJson(policy);
}

function hasPolicyVersionStore(store: Store): store is Store & PolicyVersionStore {
  return 'recordPolicyVersion' in store && typeof store.recordPolicyVersion === 'function';
}

function hasCloseHook(store: Store): store is Store & { close: () => Promise<void> } {
  return 'close' in store && typeof store.close === 'function';
}
