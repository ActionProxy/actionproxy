import type { PolicyFile } from './policy-types';
import { redactionOptionsFromPolicy, type RedactionOptions } from '../security/redaction';
import { writePolicy } from './load-policy';

export class PolicyManager {
  readonly redaction: RedactionOptions;

  constructor(
    private readonly policyPath: string,
    private readonly policy: PolicyFile,
  ) {
    this.redaction = redactionOptionsFromPolicy(policy);
  }

  getPolicy(): PolicyFile {
    return this.policy;
  }

  replacePolicy(input: unknown): PolicyFile {
    const nextPolicy = writePolicy(this.policyPath, input);
    this.policy.version = nextPolicy.version;
    this.policy.default = nextPolicy.default;
    this.policy.tools = nextPolicy.tools;
    // Registered routes share this object for the lifetime of the gateway.
    Object.assign(this.redaction, redactionOptionsFromPolicy(nextPolicy));
    return this.policy;
  }
}
