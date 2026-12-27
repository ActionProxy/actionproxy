# Contributing to ActionProxy

If you want to add ActionProxy to your own application, start with
[the adoption guide](docs/ADOPTING.md). This page is for changes to
ActionProxy Community itself.

Check [open issues](https://github.com/ActionProxy/actionproxy/issues) before
starting. A small reproduction, a clearer error message or a fix to a
[starter example](docs/FIRST_ISSUES.md) makes a useful first contribution.
Report suspected vulnerabilities [privately](SECURITY.md).
Coding agents and automated contributors must read [AGENTS.md](AGENTS.md).

## Development setup

Use a Git clone, Node.js 24.23.0 (the CI version), Corepack and the
`sqlite3` command-line tool for SQLite tests. With nvm, run `nvm install`
from the repository root to select the pinned version. Then run the
following in the same directory.

```bash
corepack pnpm install --frozen-lockfile &&
corepack pnpm dev
```

Open [Quickstart](http://127.0.0.1:5173/#/demo) and run the guided proof.
The development command starts the mock gateway on port 8787 and the console
on 5173. Stop both with Ctrl+C before running browser tests. For port and
runtime problems, see [Troubleshooting](docs/TROUBLESHOOTING.md).

## Find the code and run focused checks

Tests live beside the code. Run the smallest relevant check first.

| Change | Start here | Command |
| --- | --- | --- |
| Policy, approvals or audit | [Gateway lifecycle](apps/server/src/services/action-gate.ts) | `corepack pnpm --filter @actionproxy/server test` |
| Console | [Dashboard](apps/web/src/components/Dashboard.tsx) | `corepack pnpm --filter @actionproxy/web test` |
| JavaScript | [External runner](packages/sdk-js/src/external-runner.ts) | `corepack pnpm --filter @actionproxy/sdk-js test` |
| MCP | [Stdio wrapper](packages/mcp-wrapper/src/wrap-server.ts) | `corepack pnpm --filter @actionproxy/mcp-wrapper test` |
| Launcher | [First run](scripts/first-run.mjs) | `corepack pnpm test:first-run` |

To run a single regression file, use the package's Vitest command from the
repository root. For example, check the approval and execution lifecycle.

```bash
corepack pnpm --filter @actionproxy/server exec vitest run src/services/action-gate.test.ts
```

For behavior changes, add a regression test with synthetic inputs. A change
to approval handling should show what happens before and after the decision,
including the case where the reviewer rejects the call. Preserve both the
original and edited inputs, append-only audit history and grant checks.
For HTTP changes, update the [API reference](docs/API_SPEC.md) and run
the [curl examples](examples/local-curl-demo/README.md).

Keep work within the [Community boundary](docs/COMMUNITY_CAPABILITIES.md).
Downstream tools and their credentials belong in the caller's executor.
Hosted services, agent runtimes, billing and workflow builders are outside
that boundary.

## Before opening a pull request

Run the full checks. The browser suite needs Playwright's Chromium build.

```bash
corepack pnpm lint
corepack pnpm test
corepack pnpm build
corepack pnpm --filter @actionproxy/web exec playwright install chromium
corepack pnpm test:e2e:community
```

For storage changes, set `ACTIONPROXY_TEST_POSTGRES_URL` to a disposable
Postgres 16 database and run `corepack pnpm test:postgres:no-skip`. This
suite applies migrations and writes fixtures. Use a dedicated database.
An ordinary test run without that variable skips the Postgres cases.

To check an external effect end to end, follow the
[file example](examples/external-runner/approved-file/README.md).
Record the action ID, approved arguments and actual invocation count.
The first receipt of a grant and a successful provider result are separate
events. Include [interrupted runs](docs/TROUBLESHOOTING.md#a-request-timed-out-or-the-runner-stopped)
in any change to retries.

### Refresh the public manifest

`PUBLIC_MANIFEST.json` records file hashes and modes. Refresh it after your
last change. **Review `git status --short` first.** The generator includes
untracked files unless Git ignores them. Keep local output, credentials
and customer data out of the checkout.

Stage only the intended changes, then run the following from the Git root.

```bash
corepack pnpm manifest:refresh
git add PUBLIC_MANIFEST.json
git diff --cached --stat
corepack pnpm verify:tracked-checkout
corepack pnpm verify:oss-boundary
```

Review the staged diff and commit the regenerated manifest with the files it
describes. Any later edit needs another refresh. For machine-readable results
use `node scripts/verify-public-export.mjs . --checkout --strict --json`.
For a clean ZIP, run `node scripts/verify-public-export.mjs . --strict --json --bootstrap`
**before** installing dependencies. This skips the TypeScript import check.
Use a Git clone for full verification, staging and manifest checks.

### Describe the change

Explain how to reproduce the issue and what changed for users. Include the
commands you ran, results, any untested paths and compatibility or security
effects. Update affected docs. Follow the [code of conduct](CODE_OF_CONDUCT.md).

By submitting a contribution, you agree that it is licensed under the
[Apache License 2.0](LICENSE). Maintainers incorporate accepted public changes
into the maintained source tree and preserve contributor attribution.
