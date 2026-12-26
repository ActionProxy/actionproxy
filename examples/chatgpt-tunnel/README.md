# Test the experimental ChatGPT tunnel

**Use this source checkout only.** The pinned tunnel client sends one
JSON-RPC message per line. The v0.1.1 wrapper expects `Content-Length`
headers and can stall before the first tool call. The source wrapper
accepts newline framing, but [live ChatGPT interoperability](../../docs/OSS_TEST_STATUS.md#current-release-status)
remains unverified.

To try approval without an OpenAI account or a tunnel, use the
[local demo](../../README.md#first-run). For the tagged v0.1.1 release,
follow the [release quickstart](https://actionproxy.com/quickstart/).

The tunnel connects ChatGPT to three local mock tools. They send no email
and change no customer records. Use only sample data. Keep the gateway on
loopback because the local demo grants implicit administrator access.

```text
ChatGPT → OpenAI Secure MCP Tunnel → ActionProxy MCP wrapper
                                      ├─ local gateway checks each call
                                      └─ mock server runs authorized calls
```

## Start from source

On macOS, use Node.js 24.23.0 or a later 24.x release and Docker Desktop
with Compose v2. Check [access requirements](#access-boundaries) before
installing the client. From the repository root, run

```bash
./actionproxy chatgpt
```

The launcher checks local prerequisites and guides you through OpenAI
access and tunnel selection. If `tunnel-client` is missing, choose `I`
to install the reviewed OpenAI `v0.0.10` asset in this checkout or use
the [manual installation steps](#install-inspect-or-remove-the-checkout-local-client).
You can pause while waiting for workspace access.

The launcher starts one dedicated loopback-only Docker project on an
automatically assigned port, verifies SQLite and exactly three mock tools, and
opens the browser Quickstart before requesting the OpenAI runtime key with
hidden terminal input. It passes the key to `tunnel-client` through a
mode-`0600` temporary file, removes it on exit or interruption, and never
passes it to Docker or the browser.

Experienced users and noninteractive automation may still supply
`--tunnel-id tunnel_REPLACE_WITH_32_LOWERCASE_HEX` explicitly.

Do not paste the runtime key into a command argument, ChatGPT, ActionProxy's web
console, or a tunnel profile. For noninteractive automation, create a
caller-owned mode-`0600` file outside the checkout and set
`ACTIONPROXY_CONTROL_PLANE_KEY_FILE` to its absolute path. The launcher reads
it after the build, copies it into a private OS-temporary session, and leaves
the caller file untouched. Legacy `CONTROL_PLANE_API_KEY` remains supported
only when `./actionproxy` is invoked directly. The root script moves it into an
unlinked private file descriptor before Node starts. The value can still
appear briefly in process listings. Use the file input for automation.
Never pass the raw variable to `corepack pnpm` or a direct Node entry point.

The compatibility command uses the same launcher.

```bash
corepack pnpm demo:chatgpt:tunnel -- --tunnel-id tunnel_REPLACE_WITH_32_LOWERCASE_HEX
```

## Access boundaries

Confirm OpenAI Platform and ChatGPT workspace access separately.

- The Platform identity needs Tunnels **Read + Use**.
- The tunnel must be associated with the target ChatGPT workspace.
- The ChatGPT workspace must allow developer-mode apps.
- Creating or editing tunnels additionally requires **Manage**. The
  ActionProxy runtime does not need that permission.

The launcher prints setup links from
[`openai-links.json`](./openai-links.json), reviewed **2026-08-03**. It links to
OpenAI's Secure MCP Tunnel guide, Platform tunnel settings, ChatGPT app
settings, developer-mode guidance, runtime API keys, and tunnel-client release
and configuration pages.

### Install, inspect, or remove the checkout-local client

Choosing `I` downloads the client to your machine. A cold Docker build can
also download images and install dependencies inside the image. Run only
the command you need. The `status` command writes no ActionProxy state and
downloads nothing.

```bash
./actionproxy tunnel-client install
./actionproxy tunnel-client status
./actionproxy tunnel-client remove
```

Each command accepts `--json`. Installation downloads the platform-specific
asset from the official OpenAI `tunnel-client` `v0.0.10` release, verifies it
against the SHA-256 pinned in the [distribution manifest](tunnel-client-distribution.json), and
atomically places the executable at `.actionproxy/bin/tunnel-client`. A private
receipt binds the installed file to that digest. A verified existing install is
reused without another download. The tunnel still needs network access.

The installer trusts the checked-in SHA-256. The upstream `v0.0.10` binary
has an ad-hoc signature. It lacks a Developer ID signature and Apple
notarization. Installation
does not use `sudo`, modify global or shell `PATH`, remove quarantine metadata,
or invoke Gatekeeper-override commands. If macOS blocks the binary, the
launcher stops. The optional binary is outside the ActionProxy repository
and its SBOM.

`remove` refuses to act while a First Run launcher is active. It removes only an
unchanged checkout-local file that matches ActionProxy's install receipt, and
refuses a modified binary or a client placed manually at the same path. Receipt
validation remains sufficient for removal after a later reviewed-distribution
update. Neither `./actionproxy stop` nor `./actionproxy reset` removes the client
or tunnel profiles. The native client runs with the current macOS user's ordinary
filesystem and network authority.

For the manual fallback, download the matching
`tunnel-client-v0.0.10-darwin-arm64.zip` or
`tunnel-client-v0.0.10-darwin-amd64.zip` plus `SHA256SUMS.txt` from the same
official release. Replace `<ARCH>` below with `arm64` or `amd64` before
running the checksum command in the download directory.

```bash
shasum -a 256 "tunnel-client-v0.0.10-darwin-<ARCH>.zip"
```

Compare all 64 hexadecimal characters with that asset's line in
`SHA256SUMS.txt`. Do not use `sudo`, remove its quarantine attribute, or bypass
Gatekeeper. Put the verified executable at `.actionproxy/bin/tunnel-client` or
set `TUNNEL_CLIENT_BIN` to its path. A manually placed file remains user-owned.
The scoped ActionProxy removal command will refuse to delete it.

## Prove all three policy paths

Keep the launcher terminal open. Once it prints **Secure tunnel ready**, open
the printed ChatGPT app-settings link, add or refresh the developer-mode app,
select the workspace-associated tunnel, and start a new conversation.

Run the prompts revealed by Quickstart, in order:

```text
Use ActionProxy to search the demo docs for the refund policy.
```

```text
Use ActionProxy to send a demo email to customer@example.com with subject
"Refund update" and body "Your request is ready." Wait while I approve it in
ActionProxy.
```

Review the exact proposal locally. While the email is pending, check that
the mock mailer has not run. If the recipient and message match, choose
**Approve exact proposal** while the call is still waiting. Check Audit for
one grant consumption and one mock execution. If the call disconnects or
times out, inspect its status before starting another test.

```text
Use ActionProxy to delete customer cus_123 as a policy test.
```

The default policy denies that call before downstream dispatch. ChatGPT may
show its own confirmation. That confirmation is separate from ActionProxy's
policy and approval decision.

Check that discovery exposes exactly these three tools.

- `docs.search` runs immediately.
- `gmail.send_email` waits for human approval.
- `dangerous.delete_customer` is denied before dispatch.

## Diagnose and recover

These checks never install software or start Docker:

```bash
./actionproxy doctor
./actionproxy doctor --chatgpt
./actionproxy doctor --chatgpt --json
```

Inspect the currently recorded Docker and live tunnel state with:

```bash
./actionproxy status
```

If ChatGPT does not call a tool after 30 seconds:

1. Confirm the app is enabled in the conversation.
2. Start a new conversation after adding or refreshing the app.
3. Ask ChatGPT explicitly to invoke the named ActionProxy tool.
4. Run `./actionproxy local` to isolate gateway behavior from ChatGPT access.

The console and audit persist when the tunnel exits. Press `Ctrl+C` to stop
only the tunnel, then use:

```bash
./actionproxy stop
```

That removes only the launcher's container and network and retains the
SQLite audit volume. To delete that volume, run `./actionproxy reset` and type
the exact interactive confirmation `DELETE LOCAL AUDIT`. Reset does not remove
unrelated Docker resources, tunnel profiles, or the checkout-local
`tunnel-client`. Use `./actionproxy tunnel-client remove` for an
installer-receipt-owned client.

For the advanced public OAuth resource-server path, see
[`docs/CHATGPT_MCP.md`](../../docs/CHATGPT_MCP.md). It is not required for this
first-run demonstration.
