# Approve a local file with ActionProxy

This standalone example uses the published `@actionproxy/sdk-js@0.1.1` client
over HTTP. The gateway checks policy and asks for approval. A separate Node.js
process writes one temporary Markdown file with sample text.

**Keep this exercise local.** Use the default policy, synthetic data and one
proposal at a time. In the v0.1.1 console, switching reviews can carry over
edits, and saving an incomplete rule can drop conditions. Avoid edits and
policy saves. Leave business systems and credentials disconnected.

## 1. Start the local gateway

If you already completed the guided proof, keep the gateway running and skip
to step 2. Otherwise, start Docker Desktop on macOS. Use Git and Node.js 22–24
(24 recommended). In Terminal, open a directory without an existing
`actionproxy` folder and paste the following block.

```bash
git clone --branch v0.1.1 --depth 1 https://github.com/ActionProxy/actionproxy.git &&
cd actionproxy &&
./actionproxy local
```

Wait for Quickstart to open. If the browser stays closed, run
`./actionproxy status` in the checkout and open its Quickstart URL.
Select **Run guided proof**. After the search, choose **Review this approval**
for the mock email. Check the recipient and text, select **Approve exact
proposal** and follow **Return now** to see the deletion blocked. Keep the
gateway running.

## 2. Propose a temporary file

Run `./actionproxy status` in the gateway checkout. Look for the healthy
gateway on `127.0.0.1` and note the port after the colon. Docker assigns
it on startup.

This example is a [separate download](https://actionproxy.com/quickstart/#first-real-tool)
from the v0.1.1 source. In the download folder, compare the output of
`shasum -a 256 approved-file.tar.gz` with the
[SHA-256 checksum](https://actionproxy.com/examples/approved-file.sha256)
before running it. Extract the archive into an empty directory.

In Terminal, open the extracted folder containing `approved-file.mjs` and
`package-lock.json`. Paste this block in zsh or bash. When prompted,
enter only the gateway port number.

```bash
npm ci --ignore-scripts &&
printf 'Gateway port: ' &&
IFS= read -r port &&
if [[ $port =~ ^[1-9][0-9]{3,4}$ ]] && (( port >= 1024 && port <= 65535 )); then
  node approved-file.mjs --gateway "http://127.0.0.1:$port"
else
  echo 'Use the port number from ./actionproxy status.'
fi
```

The runner prints an action ID, review link and proposed file path. It polls
for a decision with a 15-minute timeout. A slow response can arrive later.
The file does not exist yet.

## 3. Approve once, then try rejecting

1. Open the printed review link and select `local.write_note` under **Pending
   approvals**. Expand **Technical details and integrity evidence**. Match
   **Tool call** to the printed action ID and the filename to the printed path.
   Check the sample text. If anything differs or you see an unexpected edit,
   stop.
2. Select **Approve exact proposal**. The runner consumes the grant for that
   input, creates the file and reports the outcome. Wait for `executed`, then
   open the printed path. The file lives under `actionproxy-approved-files/`
   in your temporary directory. The runner never overwrites an existing file.
3. Open **Audit** and paste the action ID into **Audit search**. Inspect the
   decision, grant and reported result.
4. After a successful run, repeat the block from step 2. The runner proposes
   a new filename. Verify the new action, select **Reject**, enter a reason
   and choose **Confirm rejection**. Check that the second file was never
   created. The runner exits with status 2 for a rejected proposal.

## If something goes wrong

- **Connection refused.** Confirm the gateway is healthy with
  `./actionproxy status` and check the current port.
- **Timeout or interruption.** Stopping the runner leaves a pending proposal
  open. Inspect the printed action ID and reject any unwanted pending request.
- **Write or reporting error.** Check the printed path and audit history.
  A file may exist even if the runner could not report success. Never repeat
  a write to repair the report.

This HTTP example needs no MCP host. The published MCP wrapper 0.1.1 requires
`Content-Length` framing. Newline-only hosts can stall during initialization.
See the [release limitations](https://actionproxy.com/security/#release-limits)
before evaluating other paths.

When finished, run `./actionproxy stop` in the gateway checkout. The demo's
audit volume remains. You can remove the temporary file after inspection.
