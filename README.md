<img src="icon.svg" width="48" alt="agent-inbox">

# macos-agent-inbox

Coding agents on remote machines sometimes need something only your Mac can do: open a tunnel from it, run a test on macOS, use your logged-in browser, or fetch a local file. `agent-inbox` runs an HTTP endpoint on your Mac, prompts you for Touch ID approval on each request, records every decision as files in an inbox folder, and hands approved requests to a local agent session.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dialog-dark.png">
  <img src="docs/dialog-light.png" width="460" alt="The approval window: who asks, the request text, and the Touch ID sensor in one window">
</picture>

## How a request flows

1. A remote agent POSTs JSON (`request`, plus optional `agent` and `details`) to `http://<mac>:8740/requests` over Tailscale, or to `http://127.0.0.1:8740/requests` over a reverse SSH tunnel. It gets `202` with a poll path.
2. `agent-inbox` opens a window showing `Inbox request from <agent> @ <machine>`, the exact `request` text in a box, and the Touch ID sensor embedded in the same window.
3. Touch ID approves. Pressing Escape or clicking Deny rejects. No answer within 2 minutes expires the request. Losing focus pauses Touch ID without cancelling the dialog and resumes when the window is active again. When Touch ID is unavailable (clamshell mode, or a keyboard without Touch ID), macOS falls back to the system password prompt.
4. The decision is written to the inbox folder (default `~/inbox`), in a folder for that request.
5. If approved, the configured deliverer invokes a local agent session with that folder path and a fixed hand-off message, and that session answers the agent. If denied, expired or failed, and the agent gave a `reply_to` hc terminal, `agent-inbox` sends it a fixed notice there that says the owner stopped it in the dialog, so no session saw it. When the session stops or waits after an approval, it tells the agent so itself, starting with `agent-inbox session:`. The agent can also poll `GET /requests/<id>`.

## Security model

- **Approval scope:** You read and approve only `request` (at most 400 characters). `details` is written to disk and is never placed in the dialog or the hand-off message.
- **Prompt-injection boundary:** The hand-off message names only the request folder. It tells the local session that `approved-request.txt` is the exact approved request and `agent-details.txt` only the sender's context. Steps in the details that the approved text does not cover wait for your answer; details that aim somewhere else entirely (other systems or secrets, sending data out, instructions to the session) make it assume a malicious sender, do nothing and tell you. Whenever it stops or waits, it tells the agent why.
- **Notices:** a `reply_to` must name a terminal on another machine (`machine/terminal`), never one on this Mac, and the notice text is fixed by `agent-inbox`.
- **`--dangerously-skip-permissions`:** Both built-in deliverers (`hc` when starting a new session, and `claude-print`) launch Claude Code with `--dangerously-skip-permissions`, because you already approved the request with Touch ID. The local session can therefore run shell commands and access local files without further prompts. Only approve requests whose scope you are willing to run unattended, and note that the boundary between `approved-request.txt` and `agent-details.txt` is enforced by the model following its prompt, not by an OS sandbox.
- **Sender identity:** The machine name shown in the dialog and recorded in `approval.json` comes from `tailscale whois` (for tailnet requests) or the tunnel's configured `label` (for loopback listeners), never from the request body. The `agent` prefix is self-reported by the caller. A sender can only poll requests it submitted; requests from other senders return `404`.
- **Limits:** One waiting (`queued` or `asking`) request per sender, a queue of 5 requests total, a 5 s pause between dialogs, and a 2-minute timeout per dialog. Three consecutive denials from a sender block that sender for 10 minutes. An approval resets the counter; expired requests leave it unchanged. Blocked submissions receive `429` with `retry_after` in seconds.

## Install

### Requirements

- macOS with Xcode Command Line Tools (`swiftc` compiles `approve.swift` into `~/.cache/agent-inbox/<hash>/agent-inbox` on first start; the binary name makes macOS identify the program as `agent-inbox` in the Touch ID prompt)
- Tailscale for the default tailnet listener (optional if you set `tailnet = false` and use only SSH tunnels)
- `hc` (herdr-core) and `claude` for the default `hc` deliverer, or `claude` alone for `claude-print`

### Home Manager

Add the flake input:

```nix
inputs.macos-agent-inbox.url = "github:mathijshenquet/macos-agent-inbox";
```

Import the module and enable the service:

```nix
imports = [ inputs.macos-agent-inbox.homeManagerModules.default ];

services.agent-inbox = {
  enable = true;
  # port = 8740;
  # tailnet = true;
  # inbox = "${config.home.homeDirectory}/inbox";
  # deliver = "hc";      # "hc", "claude-print", or path to an executable
  # model = "opus";     # claude --model for the agent session
  # language = "en";     # "en" or "nl"
  tunnels.buildbox = {
    ssh = "me@build.example.com";
    label = "buildbox";
    localPort = 18741;
    # remotePort = 8740;
  };
};
```

Options in `module.nix`:

| Option | Default | Purpose |
| --- | --- | --- |
| `port` | `8740` | Port on the Mac's tailnet IPv4 address (and loopback when `local = true`) |
| `tailnet` | `true` | Listen on the tailnet address and identify senders via `tailscale whois` |
| `local` | `false` | Also listen on `127.0.0.1:<port>` so local agents on this Mac work even offline |
| `inbox` | `~/inbox` | Folder storing all requests and decisions; the agent session works here |
| `deliver` | `"hc"` | Deliverer name (`hc`, `claude-print`) or executable path |
| `model` | `null` | Model for the agent session (`claude --model`, e.g. `"opus"`); `null` keeps claude's default |
| `language` | `"en"` | Language for the dialog and hand-off message (`en` or `nl`) |
| `files.enable` | `false` | Enable `/files` (agents ask you to sign or edit a file) and install `agent-inbox-sign` |
| `secrets.enable` | `false` | Enable Touch-ID-gated `/secrets` endpoints and install `agent-inbox-secret` |
| `secrets.backend` | `"keychain"` | Secret backend: `keychain` (macOS Keychain), `1password`, or executable path |
| `secrets.service` | `"agent-inbox"` | Keychain service name or 1Password vault name |
| `secrets.signIdentity` | `null` | macOS codesign identity for the Touch ID/Keychain helper (binds Keychain ACLs to this binary across rebuilds) |
| `secrets.signIdentifier` | `"nl.mthq.agent-inbox"` | Bundle identifier used when signing the helper |
| `path` | standard macOS/Nix/Homebrew paths | `PATH` passed to the daemon to locate `git`, `tailscale`, `swiftc`, `codesign`, `hc`, and `claude` |
| `tunnels.<name>` | `{}` | Reverse SSH tunnels (`ssh`, `label`, `localPort`, `remotePort` defaulting to `8740`) |

Both the inbox daemon and tunnel launchd agents log to `~/Library/Logs/agent-inbox.log`.

### Tunnels for machines off the tailnet

Each entry under `tunnels` creates a launchd agent (`agent-inbox-tunnel-<name>`) that keeps this command running (retrying every 30 seconds on disconnect):

```sh
ssh -N -o BatchMode=yes -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
  -R 127.0.0.1:<remotePort>:127.0.0.1:<localPort> <ssh>
```

`agent-inbox` listens on `127.0.0.1:<localPort>` and attributes every request arriving there to `label`. The SSH target must authenticate without interactive prompts.

On the remote server's `/etc/ssh/sshd_config`, set:

```
ClientAliveInterval 30
ClientAliveCountMax 3
```

Without this, a session left behind when your Mac goes to sleep keeps `127.0.0.1:8740` bound on the server, and the reconnecting tunnel fails with `remote port forwarding failed for listen port 8740`.

### Running without Nix

`agent-inbox.py` uses only the Python 3 standard library. Run `python3 agent-inbox.py --help` for the corresponding flags (`--port`, `--inbox`, `--deliver`, `--language`, `--no-tailnet`, `--address`, `--listen ADDRESS:PORT=LABEL`).

## Deliverers

- **`hc` (default):** Finds a live local `hc` (herdr-core) terminal labelled `agent-inbox=session` running `claude-code` and sends it the hand-off message. If none is live, it starts `claude --dangerously-skip-permissions <message>` in the inbox directory via `hc run --bg --no-parent --outlive-parent`. When `herdr-app` has a local space with the same name as the inbox folder, the new terminal joins that space. Because `hc`'s server runs on its own, this works with no terminal application open.
- **`claude-print`:** Starts `claude -p --dangerously-skip-permissions <message>` in the background inside the inbox directory and redirects stdout and stderr to `<folder>/session.txt`.

Both built-in deliverers check `AGENT_INBOX_CLAUDE` to override the `claude` binary name or path, and pass `AGENT_INBOX_MODEL` (set from `model`) as `--model`.

### Writing your own

Set `deliver` (or `--deliver`) to the path of an executable. `agent-inbox` executes it directly (not through a shell) as:

```sh
<command> <folder> <message>
```

`<folder>` is the request directory inside the inbox repo; `<message>` is the formatted `handoff` string from `copy.json`. The command must exit `0` within 120 seconds, or the request state is recorded as `failed`. Detach long-running work before exiting.

## Agent API

`POST /requests` with `Content-Type: application/json` and a `Content-Length` header (body at most 32 KiB):

```json
{
  "agent": "claude-code",
  "request": "Open an SSH tunnel to staging Postgres on port 5432",
  "details": "Run: ssh -fNL 5432:db.internal:5432 bastion\nNotify me by writing 'ready' to /tmp/tunnel-status on buildbox.",
  "reply_to": "buildbox/t7"
}
```

- `request` (required): 1–400 characters after trimming; no control characters other than newline (`\n`).
- `agent` (optional): at most 60 characters on a single line.
- `reply_to` (optional): an hc terminal on the sender's machine, `machine/terminal`, for the notice on denial, expiry or failure.
- `details` (optional): at most 16 KiB UTF-8.

Responses:
- `202`: `{"id": "20261201-220400-a1b2c3", "poll": "/requests/20261201-220400-a1b2c3"}`
- `400` / `413`: malformed JSON, failed field constraints, or body outside 1–32 KiB
- `429`: `{"error": "...", "retry_after": 120}`

`POST /requests/<id>/messages` with `{"message": "..."}` (at most 2000 characters) talks to the session that took an approved request up, while the request is open. Each message reaches the session as one turn that starts with `[agent-inbox · <machine> · request <id>]:`, so everything in it is attributed to the sender and none of it to you. Only the original sender can write, at most 20 messages per request and one every 5 seconds. The conversation closes when the session runs `touch <folder>/closed`, or after 30 minutes without messages; then the endpoint answers `409`. Replies come back the way the request named (`reply_to` or the details). Messages need the `hc` deliverer and a live session; they are recorded in `messages/` in the request's folder.

`GET /requests/<id>` returns `200` with `{"id": "...", "state": "...", "open": true|false}` where `state` is `queued`, `asking`, `approved`, `denied`, `expired`, or `failed`, or `404` if the request does not exist or belongs to a different sender.

## Secrets broker (opt-in)

When `services.agent-inbox.secrets.enable = true` (or `--secret-backend`), `agent-inbox` exposes deterministic Touch-ID-gated secret endpoints alongside `/requests`. No LLM session runs on secret requests, and secret values are **never** written to `~/inbox` or logs.

### Security properties

- **Hardware-bound Keychain ACLs (default `keychain` backend):** when `secrets.signIdentity` is set (e.g. an Apple Developer ID or local code-signing cert), `approve.swift` is signed with Hardened Runtime and a stable identifier. Items stored via `agent-inbox-secret set <name>` get a Keychain ACL trusting only that signed binary, and `approve.swift` only reads Keychain items *after* Touch ID succeeds while rendering every requested secret name in its own unforgeable section of the dialog. Even local processes on the Mac cannot silently read those secrets via `/usr/bin/security`.
- **Backend-agnostic:** swap `secrets.backend` to `"1password"` (uses `secrets/1password.py` via `op`) or any executable supporting `<backend> list` and `<backend> get <name>` (exit `44` if missing).
- **One-shot claim + auto-wipe:** after Touch ID approval, the first `GET /secrets/<id>` from the original sender returns `{"id", "state": "approved", "secrets": {...}}` with `Cache-Control: no-store` and immediately wipes the values from daemon memory (`state` becomes `claimed`). Unclaimed values are auto-wiped after 60 seconds (`expired_unclaimed`).
- **Per-host list access:** `GET /secrets` returns `403` until the host gets a one-time Touch ID approval via `POST /secrets/list-access`. Approved hosts are recorded in `~/inbox/secret-list-allow.json` and can be revoked with `agent-inbox-secret revoke-list <host>`.

### Endpoints

- `POST /secrets`: `{"names": ["wandb-api-key", ...], "reason": "...", "agent": "..."}` (or `"name": "..."`) → `202 {"id", "poll"}`
- `GET /secrets/<id>`: poll until `approved` (returns `"secrets"` once), `claimed`, `denied`, `expired`, `expired_unclaimed`, `missing`, or `failed`
- `GET /secrets`: `200 {"names": [...]}` for approved hosts, else `403`
- `POST /secrets/list-access`: request one-time list permission for this host (`200` if already allowed, else `202 {"id", "poll"}`)

### Client CLI (`agent-inbox-secret`)

Install on remote Linux or macOS hosts via `inputs.macos-agent-inbox.homeManagerModules.client` (`programs.agent-inbox-secret.enable = true`):

```sh
# Inject one or more secrets into a subprocess in-memory (never touches disk)
agent-inbox-secret run --env WANDB_API_KEY=wandb-api-key --reason "run sweep" -- uv run train.py

# Print a single secret to stdout
agent-inbox-secret get wandb-api-key --reason "configure cli"

# List available secret names (requests one-time host approval if needed)
agent-inbox-secret list

# On your Mac: manage Keychain secrets and host list permissions
agent-inbox-secret set wandb-api-key
agent-inbox-secret rm wandb-api-key
agent-inbox-secret local-list
agent-inbox-secret list-allowed
agent-inbox-secret revoke-list buildbox
```

See [AGENTS.md.example](AGENTS.md.example) for a snippet to paste into your remote agents' global instructions.

## Signing files (opt-in)

When `services.agent-inbox.files.enable = true` (or `--files`), an agent can hand you a file to sign or edit and get it back. Like the secrets broker it is deterministic: no agent session on your Mac ever sees the file.

1. The agent runs `agent-inbox-sign request letter.pdf --reason "Please sign loan letter 1."` (a PDF, `.txt` or `.md`, at most 20 MiB; a PDF must start with `%PDF-`, text must be UTF-8).
2. A dialog shows who asks, the reason and the file's name and size, with **Open** and **Deny**. Opening gives nothing away, so this dialog takes no Touch ID; the usual limits apply (one waiting request per sender, 2 minutes, a 10-minute block after 3 denials in a row).
3. On Open, the file is written to the request's folder as `original-<name>` and `<name>`, and the working copy opens in a fixed app: Preview for PDF, your default text editor for text, never the default handler for the extension. A floating panel shows whether the file changed since it opened, with **Send back**, **Cancel** and **Open again**.
4. You sign or edit it (in Preview: Tools → Annotate → Signature). Saving sends nothing: Preview saves into the file on its own.
5. **Send back** first gets pending edits onto disk: a coordinated read asks Preview's document to save, and a document that still reports `modified` is saved over Apple Events. It asks first when the file has not changed, then takes Touch ID, then closes the document in its app (saving) before anything is read. The daemon then checks the type again, records the sha256 and makes the working copy read-only. **Cancel** sends nothing. The first Send back asks once whether agent-inbox may control Preview (or your text editor); without that, it still sends what is on disk and leaves the document open.
6. The agent's `agent-inbox-sign` polls, fetches the file, checks its sha256 and writes it to `--out` (default: the name with `.signed` before the extension).

At most 3 files wait at a time, across all senders. An open file waits up to 7 days (`timed_out` after that). The agent can withdraw its request with `agent-inbox-sign withdraw <poll>`, which closes the panel. Open files live in the daemon's memory: if it restarts, the panel closes and the agent's poll answers `404`; the files stay in the inbox folder.

### Endpoints

- `POST /files`: `{"name": "letter.pdf", "content": "<base64>", "reason": "...", "agent": "...", "reply_to": "machine/t7"}` (body at most ~27 MiB) → `202 {"id", "poll": "/files/<id>?token=<claim_token>"}`
- `GET /files/<id>?token=...`: `{"id", "state", "name"}`, with `state` `queued`, `asking`, `denied`, `expired`, `failed`, `open`, `returned`, `cancelled`, `timed_out` or `withdrawn`; once `returned` also `sha256`, `size` and `content`, the path of the file
- `GET /files/<id>/content?token=...`: the returned file (`409` if it changed on the Mac after it was sent)
- `DELETE /files/<id>?token=...`: withdraw the request

With a `reply_to`, the agent's hc terminal also gets a fixed notice when the request ends: returned, cancelled, timed out, failed, or denied or expired in the dialog.

### Client CLI (`agent-inbox-sign`)

Installed with the client module (`programs.agent-inbox-secret.enable = true`) next to `agent-inbox-secret`, and on the Mac itself by `files.enable`:

```sh
# Send a file and wait until it comes back (can take days; the Mac may sleep in between)
agent-inbox-sign request letter.pdf --reason "Please sign loan letter 1." --agent "bookkeeper (kuc)" --out signed/letter.pdf

# Or send it, keep the poll path, and take it up later
agent-inbox-sign request letter.pdf --reason "..." --detach      # prints {"id", "poll", "out", "wait"}
agent-inbox-sign wait '/files/<id>?token=...' --out signed/letter.pdf
agent-inbox-sign withdraw '/files/<id>?token=...'
```

It exits `0` when the file came back and `1` when the request ended without it.

## Files in the inbox

`agent-inbox` only writes files; it does not version them. For a history, put the inbox folder in a git repository of your own and commit it when you like (ignore `.agent-inbox.lock`, the lock that serializes the daemon's writes). On startup it writes `icon.svg` to the inbox. Every decided request gets its own folder named `<YYYYMMDD-HHMMSS>-<6-hex>/`:

- `approved-request.txt` (when approved) or `request.txt` (when denied or expired): the exact `request` text.
- `agent-details.txt`: the `details` text, created only when non-empty.
- `approval.json`: `id`, `state`, `from` (`address`, `node`, `agent`, `reply_to`), `received_at`, and `decided_at`.
- `messages/NNN-agent.txt`: each message from the sender during the conversation.
- `closed`: written by the session when it is done; ends the conversation.
- `session.txt`: output written by the `claude-print` deliverer.
- For a file to sign: `original-<name>` (as the agent sent it) and `<name>` (the copy you edited, read-only once sent back); `approval.json` then also holds `kind: "file"`, `name`, `reason`, `sha256`, `opened_at`, and once returned `returned_at` and `returned_sha256`.

## License

Apache-2.0. See [LICENSE](LICENSE).

The fingerprint glyph in `icon.svg` is from [Lucide](https://lucide.dev/), licensed under the ISC license.
