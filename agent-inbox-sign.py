"""agent-inbox-sign: ask the owner of a Mac running agent-inbox to sign or edit a file, and get it back.

  agent-inbox-sign request FILE --reason "..." [--out PATH] [--name NAME] [--agent "..."] [--reply-to machine/t7]
                           [--detach] [--force] [--url URL]
  agent-inbox-sign wait POLL --out PATH [--force] [--url URL]
  agent-inbox-sign withdraw POLL [--url URL]

The owner approves opening the file in a dialog; it opens on their Mac (PDF in Preview, .txt/.md in
their text editor) next to a panel, and comes back only when they press Send there and confirm with
Touch ID. That can take days: `request` waits, or with --detach prints the poll path, which `wait`
takes up later. POLL is the poll path `request` printed (/files/<id>?token=...); it is this
request's claim token, so keep it to yourself.

Exit 0 when the file came back and was written to --out; 1 when the request ended without it
(denied, expired, cancelled, timed out, withdrawn, failed) or on an error.
"""

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("agent_inbox_secret", HERE / "agent-inbox-secret.py")
client = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(client)

FILE_MAX = 20 * 1024 * 1024
POLL_WAITING = 1.0
POLL_OPEN = 5.0
ENDED = {"denied", "expired", "cancelled", "timed_out", "withdrawn", "failed"}


def fail(msg: str, code: int = 1):
    print(f"agent-inbox-sign: {msg}", file=sys.stderr)
    sys.exit(code)


def note(msg: str):
    print(f"agent-inbox-sign: {msg}", file=sys.stderr, flush=True)


def default_out(path: Path) -> Path:
    return path.with_name(f"{path.stem}.signed{path.suffix}")


def check_out(out: Path, force: bool):
    if out.exists() and not force:
        fail(f"{out} exists; pass --force to overwrite it")
    if not out.parent.is_dir():
        fail(f"{out.parent} is not a directory")


def http_bytes(url: str, timeout: float = 120.0) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"Accept": "application/octet-stream"})
    try:
        with client._DIRECT_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def write_atomically(out: Path, data: bytes):
    fd, tmp = tempfile.mkstemp(dir=str(out.parent), prefix=f".{out.name}.")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        # mkstemp makes the file 0600; give it the mode a plain open() would.
        umask = os.umask(0)
        os.umask(umask)
        os.chmod(tmp, 0o666 & ~umask)
        os.replace(tmp, out)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def wait(base_url: str, poll: str, out: Path, force: bool) -> int:
    offline_since: float | None = None
    announced_open = False
    while True:
        try:
            status, data = client.http_json(f"{base_url}{poll}", raise_on_network=True)
        except (urllib.error.URLError, OSError) as err:
            # The Mac sleeps or leaves the network while a file waits for days: keep trying.
            if offline_since is None:
                offline_since = time.time()
                note(f"agent-inbox unreachable ({getattr(err, 'reason', err)}); still waiting")
            time.sleep(POLL_OPEN)
            continue
        if offline_since is not None:
            offline_since = None
            note("agent-inbox reachable again")
        if status == 404:
            fail("agent-inbox does not know this request (wrong poll path, or it restarted and forgot it)")
        if status >= 500:
            time.sleep(POLL_OPEN)
            continue
        if status != 200:
            fail(f"poll failed ({status}): {data.get('error', data)}")
        state = data.get("state")
        if state in ("queued", "asking"):
            time.sleep(POLL_WAITING)
            continue
        if state == "open":
            if not announced_open:
                note(f"the owner opened {data.get('name')}; waiting until they send it back")
                announced_open = True
            time.sleep(POLL_OPEN)
            continue
        if state == "returned":
            status, content = http_bytes(f"{base_url}{data['content']}")
            if status != 200:
                fail(f"fetching the returned file failed ({status}): {content[:200].decode(errors='replace')}")
            digest = hashlib.sha256(content).hexdigest()
            if digest != data.get("sha256"):
                fail("the returned file does not match the sha256 agent-inbox reported")
            check_out(out, force)
            write_atomically(out, content)
            print(json.dumps({"state": "returned", "out": str(out), "sha256": digest, "size": len(content)}))
            return 0
        if state in ENDED:
            print(json.dumps({"state": state, "name": data.get("name")}))
            return 1
        fail(f"unexpected state: {state}")


def cmd_request(args) -> int:
    path = Path(args.file)
    if not path.is_file():
        fail(f"{path} is not a file")
    data = path.read_bytes()
    if not 0 < len(data) <= FILE_MAX:
        fail(f"{path}: 1..{FILE_MAX} bytes")
    out = Path(args.out) if args.out else default_out(path)
    check_out(out, args.force)
    payload = {
        "name": args.name or path.name,
        "content": base64.b64encode(data).decode("ascii"),
        "reason": args.reason,
    }
    if args.agent:
        payload["agent"] = args.agent
    if args.reply_to:
        payload["reply_to"] = args.reply_to
    base_url = client.resolve_base_url(args.url)
    status, reply = client.http_json(f"{base_url}/files", method="POST", body=payload, timeout=120)
    if status == 429:
        fail(f"rate limited: {reply.get('error', 'try again later')} (retry_after={reply.get('retry_after')}s)")
    if status != 202:
        fail(f"request rejected ({status}): {reply.get('error', reply)}")
    resume = f"agent-inbox-sign wait '{reply['poll']}' --out '{out}'"
    if args.detach:
        print(json.dumps({"id": reply["id"], "poll": reply["poll"], "out": str(out), "wait": resume}))
        return 0
    note(f"asked the owner (request {reply['id']}); if this stops, resume with: {resume}")
    return wait(base_url, reply["poll"], out, args.force)


def cmd_wait(args) -> int:
    out = Path(args.out)
    check_out(out, args.force)
    return wait(client.resolve_base_url(args.url), args.poll, out, args.force)


def cmd_withdraw(args) -> int:
    base_url = client.resolve_base_url(args.url)
    status, reply = client.http_json(f"{base_url}{args.poll}", method="DELETE")
    if status != 200:
        fail(f"withdraw failed ({status}): {reply.get('error', reply)}")
    print(json.dumps(reply))
    return 0


def main():
    parser = argparse.ArgumentParser(prog="agent-inbox-sign", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_request = sub.add_parser("request", help="Send a file to sign or edit, and wait for it to come back")
    p_request.add_argument("file", help="The file: .pdf, .txt or .md, at most 20 MiB")
    p_request.add_argument("--reason", required=True, help="What the owner reads in the dialog, e.g. 'Please sign loan letter 1 for KUC (article 4.3 changed).'")
    p_request.add_argument("--out", default=None, help="Where the returned file goes (default: FILE with .signed before the extension)")
    p_request.add_argument("--name", default=None, help="File name on the owner's Mac (default: FILE's)")
    p_request.add_argument("--agent", default="", help="Who asks, e.g. 'boekhouder (kuc)'")
    p_request.add_argument("--reply-to", default="", help="Your hc terminal (machine/t7) for a notice when it ends")
    p_request.add_argument("--detach", action="store_true", help="Print the poll path and exit; take it up with `wait`")
    p_request.add_argument("--force", action="store_true", help="Overwrite --out if it exists")
    p_request.add_argument("--url", default=None, help="agent-inbox base URL (or AGENT_INBOX_URL)")
    p_request.set_defaults(func=cmd_request)

    p_wait = sub.add_parser("wait", help="Wait for a file sent with --detach and write it to --out")
    p_wait.add_argument("poll", help="The poll path `request` printed")
    p_wait.add_argument("--out", required=True)
    p_wait.add_argument("--force", action="store_true")
    p_wait.add_argument("--url", default=None)
    p_wait.set_defaults(func=cmd_wait)

    p_withdraw = sub.add_parser("withdraw", help="Withdraw a request; closes the file's panel on the Mac")
    p_withdraw.add_argument("poll", help="The poll path `request` printed")
    p_withdraw.add_argument("--url", default=None)
    p_withdraw.set_defaults(func=cmd_withdraw)

    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
