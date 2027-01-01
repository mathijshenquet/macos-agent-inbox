"""agent-inbox-secret: request Touch-ID-approved secrets from agent-inbox, or manage local Keychain secrets.

Agent commands (Linux & macOS):
  agent-inbox-secret get <name...> --reason "..." [--agent "..."] [--json] [--url URL]
  agent-inbox-secret run --env VAR=name [--env VAR2=name2] --reason "..." -- <command...>
  agent-inbox-secret list [--reason "..."] [--agent "..."] [--json] [--url URL]

Owner commands (macOS):
  agent-inbox-secret set <name> [--trim]
  agent-inbox-secret rm <name>
  agent-inbox-secret local-list
  agent-inbox-secret list-allowed
  agent-inbox-secret revoke-list <host-or-key>
"""

import argparse
import fcntl
import getpass
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_IDENTIFIER = "nl.mthq.agent-inbox"
LIST_ALLOW_FILE = "secret-list-allow.json"
POLL_INTERVAL = 1.0
POLL_RETRY_DEADLINE = 15.0

# Never route loopback or tailnet secret traffic through HTTP_PROXY / system proxies.
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fail(msg: str, code: int = 1):
    print(f"agent-inbox-secret: {msg}", file=sys.stderr)
    sys.exit(code)


def probe_url(url: str, timeout: float = 0.4) -> bool:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def resolve_base_url(explicit: str | None) -> str:
    if explicit:
        return explicit.rstrip("/")
    env_url = os.environ.get("AGENT_INBOX_URL", "").strip()
    if env_url:
        # Comma-separated candidates allow e.g. local/tunnel first, tailnet second.
        candidates = [u.strip().rstrip("/") for u in env_url.split(",") if u.strip()]
        if len(candidates) == 1:
            return candidates[0]
        for candidate in candidates:
            if probe_url(candidate):
                return candidate
        return candidates[0]
    port = os.environ.get("AGENT_INBOX_PORT", "").strip() or "8740"
    local_url = f"http://127.0.0.1:{port}"
    if probe_url(local_url):
        return local_url
    try:
        out = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True, timeout=2)
        if out.returncode == 0 and out.stdout.strip():
            tailnet_url = f"http://{out.stdout.split()[0]}:{port}"
            if probe_url(tailnet_url):
                return tailnet_url
    except OSError:
        pass
    return local_url


def http_json(
    url: str,
    method: str = "GET",
    body: dict | None = None,
    timeout: float = 30.0,
    raise_on_network: bool = False,
) -> tuple[int, dict]:
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(data))
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _DIRECT_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except ValueError:
            parsed = {"error": raw.strip() or str(err)}
        return err.code, parsed
    except (urllib.error.URLError, OSError) as err:
        if raise_on_network:
            raise
        reason = getattr(err, "reason", err)
        fail(f"cannot reach {url}: {reason}")
        raise AssertionError("unreachable")


def poll_secret_request(base_url: str, poll_path: str) -> dict:
    url = f"{base_url}{poll_path}"
    error_since: float | None = None
    while True:
        try:
            status, data = http_json(url, method="GET", raise_on_network=True)
        except (urllib.error.URLError, OSError) as err:
            if error_since is None:
                error_since = time.time()
            if time.time() - error_since >= POLL_RETRY_DEADLINE:
                fail(f"lost connection while polling: {getattr(err, 'reason', err)}")
            time.sleep(POLL_INTERVAL)
            continue
        if status >= 500:
            if error_since is None:
                error_since = time.time()
            if time.time() - error_since >= POLL_RETRY_DEADLINE:
                fail(f"poll failed ({status}): {data.get('error', data)}")
            time.sleep(POLL_INTERVAL)
            continue
        error_since = None
        if status != 200:
            fail(f"poll failed ({status}): {data.get('error', data)}")
        state = data.get("state")
        if state in ("queued", "asking"):
            time.sleep(POLL_INTERVAL)
            continue
        return data


def request_secrets(base_url: str, names: list[str], reason: str, agent: str, reply_to: str) -> dict[str, str]:
    payload: dict = {"names": names, "reason": reason}
    if agent:
        payload["agent"] = agent
    if reply_to:
        payload["reply_to"] = reply_to
    status, data = http_json(f"{base_url}/secrets", method="POST", body=payload)
    if status == 429:
        retry = data.get("retry_after")
        fail(f"rate limited: {data.get('error', 'try again later')} (retry_after={retry}s)")
    if status != 202:
        fail(f"request rejected ({status}): {data.get('error', data)}")
    result = poll_secret_request(base_url, data["poll"])
    state = result.get("state")
    if state == "approved" and isinstance(result.get("secrets"), dict):
        values = result["secrets"]
        missing = [n for n in names if n not in values or not isinstance(values[n], str)]
        if missing:
            fail(f"server response omitted requested secret(s): {', '.join(missing)}")
        return values
    if state == "missing":
        fail(f"secret(s) not found in backend: {', '.join(result.get('missing') or [])}", code=44)
    fail(f"secret request ended with state: {state}")
    raise AssertionError("unreachable")


def cmd_get(args):
    base_url = resolve_base_url(args.url)
    values = request_secrets(base_url, args.names, args.reason, args.agent, args.reply_to)
    if args.json or len(args.names) > 1:
        print(json.dumps(values))
    else:
        sys.stdout.write(values[args.names[0]])


def cmd_run(args):
    mappings: list[tuple[str, str]] = []
    seen_vars: set[str] = set()
    for spec in args.env:
        if "=" not in spec:
            fail(f"invalid --env '{spec}': expected VAR=secret-name")
        var, name = spec.split("=", 1)
        if not var or not name:
            fail(f"invalid --env '{spec}': expected VAR=secret-name")
        if var in seen_vars:
            fail(f"duplicate environment variable '{var}'")
        seen_vars.add(var)
        mappings.append((var, name))
    if not mappings:
        fail("at least one --env VAR=secret-name is required")
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        fail("command after -- is required")
    unique_names = list(dict.fromkeys(name for _, name in mappings))
    base_url = resolve_base_url(args.url)
    values = request_secrets(base_url, unique_names, args.reason, args.agent, args.reply_to)
    env = dict(os.environ)
    for var, name in mappings:
        env[var] = values[name]
    try:
        os.execvpe(command[0], command, env)
    except OSError as err:
        fail(f"failed to execute {command[0]}: {err}")


def _print_secret_items(data: dict | list, as_json: bool):
    if isinstance(data, dict):
        items = data.get("items") or [{"name": n} for n in (data.get("names") or [])]
    else:
        items = [e if isinstance(e, dict) else {"name": e} for e in data]
    if as_json:
        print(json.dumps(items, indent=2, ensure_ascii=False))
        return
    for item in items:
        name = item["name"]
        desc = item.get("description")
        print(f"{name}\t{desc}" if desc else name)


def cmd_list(args):
    base_url = resolve_base_url(args.url)
    status, data = http_json(f"{base_url}/secrets", method="GET")
    if status == 403:
        payload: dict = {}
        if args.agent:
            payload["agent"] = args.agent
        if args.reason:
            payload["reason"] = args.reason
        req_status, req_data = http_json(f"{base_url}/secrets/list-access", method="POST", body=payload)
        if req_status == 200 and isinstance(req_data.get("names"), list):
            result_data = req_data
        elif req_status == 202:
            result_data = poll_secret_request(base_url, req_data["poll"])
            if result_data.get("state") != "approved":
                fail(f"list-access request ended with state: {result_data.get('state')}")
        elif req_status == 429:
            fail(f"rate limited: {req_data.get('error')} (retry_after={req_data.get('retry_after')}s)")
        else:
            fail(f"list-access rejected ({req_status}): {req_data.get('error', req_data)}")
    elif status == 200:
        result_data = data
    else:
        fail(f"list failed ({status}): {data.get('error', data)}")
    _print_secret_items(result_data, args.json)


def _escape_req_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _resolve_cert_sha1(sign_identity: str) -> str | None:
    try:
        out = subprocess.run(["security", "find-identity", "-v", "-p", "codesigning"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return None
    for line in out.splitlines():
        match = re.match(r'\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"(.+)"\s*$', line)
        if match and match.group(2) == sign_identity:
            return match.group(1).lower()
    return None


def _codesign_requirement(identifier: str, sign_identity: str | None) -> str:
    req = f'identifier "{_escape_req_string(identifier)}"'
    if not sign_identity:
        return req
    if re.fullmatch(r"[0-9A-Fa-f]{40}", sign_identity):
        return f'{req} and certificate leaf = H"{sign_identity.lower()}"'
    apple_match = re.fullmatch(r"(?:Developer ID Application|Apple Development): .+\(([A-Z0-9]{10})\)", sign_identity)
    if apple_match:
        team_id = apple_match.group(1)
        return (
            f'anchor apple generic and {req}'
            f' and certificate leaf[subject.CN] = "{_escape_req_string(sign_identity)}"'
            f' and certificate leaf[subject.OU] = "{team_id}"'
        )
    sha1 = _resolve_cert_sha1(sign_identity)
    if sha1:
        return f'{req} and certificate leaf = H"{sha1}"'
    return f'{req} and certificate leaf[subject.CN] = "{_escape_req_string(sign_identity)}"'


def _verify_helper(helper: Path, sign_identity: str | None, identifier: str) -> bool:
    if not helper.is_file():
        return False
    req = _codesign_requirement(identifier, sign_identity)
    verify = subprocess.run(
        ["codesign", "--verify", "--strict", f"-R={req}", str(helper)],
        capture_output=True,
        text=True,
    )
    if verify.returncode != 0:
        return False
    info = subprocess.run(["codesign", "-dv", str(helper)], capture_output=True, text=True)
    return info.returncode == 0 and "runtime" in (info.stderr or "")


def ensure_local_helper(args) -> Path:
    src_dir = Path(args.src or os.environ.get("AGENT_INBOX_SRC") or str(HERE)).expanduser()
    source = src_dir / "approve.swift"
    if not source.exists():
        fail(f"approve.swift not found in {src_dir}")
    cache = Path(args.cache or os.environ.get("AGENT_INBOX_CACHE") or str(Path.home() / ".cache" / "agent-inbox")).expanduser()
    sign_identity = args.sign_identity if args.sign_identity is not None else os.environ.get("AGENT_INBOX_SIGN_IDENTITY") or None
    identifier = args.sign_identifier or os.environ.get("AGENT_INBOX_SIGN_IDENTIFIER") or DEFAULT_IDENTIFIER

    # Must build the same binary as the daemon's build_helper: same inputs, same digest.
    info_plist = src_dir / "helper-Info.plist"
    entitlements = src_dir / "helper.entitlements"
    hasher = hashlib.sha256(source.read_bytes())
    for part in (info_plist.read_bytes(), entitlements.read_bytes(), (sign_identity or "").encode(), identifier.encode()):
        hasher.update(b"\0")
        hasher.update(part)
    digest = hasher.hexdigest()[:12]
    helper = cache / digest / "agent-inbox"

    # Without a pinned signing identity, never trust a pre-existing cached binary:
    # rebuild freshly from the immutable source before passing plaintext stdin to set/rm.
    if not sign_identity or not _verify_helper(helper, sign_identity, identifier):
        cache.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(cache, 0o700)
        helper.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(helper.parent, 0o700)
        fd, tmp_name = tempfile.mkstemp(dir=str(helper.parent), prefix=".agent-inbox.")
        os.close(fd)
        tmp = Path(tmp_name)
        try:
            subprocess.run(
                [
                    "swiftc", "-O", "-o", str(tmp), str(source),
                    "-Xlinker", "-sectcreate", "-Xlinker", "__TEXT", "-Xlinker", "__info_plist", "-Xlinker", str(info_plist),
                ],
                check=True,
            )
            subprocess.run(
                [
                    "codesign",
                    "--force",
                    "--options",
                    "runtime",
                    "--entitlements",
                    str(entitlements),
                    "--identifier",
                    identifier,
                    "--sign",
                    sign_identity or "-",
                    str(tmp),
                ],
                check=True,
            )
            os.chmod(tmp, 0o500)
            os.replace(tmp, helper)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
    return helper


def secret_service(args) -> str:
    return args.service or os.environ.get("AGENT_INBOX_SECRET_SERVICE") or "agent-inbox"


def inbox_dir(args) -> Path:
    return Path(args.inbox or os.environ.get("AGENT_INBOX_INBOX") or str(Path.home() / "inbox")).expanduser()


def atomic_write(path: Path, text: str):
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def cmd_set(args):
    helper = ensure_local_helper(args)
    service = secret_service(args)
    if sys.stdin.isatty():
        raw = getpass.getpass(f"Secret value for '{args.name}': ")
        if not raw:
            fail("secret value cannot be empty")
        payload = raw.encode("utf-8")
    else:
        payload = sys.stdin.buffer.read()
        if args.trim:
            if payload.endswith(b"\r\n"):
                payload = payload[:-2]
            elif payload.endswith(b"\n"):
                payload = payload[:-1]
        if not payload:
            fail("secret value on stdin cannot be empty")
    cmd = [str(helper), "keychain", "set", service, args.name]
    if args.description is not None:
        cmd += ["--description", args.description]
    res = subprocess.run(cmd, input=payload)
    if res.returncode != 0:
        sys.exit(res.returncode)
    print(f"stored '{args.name}' in Keychain service '{service}'")


def cmd_rm(args):
    helper = ensure_local_helper(args)
    service = secret_service(args)
    res = subprocess.run([str(helper), "keychain", "rm", service, args.name])
    if res.returncode != 0:
        sys.exit(res.returncode)
    print(f"removed '{args.name}' from Keychain service '{service}'")


def cmd_local_list(args):
    helper = ensure_local_helper(args)
    service = secret_service(args)
    res = subprocess.run([str(helper), "keychain", "list", service], capture_output=True, text=True)
    if res.returncode != 0:
        fail(res.stderr.strip() or f"keychain list failed ({res.returncode})")
    items = json.loads(res.stdout or "[]")
    _print_secret_items(items, args.json)


def cmd_list_allowed(args):
    path = inbox_dir(args) / LIST_ALLOW_FILE
    if not path.exists():
        print("{}" if args.json else "(no hosts authorized to list secrets)")
        return
    data = json.loads(path.read_text())
    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        for key, meta in sorted(data.items()):
            host = meta.get("host") or key
            print(f"{key}\t{host}\t(approved {meta.get('approved_at', '?')})")


def cmd_revoke_list(args):
    inbox = inbox_dir(args)
    path = inbox / LIST_ALLOW_FILE
    lock_dir = inbox / ".git" if (inbox / ".git").is_dir() else inbox
    lock_path = lock_dir / "agent-inbox.lock"
    with open(lock_path, "a+") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            if not path.exists():
                fail(f"host '{args.host}' is not in {path}")
            data = json.loads(path.read_text())
            keys = [args.host] if args.host in data else [k for k, v in data.items() if isinstance(v, dict) and v.get("host") == args.host]
            if not keys:
                fail(f"host '{args.host}' is not in {path}")
            for key in keys:
                del data[key]
            atomic_write(path, json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            if (inbox / ".git").exists():
                subprocess.run(["git", "-C", str(inbox), "add", LIST_ALLOW_FILE], check=True, capture_output=True)
                subprocess.run(
                    ["git", "-C", str(inbox), "commit", "-q", "-m", f"revoke secret list: {args.host}"],
                    check=True,
                    capture_output=True,
                )
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    print(f"revoked secret list access for '{args.host}' ({', '.join(keys)})")


def add_local_args(sub):
    sub.add_argument("--service", default=None, help="Keychain service name (default: agent-inbox)")
    sub.add_argument("--src", default=None, help="Directory containing approve.swift")
    sub.add_argument("--cache", default=None, help="Helper cache directory")
    sub.add_argument("--sign-identity", default=None, help="macOS codesign identity")
    sub.add_argument("--sign-identifier", default=None, help="macOS codesign identifier")


def main():
    parser = argparse.ArgumentParser(prog="agent-inbox-secret")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_get = sub.add_parser("get", help="Request one or more secrets via Touch ID approval")
    p_get.add_argument("names", nargs="+", help="Secret name(s)")
    p_get.add_argument("--reason", required=True, help="Short first-person request shown in the Touch ID dialog (e.g. 'I want to start a training run and log metrics to W&B.')")
    p_get.add_argument("--agent", default="", help="Caller identifier (e.g. 'claude-code (repo)')")
    p_get.add_argument("--reply-to", default="", help="Optional hc terminal (machine/t7) for denial notices")
    p_get.add_argument("--json", action="store_true", help="Output JSON object even for a single secret")
    p_get.add_argument("--url", default=None, help="agent-inbox base URL (or AGENT_INBOX_URL)")
    p_get.set_defaults(func=cmd_get)

    p_run = sub.add_parser("run", help="Inject approved secrets as env vars and exec a command")
    p_run.add_argument("--env", action="append", default=[], metavar="VAR=SECRET", help="Inject SECRET as env var VAR (repeatable)")
    p_run.add_argument("--reason", required=True, help="Short first-person request shown in the Touch ID dialog (e.g. 'I want to start a training run and log metrics to W&B.')")
    p_run.add_argument("--agent", default="", help="Caller identifier")
    p_run.add_argument("--reply-to", default="", help="Optional hc terminal for denial notices")
    p_run.add_argument("--url", default=None, help="agent-inbox base URL (or AGENT_INBOX_URL)")
    p_run.add_argument("command", nargs=argparse.REMAINDER, help="Command to exec (precede with --)")
    p_run.set_defaults(func=cmd_run)

    p_list = sub.add_parser("list", help="List available secret names (requests one-time host approval if needed)")
    p_list.add_argument("--reason", default="", help="Optional reason shown if host needs one-time approval")
    p_list.add_argument("--agent", default="", help="Caller identifier")
    p_list.add_argument("--json", action="store_true", help="Output JSON array")
    p_list.add_argument("--url", default=None, help="agent-inbox base URL (or AGENT_INBOX_URL)")
    p_list.set_defaults(func=cmd_list)

    p_set = sub.add_parser("set", help="Store or update a secret in macOS Keychain (local Mac only)")
    p_set.add_argument("name", help="Secret name")
    p_set.add_argument("-d", "--description", default=None, help="Short description shown in the Touch ID dialog (stored in Keychain comment)")
    p_set.add_argument("--trim", action="store_true", help="Strip one trailing newline when reading from stdin")
    add_local_args(p_set)
    p_set.set_defaults(func=cmd_set)

    p_rm = sub.add_parser("rm", help="Delete a secret from macOS Keychain (local Mac only)")
    p_rm.add_argument("name", help="Secret name")
    add_local_args(p_rm)
    p_rm.set_defaults(func=cmd_rm)

    p_llist = sub.add_parser("local-list", help="List secret names directly from macOS Keychain (local Mac only)")
    p_llist.add_argument("--json", action="store_true")
    add_local_args(p_llist)
    p_llist.set_defaults(func=cmd_local_list)

    p_allowed = sub.add_parser("list-allowed", help="Show hosts authorized to list secret names (local Mac only)")
    p_allowed.add_argument("--inbox", default=None)
    p_allowed.add_argument("--json", action="store_true")
    p_allowed.set_defaults(func=cmd_list_allowed)

    p_revoke = sub.add_parser("revoke-list", help="Revoke a host's permission to list secret names (local Mac only)")
    p_revoke.add_argument("host", help="Host name or allowlist key as shown in list-allowed")
    p_revoke.add_argument("--inbox", default=None)
    p_revoke.set_defaults(func=cmd_revoke_list)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
