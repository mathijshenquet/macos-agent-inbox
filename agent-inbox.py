"""agent-inbox: coding agents ask you for something on your Mac; you approve each request with Touch ID.

POST /requests  {"request": "<what you read and approve, <= 400 chars>", "agent": "<optional>",
                 "details": "<optional>", "reply_to": "<optional hc terminal: machine/t7>"}  -> 202 {"id", "poll"}; 429 when it has to wait
GET  /requests/<id>  -> {"id", "state", "open"}: state queued | asking | approved | denied | expired | failed
                (only for the sender that sent it)
POST /requests/<id>/messages  {"message": "<= 2000 chars"}  -> 202; 409 once the conversation is closed
                (only for the sender, only after approval: one message reaches the session as one turn,
                headed with the sender and request, until the session closes the request or it idles)

When secrets are enabled (--secret-backend):
GET  /secrets  -> 200 {"names": [...]} if this host has list access, else 403
POST /secrets/list-access  {"agent": "<optional>", "reason": "<optional>"}  -> 200 {"state": "approved", "names": [...]} or 202 {"id", "poll"}
POST /secrets  {"names": ["..."] (or "name": "..."), "reason": "<= 400 chars>", "agent": "<optional>",
                "reply_to": "<optional>"}  -> 202 {"id", "poll": "/secrets/<id>?token=<claim_token>"}
GET  /secrets/<id>?token=<claim_token>  -> {"id", "state", ...}; on the first poll after approval returns
                {"id", "state": "approved", "secrets": {...}} and wipes values from memory immediately
                (one-shot claim; auto-wiped after 60 s; claim_token is never logged or written to disk)

When files are enabled (--files), an agent can ask you to sign or edit a file:
POST /files  {"name": "<file name: .pdf, .txt or .md>", "content": "<base64, <= 20 MiB>",
              "reason": "<= 400 chars>", "agent": "<optional>", "reply_to": "<optional>"}
              -> 202 {"id", "poll": "/files/<id>?token=<claim_token>"}
GET  /files/<id>?token=...  -> {"id", "state", "name"}: state queued | asking | denied | expired | failed
                | open | returned | cancelled | timed_out | withdrawn; once returned also "sha256", "size"
                and "content": the path of the returned file
GET  /files/<id>/content?token=...  -> the returned file's bytes
DELETE /files/<id>?token=...  -> the agent withdraws its request (closes the file's panel)
A dialog without Touch ID asks to open it; approved, it opens on this Mac (PDF in Preview, text
in the text editor) next to a panel. Nothing goes back until you press Send in the panel and
confirm with Touch ID.

It listens on this Mac's tailnet address, where the sender is the tailnet node, and on any
--listen ADDRESS:PORT=LABEL, where every request comes from LABEL: an ssh tunnel from a machine
off the tailnet ends on such a loopback listener.

One dialog at a time shows who sent the request and its text exactly as sent; approval takes
Touch ID. Every decision is committed in the inbox repo, one folder per request (secret values
are never written to disk or logs). An approved /requests item goes to the deliverer (deliver/),
which hands an agent session on this Mac a fixed message that names only the request's folder.
"""

import argparse
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import http.server
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

REQUEST_MAX = 400
REQUEST_MAX_NEWLINES = 12
DETAILS_MAX = 16 * 1024
BODY_MAX = 32 * 1024
DIALOG_GAP = 5
DENIALS_MAX = 3
COOLDOWN = 600
QUEUE_MAX = 5
DIALOG_TIMEOUT = 120
# Reject ASCII controls (except \n), C1 controls, Unicode bidi overrides, and line/para separators.
CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
SINGLE_LINE_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
MESSAGE_MAX = 2000
MESSAGES_MAX = 20
MESSAGE_GAP = 5
CONVERSATION_IDLE = 1800
SECRET_NAMES_MAX = 10
SECRET_CLAIM_TTL = 60
SECRET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
WHOIS_CACHE_TTL = 60
WHOIS_CACHE_MAX = 256
REQUEST_RETENTION = 7200
FILE_MAX = 20 * 1024 * 1024
# base64 of FILE_MAX plus the JSON around it.
FILE_BODY_MAX = FILE_MAX * 4 // 3 + 64 * 1024
FILES_OPEN_MAX = 3
FILE_OPEN_TTL = 7 * 86400
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,99}")
# The app each type opens in; never the default handler for the extension.
FILE_OPENERS = {
    ".pdf": ["/usr/bin/open", "-a", "Preview"],
    ".txt": ["/usr/bin/open", "-t"],
    ".md": ["/usr/bin/open", "-t"],
}
LIST_ALLOW_FILE = "secret-list-allow.json"
# Serializes inbox writes across daemon processes; a dotfile, so a repo holding the inbox can ignore it.
LOCK_FILE = ".agent-inbox.lock"
DEFAULT_IDENTIFIER = "nl.mthq.agent-inbox"
HTTP_SOCKET_TIMEOUT = 15

AGENT_MAX = 60
# An hc terminal on another machine, never one on this Mac: "machine/t7" or "machine/name".
REPLY_TO = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}/[a-z0-9_-]{1,32}")
HERE = Path(__file__).resolve().parent

_whois_lock = threading.Lock()
_whois_cache: dict[str, tuple[str, str, float]] = {}


def valid_secret_name(name: object) -> bool:
    return isinstance(name, str) and bool(SECRET_NAME.fullmatch(name)) and ".." not in name


def valid_file_name(name: object) -> bool:
    return (
        isinstance(name, str)
        and bool(FILE_NAME.fullmatch(name))
        and ".." not in name
        and Path(name).suffix.lower() in FILE_OPENERS
    )


def file_type_error(name: str, data: bytes) -> str | None:
    if Path(name).suffix.lower() == ".pdf":
        return None if data.startswith(b"%PDF-") else "content is not a PDF (no %PDF- header)"
    if b"\0" in data:
        return "content is not text"
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return "content is not UTF-8 text"
    return None


def human_size(size: int) -> str:
    if size < 1024 * 1024:
        return f"{max(1, round(size / 1024))} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def _normalize_secret_items(entries: list) -> list[dict[str, str]]:
    by_name: dict[str, str] = {}
    for entry in entries:
        if isinstance(entry, str) and valid_secret_name(entry):
            by_name.setdefault(entry, "")
        elif isinstance(entry, dict) and valid_secret_name(entry.get("name")):
            name = entry["name"]
            desc = entry.get("description")
            by_name[name] = desc.strip() if isinstance(desc, str) else ""
    result: list[dict[str, str]] = []
    for name in sorted(by_name):
        item: dict[str, str] = {"name": name}
        if by_name[name]:
            item["description"] = by_name[name]
        result.append(item)
    return result


class Gate:
    def __init__(
        self,
        inbox: Path,
        helper: Path,
        deliver: list[str],
        copy: dict,
        tailnet: bool,
        secret_backend: str | None = None,
        secret_service: str = "agent-inbox",
        secret_env_file: Path | None = None,
        ensure_helper=None,
        icon: Path | None = None,
        files: bool = False,
        opener: list[str] | None = None,
    ):
        self.inbox = inbox
        self.helper = helper
        self.ensure_helper = ensure_helper
        self.icon = icon or (HERE / "icon.svg")
        self.deliver = deliver
        self.copy = copy
        self.tailnet = tailnet
        self.secret_backend = secret_backend
        self.secret_service = secret_service
        self.secret_env_file = secret_env_file
        self.files = files
        # Tests replace the opener; otherwise FILE_OPENERS picks one by extension.
        self.opener = opener
        self.secret_backend_cmd = secret_backend_command(secret_backend) if secret_backend and secret_backend != "keychain" else None
        self.lock = threading.Condition()
        self.inbox_thread_lock = threading.Lock()
        self.requests: dict[str, dict] = {}
        self.queue: list[str] = []
        self.denials: dict[str, int] = {}
        self.cooldown_until: dict[str, float] = {}
        self.last_dialog = 0.0

    @contextmanager
    def _inbox_lock(self):
        with self.inbox_thread_lock:
            lock_path = self.inbox / LOCK_FILE
            with open(lock_path, "a+") as lock_file:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _helper_path(self) -> Path:
        if self.ensure_helper:
            self.helper = self.ensure_helper()
        return self.helper

    def resolve_identity(self, ip: str, label: str | None) -> tuple[str, str] | None:
        if label:
            return f"tunnel:{label}", label
        if self.tailnet:
            return whois_identity(ip)
        return f"ip:{ip}", ip

    def resolve_host(self, ip: str, label: str | None) -> str:
        ident = self.resolve_identity(ip, label)
        return ident[1] if ident else ip

    def _allowlist_path(self) -> Path:
        return self.inbox / LIST_ALLOW_FILE

    def _read_list_allow_unlocked(self) -> dict[str, dict]:
        path = self._allowlist_path()
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text())
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def _is_list_allowed(self, allow_key: str) -> bool:
        with self._inbox_lock():
            return allow_key in self._read_list_allow_unlocked()

    def _grant_list_access(self, allow_key: str, host: str, agent: str):
        with self._inbox_lock():
            allow = self._read_list_allow_unlocked()
            allow[allow_key] = {
                "host": host,
                "approved_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "agent": agent or None,
            }
            path = self._allowlist_path()
            atomic_write(path, json.dumps(allow, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

    def _backend_env(self) -> dict[str, str]:
        env = {**os.environ, "AGENT_INBOX_SECRET_SERVICE": self.secret_service}
        if self.secret_env_file:
            env.update(load_env_file(self.secret_env_file))
        return env

    def list_secret_items(self) -> list[dict[str, str]]:
        if not self.secret_backend:
            raise RuntimeError("secrets are disabled")
        if self.secret_backend == "keychain":
            res = subprocess.run(
                [str(self._helper_path()), "keychain", "list", self.secret_service],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            raw_parsed = json.loads(res.stdout or "[]")
            return _normalize_secret_items(raw_parsed)
        res = subprocess.run(
            [*self.secret_backend_cmd, "list"],
            check=True,
            capture_output=True,
            timeout=30,
            env=self._backend_env(),
        )
        raw = res.stdout.decode("utf-8").strip()
        if not raw:
            return []
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return _normalize_secret_items(parsed)
        except ValueError:
            pass
        return [{"name": n} for n in sorted({line.strip() for line in raw.splitlines() if valid_secret_name(line.strip())})]

    def list_secrets(self) -> list[str]:
        return [item["name"] for item in self.list_secret_items()]

    def _fetch_external_secrets(self, names: list[str]) -> tuple[dict[str, str], list[str]]:
        env = self._backend_env()
        found: dict[str, str] = {}
        missing: list[str] = []
        for name in names:
            # Capture raw bytes to avoid universal-newline conversion corrupting CRLF/CR secrets.
            res = subprocess.run([*self.secret_backend_cmd, "get", name], capture_output=True, timeout=30, env=env)
            if res.returncode == 0:
                found[name] = res.stdout.decode("utf-8")
            elif res.returncode == 44:
                missing.append(name)
            else:
                raise RuntimeError(f"secret backend failed for {name} (exit {res.returncode})")
        return found, missing

    def _prune_old_requests_locked(self):
        cutoff = time.time() - REQUEST_RETENTION
        stale = [
            rid
            for rid, existing in self.requests.items()
            if existing["state"] not in ("queued", "asking")
            and existing.get("decided_ts", 0.0)
            and existing["decided_ts"] < cutoff
            and not self.is_open(existing)
            and existing["state"] != "open"
        ]
        for rid in stale:
            self.requests.pop(rid, None)

    def _enqueue(self, sender: str, item: dict) -> tuple[int, dict]:
        with self.lock:
            self._prune_old_requests_locked()
            wait = self.cooldown_until.get(sender, 0) - time.time()
            if wait > 0:
                return 429, {"error": f"{DENIALS_MAX} denials in a row: cooling down", "retry_after": int(wait) + 1}
            if any(existing["sender"] == sender and existing["state"] in ("queued", "asking") for existing in self.requests.values()):
                return 429, {"error": "this sender already has a request waiting", "retry_after": DIALOG_TIMEOUT}
            if len(self.queue) >= QUEUE_MAX:
                return 429, {"error": "queue full", "retry_after": DIALOG_TIMEOUT}
            id = f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
            item["id"] = id
            item["sender"] = sender
            item["state"] = "queued"
            item["host"] = None
            item["received_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            item["decided_ts"] = 0.0
            claim_token = secrets.token_hex(16) if item["kind"] != "request" else None
            if claim_token:
                item["claim_token"] = claim_token
            self.requests[id] = item
            self.queue.append(id)
            self.lock.notify()
        if item["kind"] == "request":
            poll = f"/requests/{id}"
        elif item["kind"] == "file":
            poll = f"/files/{id}?token={claim_token}"
        else:
            poll = f"/secrets/{id}?token={claim_token}"
        log(f"queued {item['kind']} {id} from {sender}")
        return 202, {"id": id, "poll": poll}

    def submit(self, ip: str, label: str | None, body: dict) -> tuple[int, dict]:
        request = body.get("request")
        details = body.get("details") or ""
        agent = body.get("agent") or ""
        reply_to = body.get("reply_to") or ""
        if not isinstance(reply_to, str) or (reply_to and not REPLY_TO.fullmatch(reply_to)):
            return 400, {"error": "reply_to: an hc terminal on your machine, as machine/terminal"}
        if not all(isinstance(field, str) for field in (request, details, agent)):
            return 400, {"error": "request must be a string; agent and details optional strings"}
        request = request.strip()
        agent = agent.strip()
        if not 0 < len(request) <= REQUEST_MAX or CONTROL.search(request) or request.count("\n") > REQUEST_MAX_NEWLINES:
            return 400, {"error": f"request: 1..{REQUEST_MAX} characters, <= {REQUEST_MAX_NEWLINES} newlines, no control characters"}
        if len(agent) > AGENT_MAX or SINGLE_LINE_CONTROL.search(agent):
            return 400, {"error": f"agent: at most {AGENT_MAX} characters on one line"}
        if len(details.encode()) > DETAILS_MAX:
            return 400, {"error": f"details: at most {DETAILS_MAX} bytes"}
        return self._enqueue(
            label or ip,
            {
                "kind": "request",
                "ip": ip,
                "label": label,
                "agent": agent,
                "request": request,
                "details": details,
                "reply_to": reply_to,
                "messages": 0,
                "last_activity": 0.0,
            },
        )

    def submit_secret(self, ip: str, label: str | None, body: dict) -> tuple[int, dict]:
        if not self.secret_backend:
            return 404, {"error": "secrets are not enabled on this inbox"}
        has_name = "name" in body and body["name"] is not None
        has_names = "names" in body and body["names"] is not None
        if has_name == has_names:
            return 400, {"error": "provide either name (string) or names (non-empty list of strings)"}
        raw_names = [body["name"]] if has_name else body["names"]
        if not isinstance(raw_names, list) or not 1 <= len(raw_names) <= SECRET_NAMES_MAX:
            return 400, {"error": f"names: 1..{SECRET_NAMES_MAX} secret names"}
        names: list[str] = []
        seen: set[str] = set()
        for entry in raw_names:
            if not valid_secret_name(entry):
                return 400, {"error": "each secret name must match [A-Za-z0-9][A-Za-z0-9._:/-]{0,127} without '..'"}
            if entry not in seen:
                seen.add(entry)
                names.append(entry)
        reason = body.get("reason")
        agent = body.get("agent") or ""
        reply_to = body.get("reply_to") or ""
        if not isinstance(reply_to, str) or (reply_to and not REPLY_TO.fullmatch(reply_to)):
            return 400, {"error": "reply_to: an hc terminal on your machine, as machine/terminal"}
        if not isinstance(reason, str) or not isinstance(agent, str):
            return 400, {"error": "reason must be a string; agent optional string"}
        reason = reason.strip()
        agent = agent.strip()
        if not 0 < len(reason) <= REQUEST_MAX or CONTROL.search(reason) or reason.count("\n") > REQUEST_MAX_NEWLINES:
            return 400, {"error": f"reason: 1..{REQUEST_MAX} characters, <= {REQUEST_MAX_NEWLINES} newlines, no control characters"}
        if len(agent) > AGENT_MAX or SINGLE_LINE_CONTROL.search(agent):
            return 400, {"error": f"agent: at most {AGENT_MAX} characters on one line"}
        return self._enqueue(
            label or ip,
            {
                "kind": "secret",
                "ip": ip,
                "label": label,
                "agent": agent,
                "names": names,
                "request": reason,
                "details": "",
                "reply_to": reply_to,
                "secret_values": None,
                "secret_expires_at": 0.0,
                "missing": [],
            },
        )

    def submit_file(self, ip: str, label: str | None, body: dict) -> tuple[int, dict]:
        if not self.files:
            return 404, {"error": "files are not enabled on this inbox"}
        name = body.get("name")
        content = body.get("content")
        reason = body.get("reason")
        agent = body.get("agent") or ""
        reply_to = body.get("reply_to") or ""
        if not isinstance(reply_to, str) or (reply_to and not REPLY_TO.fullmatch(reply_to)):
            return 400, {"error": "reply_to: an hc terminal on your machine, as machine/terminal"}
        if not all(isinstance(field, str) for field in (name, content, reason, agent)):
            return 400, {"error": "name, content (base64) and reason must be strings; agent optional string"}
        name = name.strip()
        reason = reason.strip()
        agent = agent.strip()
        if not valid_file_name(name):
            return 400, {"error": f"name: a plain file name ending in {', '.join(FILE_OPENERS)}, at most 100 characters"}
        try:
            data = base64.b64decode(content, validate=True)
        except ValueError:
            return 400, {"error": "content must be base64"}
        if not 0 < len(data) <= FILE_MAX:
            return 413, {"error": f"file: 1..{FILE_MAX} bytes"}
        error = file_type_error(name, data)
        if error:
            return 400, {"error": error}
        if not 0 < len(reason) <= REQUEST_MAX or CONTROL.search(reason) or reason.count("\n") > REQUEST_MAX_NEWLINES:
            return 400, {"error": f"reason: 1..{REQUEST_MAX} characters, <= {REQUEST_MAX_NEWLINES} newlines, no control characters"}
        if len(agent) > AGENT_MAX or SINGLE_LINE_CONTROL.search(agent):
            return 400, {"error": f"agent: at most {AGENT_MAX} characters on one line"}
        with self.lock:
            pending = sum(
                1 for r in self.requests.values() if r.get("kind") == "file" and r["state"] in ("queued", "asking", "open")
            )
        if pending >= FILES_OPEN_MAX:
            return 429, {"error": f"{FILES_OPEN_MAX} files are already waiting for the owner", "retry_after": 3600}
        return self._enqueue(
            label or ip,
            {
                "kind": "file",
                "ip": ip,
                "label": label,
                "agent": agent,
                "request": reason,
                "details": "",
                "reply_to": reply_to,
                "name": name,
                "content": data,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "panel": None,
            },
        )

    def _file_item(self, sender: str, id: str, token: str | None) -> dict | None:
        """The sender's own file request, if the token is its claim token; call with self.lock held."""
        item = self.requests.get(id)
        expected = item.get("claim_token") if item else None
        if (
            not item
            or item["sender"] != sender
            or item.get("kind") != "file"
            or not isinstance(token, str)
            or not expected
            or not secrets.compare_digest(token, expected)
        ):
            return None
        return item

    def file_status(self, sender: str, id: str, token: str | None) -> tuple[int, dict]:
        if not self.files:
            return 404, {"error": "files are not enabled on this inbox"}
        with self.lock:
            item = self._file_item(sender, id, token)
            if not item:
                return 404, {"error": "no such file request from this sender"}
            reply = {"id": id, "state": item["state"], "name": item["name"]}
            if item["state"] == "returned":
                reply["sha256"] = item["returned_sha256"]
                reply["size"] = item["returned_size"]
                reply["content"] = f"/files/{id}/content?token={token}"
            return 200, reply

    def file_content(self, sender: str, id: str, token: str | None) -> tuple[int, dict | bytes]:
        if not self.files:
            return 404, {"error": "files are not enabled on this inbox"}
        with self.lock:
            item = self._file_item(sender, id, token)
            if not item:
                return 404, {"error": "no such file request from this sender"}
            if item["state"] != "returned":
                return 409, {"error": f"the file is not returned (state {item['state']})"}
            path = self.inbox / id / item["name"]
            expected = item["returned_sha256"]
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            return 409, {"error": "the file changed on the owner's Mac after it was sent back"}
        return 200, data

    def withdraw_file(self, sender: str, id: str, token: str | None) -> tuple[int, dict]:
        if not self.files:
            return 404, {"error": "files are not enabled on this inbox"}
        with self.lock:
            item = self._file_item(sender, id, token)
            if not item:
                return 404, {"error": "no such file request from this sender"}
            state = item["state"]
            if state == "queued":
                self.queue.remove(id)
                item["content"] = None
                item["state"] = "withdrawn"
                item["decided_ts"] = time.time()
            elif state == "open":
                item["state"] = "withdrawn"
                panel = item.get("panel")
                if panel:
                    panel.terminate()
            elif state == "asking":
                return 409, {"error": "the owner is looking at the dialog now; try again in 2 minutes"}
            else:
                return 409, {"error": f"the request has ended (state {state})"}
        log(f"withdrawn file {id} by {sender}")
        return 200, {"id": id, "state": "withdrawn"}

    def get_secret_list(self, ip: str, label: str | None) -> tuple[int, dict]:
        if not self.secret_backend:
            return 404, {"error": "secrets are not enabled on this inbox"}
        ident = self.resolve_identity(ip, label)
        if ident is None:
            return 503, {"error": "could not verify tailnet sender identity; try again"}
        allow_key, host = ident
        if not self._is_list_allowed(allow_key):
            return 403, {
                "error": "this host is not yet authorized to list secret names",
                "request_access": "/secrets/list-access",
            }
        try:
            items = self.list_secret_items()
            return 200, {"names": [i["name"] for i in items], "items": items}
        except Exception as error:
            log(f"secret list failed for {host}: {type(error).__name__}")
            return 502, {"error": "could not read secret list from backend"}

    def submit_secret_list_access(self, ip: str, label: str | None, body: dict) -> tuple[int, dict]:
        if not self.secret_backend:
            return 404, {"error": "secrets are not enabled on this inbox"}
        agent = body.get("agent") or ""
        reason = body.get("reason") or ""
        if not isinstance(agent, str) or not isinstance(reason, str):
            return 400, {"error": "agent and reason must be optional strings"}
        agent = agent.strip()
        reason = reason.strip()
        if len(agent) > AGENT_MAX or SINGLE_LINE_CONTROL.search(agent):
            return 400, {"error": f"agent: at most {AGENT_MAX} characters on one line"}
        if len(reason) > REQUEST_MAX or CONTROL.search(reason) or reason.count("\n") > REQUEST_MAX_NEWLINES:
            return 400, {"error": f"reason: at most {REQUEST_MAX} characters, <= {REQUEST_MAX_NEWLINES} newlines, no control characters"}
        ident = self.resolve_identity(ip, label)
        if ident is None:
            return 503, {"error": "could not verify tailnet sender identity; try again"}
        allow_key, host = ident
        if self._is_list_allowed(allow_key):
            try:
                items = self.list_secret_items()
                return 200, {"state": "approved", "names": [i["name"] for i in items], "items": items}
            except Exception as error:
                log(f"secret list failed for {host}: {type(error).__name__}")
                return 502, {"error": "could not read secret list from backend"}
        return self._enqueue(
            label or ip,
            {
                "kind": "secret-list-access",
                "ip": ip,
                "label": label,
                "allow_key": allow_key,
                "resolved_host": host,
                "agent": agent,
                "request": reason,
                "details": "",
                "reply_to": "",
            },
        )

    def status(self, sender: str, id: str) -> tuple[int, dict]:
        with self.lock:
            item = self.requests.get(id)
            if not item or item["sender"] != sender or item.get("kind", "request") != "request":
                return 404, {"error": "no such request from this sender"}
            return 200, {"id": id, "state": item["state"], "open": self.is_open(item)}

    def secret_status(self, sender: str, id: str, token: str | None) -> tuple[int, dict]:
        if not self.secret_backend:
            return 404, {"error": "secrets are not enabled on this inbox"}
        with self.lock:
            item = self.requests.get(id)
            expected = item.get("claim_token") if item else None
            if (
                not item
                or item["sender"] != sender
                or item.get("kind") not in ("secret", "secret-list-access")
                or not isinstance(token, str)
                or not expected
                or not secrets.compare_digest(token, expected)
            ):
                return 404, {"error": "no such secret request from this sender"}
            kind = item["kind"]
            state = item["state"]
            if kind == "secret-list-access":
                if state != "approved":
                    return 200, {"id": id, "state": state}
                allow_key = item.get("allow_key")
            else:
                if state == "missing":
                    return 200, {"id": id, "state": "missing", "missing": list(item["missing"])}
                if state == "approved":
                    if time.time() > item["secret_expires_at"] or item["secret_values"] is None:
                        item["secret_values"] = None
                        item["state"] = "expired_unclaimed"
                        return 200, {"id": id, "state": "expired_unclaimed"}
                    values = item["secret_values"]
                    item["secret_values"] = None
                    item["state"] = "claimed"
                    return 200, {"id": id, "state": "approved", "secrets": values}
                return 200, {"id": id, "state": state}
        if not allow_key or not self._is_list_allowed(allow_key):
            return 403, {"error": "list access has been revoked"}
        try:
            items = self.list_secret_items()
            return 200, {"id": id, "state": "approved", "names": [i["name"] for i in items], "items": items}
        except Exception as error:
            log(f"secret list failed on poll {id}: {type(error).__name__}")
            return 502, {"error": "could not read secret list from backend"}

    def _wipe_secret(self, id: str):
        with self.lock:
            item = self.requests.get(id)
            if not item:
                return
            had_values = item.get("secret_values") is not None
            item["secret_values"] = None
            if had_values and item.get("state") == "approved":
                item["state"] = "expired_unclaimed"
                log(f"wiped unclaimed secret {id}")

    def is_open(self, item: dict) -> bool:
        return (
            item.get("kind", "request") == "request"
            and item["state"] == "approved"
            and time.time() - item["last_activity"] < CONVERSATION_IDLE
            and not (self.inbox / item["id"] / "closed").exists()
        )

    def message(self, sender: str, id: str, body: dict) -> tuple[int, dict]:
        text = body.get("message")
        if not isinstance(text, str) or not 0 < len(text.strip()) <= MESSAGE_MAX:
            return 400, {"error": f"message: 1..{MESSAGE_MAX} characters"}
        text = CONTROL.sub(" ", text.strip())
        with self.lock:
            item = self.requests.get(id)
            if not item or item["sender"] != sender or item.get("kind", "request") != "request":
                return 404, {"error": "no such request from this sender"}
            if not self.is_open(item):
                return 409, {"error": "the conversation on this request is closed; send a new request"}
            if item["messages"] >= MESSAGES_MAX:
                return 409, {"error": f"at most {MESSAGES_MAX} messages per request; send a new request"}
            wait = item["last_activity"] + MESSAGE_GAP - time.time()
            if wait > 0 and item["messages"]:
                return 429, {"error": "one message every few seconds", "retry_after": int(wait) + 1}
            item["messages"] += 1
            item["last_activity"] = time.time()
            number = item["messages"]
        folder = self.inbox / id
        with self._inbox_lock():
            (folder / "messages").mkdir(exist_ok=True)
            (folder / "messages" / f"{number:03d}-agent.txt").write_text(text + "\n")
        turn = self.copy["message"].format(host=item["host"], id=id, message=text)
        try:
            subprocess.run(
                [*self.deliver, str(folder), turn],
                check=True,
                capture_output=True,
                timeout=120,
                env={**deliver_env(), "AGENT_INBOX_EVENT": "message"},
            )
        except Exception as error:
            log(f"could not deliver message {number} on {id}: {error!r}")
            return 502, {"error": "the message is recorded but did not reach the session"}
        log(f"message {number} on {id} from {item['host']}")
        return 202, {"id": id, "message": number}

    def run(self):
        while True:
            with self.lock:
                while not self.queue:
                    self.lock.wait()
                pause = self.last_dialog + DIALOG_GAP - time.time()
            if pause > 0:
                time.sleep(pause)
            with self.lock:
                item = self.requests[self.queue.pop(0)]
                item["state"] = "asking"
            try:
                self.handle(item)
            except Exception as error:
                with self.lock:
                    item["secret_values"] = None
                    if "content" in item:
                        item["content"] = None
                    item["state"] = "failed"
                    item["decided_ts"] = time.time()
                log(f"failed {item['id']}: {type(error).__name__}")
            if item["state"] != "approved":
                self.notify(item)

    def handle(self, item: dict):
        kind = item.get("kind", "request")
        host = item.get("resolved_host") or self.resolve_host(item["ip"], item["label"])
        item["host"] = host
        state, helper_out = self.ask(item, host)
        self.count(item, state)

        if kind == "request":
            item["state"] = state
            item["decided_ts"] = time.time()
            folder = self.record(item, host, state=state)
            log(f"{item['state']} {item['id']} from {host}")
            if item["state"] == "approved":
                item["last_activity"] = time.time()
                self.dispatch(folder)
            return

        if kind == "file":
            if state != "approved":
                with self.lock:
                    item["content"] = None
                    item["state"] = state
                    item["decided_ts"] = time.time()
                self.record(item, host, state=state)
                log(f"{state} file {item['id']} from {host}")
                return
            self.open_file(item, host)
            return

        if kind == "secret-list-access":
            if state == "approved":
                allow_key = item.get("allow_key")
                if not allow_key:
                    ident = self.resolve_identity(item["ip"], item["label"])
                    if ident is None:
                        item["state"] = "failed"
                        item["decided_ts"] = time.time()
                        self.record(item, host, state="failed")
                        log(f"failed secret-list-access {item['id']}: unresolved identity")
                        return
                    allow_key, host = ident
                    item["allow_key"] = allow_key
                self._grant_list_access(allow_key, host, item["agent"])
            self.record(item, host, state=state)
            with self.lock:
                item["state"] = state
                item["decided_ts"] = time.time()
            log(f"{item['state']} secret-list-access {item['id']} from {host}")
            return

        if state != "approved":
            item["state"] = state
            item["decided_ts"] = time.time()
            self.record(item, host, state=state)
            log(f"{item['state']} secret {item['id']} from {host}")
            return

        try:
            if self.secret_backend == "keychain":
                parsed = json.loads(helper_out)
                found = parsed.get("secrets") or {}
                missing = parsed.get("missing") or []
            else:
                found, missing = self._fetch_external_secrets(item["names"])
        except Exception as error:
            item["state"] = "failed"
            item["decided_ts"] = time.time()
            self.record(item, host, state="failed")
            log(f"failed secret {item['id']} from {host}: {type(error).__name__}")
            return

        if missing:
            item["missing"] = missing
            item["state"] = "missing"
            item["decided_ts"] = time.time()
            self.record(item, host, state="missing")
            log(f"missing secret {item['id']} from {host}: {missing}")
            return

        # Record BEFORE exposing secret_values to polling callers so approval.json always
        # records "approved" and a disk error can never leave secrets pinned in RAM.
        self.record(item, host, state="approved")
        with self.lock:
            item["secret_values"] = found
            item["secret_expires_at"] = time.time() + SECRET_CLAIM_TTL
            item["decided_ts"] = time.time()
            item["state"] = "approved"
        timer = threading.Timer(SECRET_CLAIM_TTL, self._wipe_secret, args=(item["id"],))
        timer.daemon = True
        timer.start()
        log(f"approved secret {item['id']} ({len(item['names'])}) from {host}")

    def _opener(self, path: Path) -> list[str]:
        return [*(self.opener or FILE_OPENERS[path.suffix.lower()]), str(path)]

    def open_file(self, item: dict, host: str):
        folder = self.inbox / item["id"]
        working = folder / item["name"]
        with self._inbox_lock():
            folder.mkdir(exist_ok=True)
            (folder / f"original-{item['name']}").write_bytes(item["content"])
            working.write_bytes(item["content"])
        with self.lock:
            item["content"] = None
            item["state"] = "open"
            item["opened_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            item["decided_ts"] = time.time()
        try:
            subprocess.run(self._opener(working), check=True, capture_output=True, timeout=30)
        except Exception as error:
            with self.lock:
                item["state"] = "failed"
            self.record(item, host)
            log(f"could not open file {item['id']}: {error!r}")
            return
        self.record(item, host)
        log(f"opened file {item['id']} from {host}")
        threading.Thread(target=self.watch_file, args=(item, host, working), daemon=True).start()

    def watch_file(self, item: dict, host: str, working: Path):
        """Keeps the panel up until the owner sends the file back or cancels, the agent
        withdraws, or FILE_OPEN_TTL passes."""
        copy = self.copy
        who = item["agent"] or host
        panel = {
            "title": copy["panel_title"].format(agent=who),
            "subtitle": f"{item['name']} · {host}",
            "icon": str(self.icon) if self.icon.exists() else None,
            "request": item["request"],
            "file": str(working),
            "original_sha256": item["sha256"],
            "open": self._opener(working),
            # The app to save and close the document in; for text the panel asks macOS for the default editor.
            "app": "com.apple.Preview" if working.suffix.lower() == ".pdf" else None,
            "reason": copy["panel_reason"].format(name=item["name"], host=host),
            "send": copy["panel_send"],
            "cancel": copy["panel_cancel"],
            "reopen": copy["panel_reopen"],
            "changed": copy["panel_changed"],
            "unchanged": copy["panel_unchanged"],
            "save_hint": copy["panel_save_hint"],
            "unchanged_confirm": copy["panel_unchanged_confirm"],
            "unchanged_send": copy["panel_unchanged_send"],
            "keep_editing": copy["panel_keep_editing"],
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as file:
            json.dump(panel, file)
        code: int | None
        try:
            proc = subprocess.Popen([str(self._helper_path()), "panel", file.name], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
            with self.lock:
                item["panel"] = proc
                withdrawn = item["state"] == "withdrawn"
            if withdrawn:
                proc.terminate()
            try:
                code = proc.wait(timeout=FILE_OPEN_TTL)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait()
                code = None
        except Exception as error:
            log(f"panel for file {item['id']} failed: {type(error).__name__}")
            code = -1
        finally:
            Path(file.name).unlink(missing_ok=True)

        returned: tuple[str, int] | None = None
        if code == 0:
            data = working.read_bytes()
            if file_type_error(item["name"], data) is None:
                returned = hashlib.sha256(data).hexdigest(), len(data)
                os.chmod(working, 0o444)
        with self.lock:
            item["panel"] = None
            if item["state"] == "withdrawn":
                state = "withdrawn"
            elif code is None:
                state = "timed_out"
            elif code == 0 and returned:
                state = "returned"
                item["returned_sha256"], item["returned_size"] = returned
                item["returned_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            elif code == 1:
                state = "cancelled"
            else:
                state = "failed"
            item["state"] = state
            item["decided_ts"] = time.time()
        self.record(item, host)
        log(f"{state} file {item['id']} from {host}")
        self.notify(item)

    def ask(self, item: dict, host: str) -> tuple[str, str]:
        copy = self.copy
        kind = item.get("kind", "request")
        has_agent = bool(item["agent"])
        title_tpl = copy["title"] if has_agent else copy["title_without_agent"]
        title = title_tpl.format(agent=item["agent"], host=host)
        icon_path = str(self.icon) if self.icon.exists() else None
        if kind == "secret":
            count = len(item["names"])
            sub_base = "secret_subtitle_one" if count == 1 else "secret_subtitle_many"
            sub_tpl = copy[sub_base] if has_agent else copy[f"{sub_base}_without_agent"]
            prompt = {
                "title": title,
                "subtitle": sub_tpl.format(agent=item["agent"], host=host, count=count),
                "icon": icon_path,
                "request": item["request"],
                "reason": copy["secret_reason"].format(host=host),
                "hint": copy["hint"],
                "deny": copy["deny"],
                "timeout_seconds": DIALOG_TIMEOUT,
                "secrets": item["names"],
                "secrets_label": copy["secret_label"],
            }
            if self.secret_backend == "keychain":
                prompt["keychain_service"] = self.secret_service
        elif kind == "file":
            sub_tpl = copy["file_subtitle"] if has_agent else copy["file_subtitle_without_agent"]
            prompt = {
                "title": title,
                "subtitle": sub_tpl.format(agent=item["agent"], host=host),
                "icon": icon_path,
                "request": item["request"],
                "reason": copy["reason"].format(host=host),
                "hint": copy["file_hint"],
                "deny": copy["deny"],
                "timeout_seconds": DIALOG_TIMEOUT,
                "file": item["name"],
                "file_size": human_size(item["size"]),
                "file_label": copy["file_label"],
                # Opening gives nothing away: a button instead of Touch ID. Sending back takes Touch ID.
                "confirm": copy["file_confirm"],
            }
        elif kind == "secret-list-access":
            sub_tpl = copy["secret_list_subtitle"] if has_agent else copy["secret_list_subtitle_without_agent"]
            body = copy["secret_list_request"].format(host=host)
            if item["request"]:
                body = f"{body}\n\n{item['request']}"
            prompt = {
                "title": title,
                "subtitle": sub_tpl.format(agent=item["agent"], host=host),
                "icon": icon_path,
                "request": body,
                "reason": copy["secret_list_reason"].format(host=host),
                "hint": copy["hint"],
                "deny": copy["deny"],
                "timeout_seconds": DIALOG_TIMEOUT,
            }
        else:
            sub_tpl = copy["subtitle"] if has_agent else copy["subtitle_without_agent"]
            prompt = {
                "title": title,
                "subtitle": sub_tpl.format(agent=item["agent"], host=host),
                "icon": icon_path,
                "request": item["request"],
                # macOS shows this as "<program> is trying to <reason>".
                "reason": copy["reason"].format(host=host),
                "hint": copy["hint"],
                "deny": copy["deny"],
                "timeout_seconds": DIALOG_TIMEOUT,
            }

        helper = self._helper_path()
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as file:
            json.dump(prompt, file)
        try:
            res = subprocess.run(
                [str(helper), file.name],
                capture_output=True,
                text=True,
                timeout=DIALOG_TIMEOUT + 120,
            )
            code = res.returncode
            stdout = res.stdout if code == 0 else ""
        except subprocess.TimeoutExpired:
            code = 2
            stdout = ""
        finally:
            Path(file.name).unlink(missing_ok=True)
            with self.lock:
                self.last_dialog = time.time()
        return {0: "approved", 1: "denied", 2: "expired"}.get(code, "failed"), stdout

    # The agent hears about a denial, an expiry or a failure from the inbox itself, in fixed text;
    # an approval it hears about from the session that takes the request up.
    def notify(self, item: dict):
        if not item.get("reply_to"):
            return
        state = item["state"]
        keys = [f"file_{state}_message", f"{state}_message"] if item.get("kind") == "file" else [f"{state}_message"]
        key = next((k for k in keys if k in self.copy), None)
        if key is None:
            return
        message = self.copy[key].format(id=item["id"], name=item.get("name", ""))

        def send():
            try:
                subprocess.run(
                    ["hc", "send", item["reply_to"], message],
                    check=True,
                    capture_output=True,
                    timeout=120,
                    env=deliver_env(),
                )
            except Exception as error:
                log(f"could not tell {item['reply_to']} about {item['id']}: {error!r}")

        threading.Thread(target=send, daemon=True).start()

    def count(self, item: dict, state: str):
        sender = item["sender"]
        with self.lock:
            if state == "approved":
                self.denials[sender] = 0
            elif state == "denied":
                self.denials[sender] = self.denials.get(sender, 0) + 1
                if self.denials[sender] >= DENIALS_MAX:
                    self.denials[sender] = 0
                    self.cooldown_until[sender] = time.time() + COOLDOWN
                    log(f"{sender}: {DENIALS_MAX} denials in a row, cooling down {COOLDOWN} s")

    def record(self, item: dict, host: str, state: str | None = None) -> Path:
        recorded_state = state or item["state"]
        kind = item.get("kind", "request")
        folder = self.inbox / item["id"]
        with self._inbox_lock():
            folder.mkdir(exist_ok=True)
            if kind == "request":
                name = "approved-request.txt" if recorded_state == "approved" else "request.txt"
                (folder / name).write_text(item["request"] + "\n")
                if item["details"]:
                    (folder / "agent-details.txt").write_text(item["details"])
            approval: dict = {
                "id": item["id"],
                "state": recorded_state,
                "from": {
                    "address": item["ip"],
                    "node": host,
                    "agent": item["agent"] or None,
                    "reply_to": item["reply_to"] or None,
                },
                "received_at": item["received_at"],
                "decided_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            }
            if kind != "request":
                approval["kind"] = kind
                if kind == "file":
                    approval["name"] = item["name"]
                    approval["reason"] = item["request"]
                    approval["sha256"] = item["sha256"]
                    for key in ("opened_at", "returned_at", "returned_sha256"):
                        if item.get(key):
                            approval[key] = item[key]
                elif kind == "secret":
                    approval["names"] = item["names"]
                    approval["reason"] = item["request"]
                    if item.get("missing"):
                        approval["missing"] = item["missing"]
                elif item["request"]:
                    approval["reason"] = item["request"]
            (folder / "approval.json").write_text(json.dumps(approval, indent=2, ensure_ascii=False) + "\n")
        return folder

    def dispatch(self, folder: Path):
        message = self.copy["handoff"].format(folder=folder)
        subprocess.run([*self.deliver, str(folder), message], check=True, capture_output=True, timeout=120, env=deliver_env())


SENSITIVE_BACKEND_ENV_PREFIXES = ("OP_SESSION_", "OP_CONNECT_", "AGENT_INBOX_SECRET_")
SENSITIVE_BACKEND_ENV_NAMES = {"OP_SERVICE_ACCOUNT_TOKEN", "OP_BIOMETRIC_UNLOCK_ENABLED"}


def deliver_env() -> dict[str, str]:
    """Strip secret-backend credentials so ordinary /requests sessions never inherit them."""
    return {
        k: v
        for k, v in os.environ.items()
        if k not in SENSITIVE_BACKEND_ENV_NAMES and not k.startswith(SENSITIVE_BACKEND_ENV_PREFIXES)
    }


def load_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            values[key] = val
    return values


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


def whois_identity(ip: str) -> tuple[str, str] | None:
    now = time.time()
    with _whois_lock:
        cached = _whois_cache.get(ip)
        if cached and now - cached[2] < WHOIS_CACHE_TTL:
            return cached[0], cached[1]
    try:
        proc = subprocess.run(["tailscale", "whois", "--json", ip], capture_output=True, text=True, timeout=10)
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        data = json.loads(proc.stdout)
        node_info = data["Node"]
        node = node_info.get("ComputedName") or node_info["Name"].split(".")[0]
        stable = str(node_info.get("StableID") or node_info.get("ID") or node)
        user = data.get("UserProfile", {}).get("LoginName", "")
        display = f"{node} ({user})" if user and "tagged" not in user else node
        allow_key = f"tailnet:{stable}"
    except Exception:
        return None
    finished = time.time()
    with _whois_lock:
        if len(_whois_cache) >= WHOIS_CACHE_MAX:
            _whois_cache.clear()
        _whois_cache[ip] = (allow_key, display, finished)
    return allow_key, display


def whois(ip: str) -> str:
    ident = whois_identity(ip)
    return ident[1] if ident else ip


def tailnet_address() -> str:
    while True:
        out = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.split()[0]
        time.sleep(10)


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


def verify_helper(
    helper: Path,
    sign_identity: str | None = None,
    identifier: str = DEFAULT_IDENTIFIER,
    expected_sha256: str | None = None,
) -> bool:
    if not helper.is_file():
        return False
    if expected_sha256 is not None:
        if hashlib.sha256(helper.read_bytes()).hexdigest() != expected_sha256:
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
    if info.returncode != 0:
        return False
    # Hardened Runtime prevents DYLD_INSERT_LIBRARIES and same-UID task_for_pid injection.
    return "runtime" in (info.stderr or "")


def swiftc_command(source: Path, info_plist: Path, out: Path) -> list[str]:
    # A bare binary carries its Info.plist (the Apple Events purpose string) in __TEXT,__info_plist.
    return [
        "swiftc", "-O", "-o", str(out), str(source),
        "-Xlinker", "-sectcreate", "-Xlinker", "__TEXT", "-Xlinker", "__info_plist", "-Xlinker", str(info_plist),
    ]


def build_helper(
    source: Path,
    cache: Path,
    sign_identity: str | None = None,
    identifier: str = DEFAULT_IDENTIFIER,
    expected_sha256: str | None = None,
    force_rebuild: bool = False,
) -> Path:
    # The Touch ID prompt names the program, so the binary is called agent-inbox.
    info_plist = source.parent / "helper-Info.plist"
    entitlements = source.parent / "helper.entitlements"
    hasher = hashlib.sha256(source.read_bytes())
    for part in (info_plist.read_bytes(), entitlements.read_bytes(), (sign_identity or "").encode(), identifier.encode()):
        hasher.update(b"\0")
        hasher.update(part)
    digest = hasher.hexdigest()[:12]
    helper = cache / digest / "agent-inbox"
    if force_rebuild or not verify_helper(helper, sign_identity=sign_identity, identifier=identifier, expected_sha256=expected_sha256):
        cache.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(cache, 0o700)
        helper.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(helper.parent, 0o700)
        fd, tmp_name = tempfile.mkstemp(dir=str(helper.parent), prefix=".agent-inbox.")
        os.close(fd)
        tmp = Path(tmp_name)
        try:
            subprocess.run(swiftc_command(source, info_plist, tmp), check=True)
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


def prepare_inbox(inbox: Path, icon: Path):
    inbox.mkdir(exist_ok=True)
    target = inbox / "icon.svg"
    if not target.exists() or target.read_bytes() != icon.read_bytes():
        target.write_bytes(icon.read_bytes())


def log(message: str):
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}", flush=True)


class InboxHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True


def serve(gate: Gate, address: str, port: int, label: str | None):
    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = HTTP_SOCKET_TIMEOUT

        def _read_json(self, limit: int = BODY_MAX) -> tuple[dict | None, tuple[int, dict] | None]:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return None, (400, {"error": "invalid Content-Length"})
            if not 0 < length <= limit:
                return None, (413, {"error": f"body: 1..{limit} bytes of JSON"})
            raw = self.rfile.read(length)
            if len(raw) != length:
                return None, (400, {"error": "truncated request body"})
            try:
                body = json.loads(raw)
            except (ValueError, RecursionError):
                return None, (400, {"error": "body must be valid JSON"})
            if not isinstance(body, dict):
                return None, (400, {"error": "body must be a JSON object"})
            return body, None

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            message = re.fullmatch(r"/requests/([0-9a-f-]+)/messages", path)
            if path not in ("/requests", "/secrets", "/secrets/list-access", "/files") and not message:
                return self.reply(404, {"error": "POST /requests, /requests/<id>/messages, /secrets, /secrets/list-access, or /files"})
            no_store = path.startswith(("/secrets", "/files"))
            body, err = self._read_json(FILE_BODY_MAX if path == "/files" and gate.files else BODY_MAX)
            if err:
                return self.reply(*err, no_store=no_store)
            if path == "/files":
                return self.reply(*gate.submit_file(self.client_address[0], label, body), no_store=True)
            if message:
                return self.reply(*gate.message(label or self.client_address[0], message[1], body))
            if path == "/secrets":
                return self.reply(*gate.submit_secret(self.client_address[0], label, body), no_store=True)
            if path == "/secrets/list-access":
                return self.reply(*gate.submit_secret_list_access(self.client_address[0], label, body), no_store=True)
            self.reply(*gate.submit(self.client_address[0], label, body))

        def do_GET(self):
            parts = urllib.parse.urlsplit(self.path)
            path = parts.path
            if path == "/secrets":
                return self.reply(*gate.get_secret_list(self.client_address[0], label), no_store=True)
            secret_match = re.fullmatch(r"/secrets/([0-9a-f-]+)", path)
            if secret_match:
                query = urllib.parse.parse_qs(parts.query)
                token = (query.get("token") or [None])[0]
                return self.reply(*gate.secret_status(label or self.client_address[0], secret_match[1], token), no_store=True)
            file_match = re.fullmatch(r"/files/([0-9a-f-]+)(/content)?", path)
            if file_match:
                sender = label or self.client_address[0]
                token = self._token(parts.query)
                if file_match[2]:
                    status, data = gate.file_content(sender, file_match[1], token)
                    if isinstance(data, bytes):
                        return self.reply_bytes(status, data)
                    return self.reply(status, data, no_store=True)
                return self.reply(*gate.file_status(sender, file_match[1], token), no_store=True)
            match = re.fullmatch(r"/requests/([0-9a-f-]+)", path)
            if not match:
                return self.reply(404, {"error": "GET /requests/<id>, /secrets, /secrets/<id>, /files/<id>, or /files/<id>/content"})
            self.reply(*gate.status(label or self.client_address[0], match[1]))

        def do_DELETE(self):
            parts = urllib.parse.urlsplit(self.path)
            match = re.fullmatch(r"/files/([0-9a-f-]+)", parts.path)
            if not match:
                return self.reply(404, {"error": "DELETE /files/<id>"})
            self.reply(*gate.withdraw_file(label or self.client_address[0], match[1], self._token(parts.query)), no_store=True)

        def _token(self, query: str) -> str | None:
            return (urllib.parse.parse_qs(query).get("token") or [None])[0]

        def reply_bytes(self, status: int, data: bytes):
            self.send_response(status)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def reply(self, status: int, data: dict, no_store: bool = False):
            payload = (json.dumps(data, ensure_ascii=False) + "\n").encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            if no_store:
                self.send_header("Cache-Control", "no-store")
                self.send_header("Pragma", "no-cache")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):
            # Strip query strings (e.g. ?token=...) so claim tokens never land in log files.
            sanitized = tuple(re.sub(r"\?[^ ]*", "", str(a)) for a in args)
            log(f"{self.client_address[0]} {format % sanitized}")

    log(f"listening on http://{address}:{port}/requests" + (f" as {label}" if label else ""))
    InboxHTTPServer((address, port), Handler).serve_forever()


def deliverer(name: str) -> list[str]:
    builtin = HERE / "deliver" / f"{name}.py"
    if builtin.exists():
        return [sys.executable, "-I", str(builtin)]
    return [name]


def secret_backend_command(name: str) -> list[str]:
    builtin = HERE / "secrets" / f"{name}.py"
    if builtin.exists():
        return [sys.executable, "-I", str(builtin)]
    return [name]


def split_listen(listen: str) -> tuple[str, int, str]:
    endpoint, label = listen.split("=", 1)
    address, port = endpoint.rsplit(":", 1)
    return address, int(port), label


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8740)
    parser.add_argument("--inbox", type=Path, default=Path.home() / "inbox")
    parser.add_argument(
        "--deliver",
        default="hc",
        metavar="hc|claude-print|COMMAND",
        help="who takes an approved request up; COMMAND gets <folder> <message>",
    )
    parser.add_argument("--model", help="model for the agent session, passed to the deliverer as AGENT_INBOX_MODEL")
    parser.add_argument("--language", default="en", help="the dialog's and hand-off's language, from copy.json")
    parser.add_argument("--icon", type=Path, default=HERE / "icon.svg")
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "agent-inbox")
    parser.add_argument("--no-tailnet", action="store_true", help="listen only on --listen addresses")
    parser.add_argument("--address", help="tailnet address to listen on (default: this Mac's tailnet IPv4)")
    parser.add_argument(
        "--listen",
        action="append",
        default=[],
        metavar="ADDRESS:PORT=LABEL",
        help="also listen here, taking every request as from LABEL (repeatable)",
    )
    parser.add_argument(
        "--secret-backend",
        default=None,
        metavar="keychain|1password|COMMAND",
        help="enable /secrets endpoints backed by macOS Keychain, 1password, or COMMAND",
    )
    parser.add_argument("--secret-service", default="agent-inbox", help="Keychain service name or 1Password vault name")
    parser.add_argument(
        "--secret-env-file",
        type=Path,
        default=None,
        help="Optional KEY=VALUE env file loaded ONLY into external secret backend subprocesses",
    )
    parser.add_argument("--files", action="store_true", help="enable /files: agents ask you to sign or edit a file")
    parser.add_argument("--sign-identity", default=None, help="macOS codesign identity for the Touch ID/Keychain helper")
    parser.add_argument("--sign-identifier", default=DEFAULT_IDENTIFIER, help="codesign bundle identifier for the helper")
    args = parser.parse_args()
    if args.no_tailnet and not args.listen:
        parser.error("--no-tailnet needs at least one --listen")

    inbox = args.inbox.expanduser()
    cache = args.cache.expanduser()
    secret_env_file = args.secret_env_file.expanduser() if args.secret_env_file else None
    if args.model:
        os.environ["AGENT_INBOX_MODEL"] = args.model
    copy = json.loads((HERE / "copy.json").read_text())[args.language]
    prepare_inbox(inbox, args.icon)

    pinned_sha: list[str | None] = [None]

    def ensure_helper(initial: bool = False) -> Path:
        h = build_helper(
            HERE / "approve.swift",
            cache,
            sign_identity=args.sign_identity,
            identifier=args.sign_identifier,
            expected_sha256=pinned_sha[0],
            force_rebuild=initial and not args.sign_identity,
        )
        pinned_sha[0] = hashlib.sha256(h.read_bytes()).hexdigest()
        return h

    helper = ensure_helper(initial=True)
    gate = Gate(
        inbox,
        helper,
        deliverer(args.deliver),
        copy,
        tailnet=not args.no_tailnet,
        secret_backend=args.secret_backend,
        secret_service=args.secret_service,
        secret_env_file=secret_env_file,
        ensure_helper=ensure_helper,
        icon=args.icon,
        files=args.files,
    )
    threading.Thread(target=gate.run, daemon=True).start()
    servers = [threading.Thread(target=serve, args=(gate, *split_listen(listen)), daemon=True) for listen in args.listen]
    for server in servers:
        server.start()
    if args.no_tailnet:
        servers[0].join()
    else:
        serve(gate, args.address or tailnet_address(), args.port, None)


if __name__ == "__main__":
    main()
