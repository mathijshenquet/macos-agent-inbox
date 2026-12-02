"""agent-inbox: coding agents ask you for something on your Mac; you approve each request with Touch ID.

POST /requests  {"request": "<what you read and approve, <= 400 chars>", "agent": "<optional>",
                 "details": "<optional>", "reply_to": "<optional hc terminal: machine/t7>"}  -> 202 {"id", "poll"}; 429 when it has to wait
GET  /requests/<id>  -> {"id", "state", "open"}: state queued | asking | approved | denied | expired | failed
                (only for the sender that sent it)
POST /requests/<id>/messages  {"message": "<= 2000 chars"}  -> 202; 409 once the conversation is closed
                (only for the sender, only after approval: one message reaches the session as one turn,
                headed with the sender and request, until the session closes the request or it idles)

It listens on this Mac's tailnet address, where the sender is the tailnet node, and on any
--listen ADDRESS:PORT=LABEL, where every request comes from LABEL: an ssh tunnel from a machine
off the tailnet ends on such a loopback listener.

One dialog at a time shows who sent the request and its text exactly as sent; approval takes
Touch ID. Every decision is committed in the inbox repo, one folder per request. An approved one
goes to the deliverer (deliver/), which hands an agent session on this Mac a fixed message that
names only the request's folder.
"""

import argparse
import hashlib
import http.server
import os
import json
import re
import secrets
import subprocess
import tempfile
import threading
import sys
import time
from pathlib import Path

REQUEST_MAX = 400
DETAILS_MAX = 16 * 1024
BODY_MAX = 32 * 1024
DIALOG_GAP = 120
DENIALS_MAX = 3
COOLDOWN = 600
QUEUE_MAX = 5
DIALOG_TIMEOUT = 120
CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
MESSAGE_MAX = 2000
MESSAGES_MAX = 20
MESSAGE_GAP = 5
CONVERSATION_IDLE = 1800

AGENT_MAX = 60
# An hc terminal on another machine, never one on this Mac: "machine/t7" or "machine/name".
REPLY_TO = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}/[a-z0-9_-]{1,32}")
HERE = Path(__file__).resolve().parent


class Gate:
    def __init__(self, inbox: Path, helper: Path, deliver: list[str], copy: dict, tailnet: bool):
        self.inbox = inbox
        self.helper = helper
        self.deliver = deliver
        self.copy = copy
        self.tailnet = tailnet
        self.lock = threading.Condition()
        self.requests: dict[str, dict] = {}
        self.queue: list[str] = []
        self.denials: dict[str, int] = {}
        self.cooldown_until: dict[str, float] = {}
        self.last_dialog = 0.0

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
        if not 0 < len(request) <= REQUEST_MAX or CONTROL.search(request):
            return 400, {"error": f"request: 1..{REQUEST_MAX} characters, no control characters"}
        if len(agent) > AGENT_MAX or re.search(r"[\x00-\x1f\x7f]", agent):
            return 400, {"error": f"agent: at most {AGENT_MAX} characters on one line"}
        if len(details.encode()) > DETAILS_MAX:
            return 400, {"error": f"details: at most {DETAILS_MAX} bytes"}
        sender = label or ip
        with self.lock:
            wait = self.cooldown_until.get(sender, 0) - time.time()
            if wait > 0:
                return 429, {"error": f"{DENIALS_MAX} denials in a row: cooling down", "retry_after": int(wait) + 1}
            if any(item["sender"] == sender and item["state"] in ("queued", "asking") for item in self.requests.values()):
                return 429, {"error": "this sender already has a request waiting", "retry_after": DIALOG_GAP}
            if len(self.queue) >= QUEUE_MAX:
                return 429, {"error": "queue full", "retry_after": DIALOG_GAP}
            id = f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
            self.requests[id] = {
                "id": id,
                "ip": ip,
                "label": label,
                "sender": sender,
                "agent": agent,
                "request": request,
                "details": details,
                "reply_to": reply_to,
                "state": "queued",
                "host": None,
                "messages": 0,
                "last_activity": 0.0,
                "received_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            }
            self.queue.append(id)
            self.lock.notify()
        log(f"queued {id} from {sender}")
        return 202, {"id": id, "poll": f"/requests/{id}"}

    def status(self, sender: str, id: str) -> tuple[int, dict]:
        with self.lock:
            item = self.requests.get(id)
            if not item or item["sender"] != sender:
                return 404, {"error": "no such request from this sender"}
            return 200, {"id": id, "state": item["state"], "open": self.is_open(item)}

    def is_open(self, item: dict) -> bool:
        return (
            item["state"] == "approved"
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
            if not item or item["sender"] != sender:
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
        (folder / "messages").mkdir(exist_ok=True)
        (folder / "messages" / f"{number:03d}-agent.txt").write_text(text + "\n")
        git(self.inbox, "add", id)
        git(self.inbox, "commit", "-q", "-m", f"message {number}: {id} from {item['host']}")
        turn = self.copy["message"].format(host=item["host"], id=id, message=text)
        try:
            subprocess.run([*self.deliver, str(folder), turn], check=True, capture_output=True, timeout=120,
                           env={**os.environ, "AGENT_INBOX_EVENT": "message"})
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
                item["state"] = "failed"
                log(f"failed {item['id']}: {error!r}")
            if item["state"] != "approved":
                self.notify(item)

    def handle(self, item: dict):
        host = item["label"] or (whois(item["ip"]) if self.tailnet else item["ip"])
        item["host"] = host
        item["state"] = self.ask(item, host)
        self.count(item)
        folder = self.record(item, host)
        log(f"{item['state']} {item['id']} from {host}")
        if item["state"] == "approved":
            item["last_activity"] = time.time()
            self.dispatch(folder)

    def ask(self, item: dict, host: str) -> str:
        copy = self.copy
        title = copy["title"] if item["agent"] else copy["title_without_agent"]
        prompt = {
            "title": title.format(agent=item["agent"], host=host),
            "request": item["request"],
            # macOS shows this as "<program> is trying to <reason>".
            "reason": copy["reason"].format(host=host),
            "hint": copy["hint"],
            "deny": copy["deny"],
            "timeout_seconds": DIALOG_TIMEOUT,
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as file:
            json.dump(prompt, file)
        try:
            code = subprocess.run([str(self.helper), file.name], timeout=DIALOG_TIMEOUT + 120).returncode
        except subprocess.TimeoutExpired:
            code = 2
        finally:
            Path(file.name).unlink(missing_ok=True)
            self.last_dialog = time.time()
        return {0: "approved", 2: "expired"}.get(code, "denied")

    # The agent hears about a denial, an expiry or a failure from the inbox itself, in fixed text;
    # an approval it hears about from the session that takes the request up.
    def notify(self, item: dict):
        if not item["reply_to"]:
            return
        message = self.copy[f"{item['state']}_message"].format(id=item["id"])
        def send():
            try:
                subprocess.run(["hc", "send", item["reply_to"], message], check=True, capture_output=True, timeout=120)
            except Exception as error:
                log(f"could not tell {item['reply_to']} about {item['id']}: {error!r}")
        threading.Thread(target=send, daemon=True).start()

    def count(self, item: dict):
        sender = item["sender"]
        with self.lock:
            if item["state"] == "approved":
                self.denials[sender] = 0
            elif item["state"] == "denied":
                self.denials[sender] = self.denials.get(sender, 0) + 1
                if self.denials[sender] >= DENIALS_MAX:
                    self.denials[sender] = 0
                    self.cooldown_until[sender] = time.time() + COOLDOWN
                    log(f"{sender}: {DENIALS_MAX} denials in a row, cooling down {COOLDOWN} s")

    def record(self, item: dict, host: str) -> Path:
        folder = self.inbox / item["id"]
        folder.mkdir()
        name = "approved-request.txt" if item["state"] == "approved" else "request.txt"
        (folder / name).write_text(item["request"] + "\n")
        if item["details"]:
            (folder / "agent-details.txt").write_text(item["details"])
        approval = {
            "id": item["id"],
            "state": item["state"],
            "from": {"address": item["ip"], "node": host, "agent": item["agent"] or None, "reply_to": item["reply_to"] or None},
            "received_at": item["received_at"],
            "decided_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }
        (folder / "approval.json").write_text(json.dumps(approval, indent=2, ensure_ascii=False) + "\n")
        git(self.inbox, "add", item["id"])
        git(self.inbox, "commit", "-q", "-m", f"{item['state']}: {item['id']} from {host}")
        return folder

    def dispatch(self, folder: Path):
        message = self.copy["handoff"].format(folder=folder)
        subprocess.run([*self.deliver, str(folder), message], check=True, capture_output=True, timeout=120)


def git(repo: Path, *args: str):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def whois(ip: str) -> str:
    try:
        data = json.loads(subprocess.run(["tailscale", "whois", "--json", ip], capture_output=True, text=True, timeout=10).stdout)
        node = data["Node"].get("ComputedName") or data["Node"]["Name"].split(".")[0]
        user = data.get("UserProfile", {}).get("LoginName", "")
        return f"{node} ({user})" if user and "tagged" not in user else node
    except Exception:
        return ip


def tailnet_address() -> str:
    while True:
        out = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.split()[0]
        time.sleep(10)


def build_helper(source: Path, cache: Path) -> Path:
    # The Touch ID prompt names the program, so the binary is called agent-inbox.
    digest = hashlib.sha256(source.read_bytes()).hexdigest()[:12]
    helper = cache / digest / "agent-inbox"
    if not helper.exists():
        helper.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["swiftc", "-O", "-o", str(helper), str(source)], check=True)
    return helper


def prepare_inbox(inbox: Path, icon: Path):
    inbox.mkdir(exist_ok=True)
    if not (inbox / ".git").exists():
        git(inbox, "init", "-q")
    target = inbox / "icon.svg"
    if not target.exists() or target.read_bytes() != icon.read_bytes():
        target.write_bytes(icon.read_bytes())
        git(inbox, "add", "icon.svg")
        git(inbox, "commit", "-q", "-m", "inbox icon")


def log(message: str):
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}", flush=True)


def serve(gate: Gate, address: str, port: int, label: str | None):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            message = re.fullmatch(r"/requests/([0-9a-f-]+)/messages", self.path)
            if self.path != "/requests" and not message:
                return self.reply(404, {"error": "POST /requests or /requests/<id>/messages"})
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 < length <= BODY_MAX:
                return self.reply(413, {"error": f"body: 1..{BODY_MAX} bytes of JSON"})
            try:
                body = json.loads(self.rfile.read(length))
            except ValueError:
                return self.reply(400, {"error": "body must be JSON"})
            if not isinstance(body, dict):
                return self.reply(400, {"error": "body must be a JSON object"})
            if message:
                return self.reply(*gate.message(label or self.client_address[0], message[1], body))
            self.reply(*gate.submit(self.client_address[0], label, body))

        def do_GET(self):
            match = re.fullmatch(r"/requests/([0-9a-f-]+)", self.path)
            if not match:
                return self.reply(404, {"error": "GET /requests/<id>"})
            self.reply(*gate.status(label or self.client_address[0], match[1]))

        def reply(self, status: int, data: dict):
            payload = (json.dumps(data, ensure_ascii=False) + "\n").encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):
            log(f"{self.client_address[0]} {format % args}")

    log(f"listening on http://{address}:{port}/requests" + (f" as {label}" if label else ""))
    http.server.ThreadingHTTPServer((address, port), Handler).serve_forever()


def deliverer(name: str) -> list[str]:
    builtin = HERE / "deliver" / f"{name}.py"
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
    parser.add_argument("--deliver", default="hc", metavar="hc|claude-print|COMMAND",
                        help="who takes an approved request up; COMMAND gets <folder> <message>")
    parser.add_argument("--model", help="model for the agent session, passed to the deliverer as AGENT_INBOX_MODEL")
    parser.add_argument("--language", default="en", help="the dialog's and hand-off's language, from copy.json")
    parser.add_argument("--icon", type=Path, default=HERE / "icon.svg")
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "agent-inbox")
    parser.add_argument("--no-tailnet", action="store_true", help="listen only on --listen addresses")
    parser.add_argument("--address", help="tailnet address to listen on (default: this Mac's tailnet IPv4)")
    parser.add_argument("--listen", action="append", default=[], metavar="ADDRESS:PORT=LABEL",
                        help="also listen here, taking every request as from LABEL (repeatable)")
    args = parser.parse_args()
    if args.no_tailnet and not args.listen:
        parser.error("--no-tailnet needs at least one --listen")

    if args.model:
        os.environ["AGENT_INBOX_MODEL"] = args.model
    copy = json.loads((HERE / "copy.json").read_text())[args.language]
    prepare_inbox(args.inbox, args.icon)
    helper = build_helper(HERE / "approve.swift", args.cache)
    gate = Gate(args.inbox, helper, deliverer(args.deliver), copy, tailnet=not args.no_tailnet)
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
