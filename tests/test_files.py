"""Tests for /files: an agent asks the owner to sign or edit a file and gets it back.

Run: python3 -m unittest discover tests
"""

import base64
import hashlib
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("agent_inbox", ROOT / "agent-inbox.py")
agent_inbox = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent_inbox)
agent_inbox.log = lambda message: None

PDF = b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"
SIGNED = PDF + b"% signed by the owner\n"


def make_helper(work: Path, log: Path) -> Path:
    """The dialog exits APPROVE_CODE. The panel appends PANEL_EDIT to the file, then exits
    PANEL_CODE, or with PANEL_HOLD waits until it is terminated."""
    stub = work / "approve-stub"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys, time\n"
        f"LOG = {str(log)!r}\n"
        "if sys.argv[1] == 'panel':\n"
        "    panel = json.loads(open(sys.argv[2]).read())\n"
        "    open(LOG, 'a').write(json.dumps({'panel': panel}) + '\\n')\n"
        "    if os.environ.get('PANEL_EDIT'):\n"
        "        open(panel['file'], 'ab').write(os.environ['PANEL_EDIT'].encode())\n"
        "    if os.environ.get('PANEL_HOLD'):\n"
        "        time.sleep(60)\n"
        "    sys.exit(int(os.environ.get('PANEL_CODE', '0')))\n"
        "prompt = json.loads(open(sys.argv[1]).read())\n"
        "open(LOG, 'a').write(json.dumps({'prompt': prompt}) + '\\n')\n"
        "sys.exit(int(os.environ.get('APPROVE_CODE', '0')))\n"
    )
    stub.chmod(0o755)
    return stub


def make_opener(work: Path, log: Path) -> Path:
    opener = work / "open-stub"
    opener.write_text(f"#!/bin/sh\necho \"$@\" >> {log}\n")
    opener.chmod(0o755)
    return opener


def token_of(reply: dict) -> str:
    return urllib.parse.parse_qs(urllib.parse.urlsplit(reply["poll"]).query)["token"][0]


def body(name: str = "letter.pdf", data: bytes = PDF, reason: str = "Please sign loan letter 1.", **extra) -> dict:
    return {"name": name, "content": base64.b64encode(data).decode(), "reason": reason, **extra}


class FilesGateTest(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.inbox = self.work / "inbox"
        self.inbox.mkdir()
        self.log = self.work / "helper.jsonl"
        self.opened = self.work / "opened.txt"
        self.copy = json.loads((ROOT / "copy.json").read_text())["en"]
        self.gate = agent_inbox.Gate(
            self.inbox,
            make_helper(self.work, self.log),
            ["/bin/true"],
            self.copy,
            tailnet=False,
            files=True,
            opener=[str(make_opener(self.work, self.opened))],
        )

    def tearDown(self):
        for key in ("APPROVE_CODE", "PANEL_CODE", "PANEL_EDIT", "PANEL_HOLD"):
            os.environ.pop(key, None)

    def submit(self, **kwargs) -> tuple[str, str]:
        status, reply = self.gate.submit_file("127.0.0.1", "box", body(**kwargs))
        self.assertEqual(status, 202, reply)
        return reply["id"], token_of(reply)

    def decide(self, id: str, code: int = 0):
        self.gate.queue.remove(id)
        os.environ["APPROVE_CODE"] = str(code)
        self.gate.handle(self.gate.requests[id])

    def settle(self, id: str, states=("returned", "cancelled", "withdrawn", "failed", "timed_out")) -> str:
        for _ in range(200):
            state = self.gate.requests[id]["state"]
            if state in states:
                return state
            time.sleep(0.02)
        self.fail(f"{id} stuck in {self.gate.requests[id]['state']}")

    def panel_up(self, id: str, up: bool = True):
        for _ in range(200):
            if bool(self.gate.requests[id].get("panel")) == up:
                return
            time.sleep(0.02)
        self.fail(f"panel of {id} never {'came up' if up else 'went away'}")

    def entries(self, key: str) -> list[dict]:
        if not self.log.exists():
            return []
        return [e[key] for e in map(json.loads, self.log.read_text().splitlines()) if key in e]

    def test_disabled_by_default(self):
        gate = agent_inbox.Gate(self.inbox, self.log, ["/bin/true"], self.copy, tailnet=False)
        self.assertEqual(gate.submit_file("127.0.0.1", "box", body())[0], 404)
        self.assertEqual(gate.file_status("box", "x", "t")[0], 404)
        self.assertEqual(gate.withdraw_file("box", "x", "t")[0], 404)

    def test_validation(self):
        bad = [
            body(name="../letter.pdf"),
            body(name="letter.exe"),
            body(name=".pdf"),
            body(name="a/b.pdf"),
            body(data=b"MZ not a pdf"),
            body(name="notes.md", data=b"text\0with a nul"),
            body(name="notes.txt", data=b"\xff\xfe"),
            body(reason=""),
            body(reason="bidi \u202e"),
            {**body(), "content": "not base64!"},
            {**body(), "content": ""},
        ]
        for payload in bad:
            status, _ = self.gate.submit_file("127.0.0.1", "box", payload)
            self.assertIn(status, (400, 413), payload["name"])
        self.assertEqual(self.gate.submit_file("127.0.0.1", "box", body(name="notes.md", data=b"# hi\n"))[0], 202)

    def test_sign_and_return(self):
        id, token = self.submit(agent="boekhouder")
        os.environ["PANEL_EDIT"] = "% signed by the owner\n"
        self.decide(id, 0)
        self.assertEqual(self.settle(id), "returned")

        # The dialog asks with a button, not Touch ID, and names the file.
        [prompt] = self.entries("prompt")
        self.assertEqual(prompt["confirm"], "Open")
        self.assertEqual((prompt["file"], prompt["request"]), ("letter.pdf", "Please sign loan letter 1."))

        folder = self.inbox / id
        working = folder / "letter.pdf"
        self.assertEqual((folder / "original-letter.pdf").read_bytes(), PDF)
        self.assertEqual(working.read_bytes(), SIGNED)
        self.assertEqual(self.opened.read_text().split(), [str(working)])
        [panel] = self.entries("panel")
        self.assertEqual(panel["file"], str(working))
        self.assertEqual(panel["original_sha256"], hashlib.sha256(PDF).hexdigest())
        self.assertEqual(panel["title"], "Back to boekhouder")

        status, reply = self.gate.file_status("box", id, token)
        self.assertEqual(status, 200)
        self.assertEqual(reply["sha256"], hashlib.sha256(SIGNED).hexdigest())
        self.assertEqual(reply["content"], f"/files/{id}/content?token={token}")
        self.assertEqual(self.gate.file_content("box", id, token), (200, SIGNED))

        approval = json.loads((folder / "approval.json").read_text())
        self.assertEqual(approval["state"], "returned")
        self.assertEqual(approval["kind"], "file")
        self.assertEqual(approval["returned_sha256"], reply["sha256"])
        self.assertNotIn(token, (folder / "approval.json").read_text())
        self.assertIsNone(self.gate.requests[id]["content"])

        # The returned copy is read-only; changed anyway, it is no longer served.
        self.assertFalse(os.access(working, os.W_OK))
        working.chmod(0o644)
        working.write_bytes(PDF)
        self.assertEqual(self.gate.file_content("box", id, token)[0], 409)

    def test_cancel_sends_nothing(self):
        id, token = self.submit()
        os.environ["PANEL_CODE"] = "1"
        self.decide(id, 0)
        self.assertEqual(self.settle(id), "cancelled")
        self.assertEqual(self.gate.file_status("box", id, token)[1], {"id": id, "state": "cancelled", "name": "letter.pdf"})
        self.assertEqual(self.gate.file_content("box", id, token)[0], 409)

    def test_denied_writes_no_file(self):
        id, token = self.submit()
        self.decide(id, 1)
        self.assertEqual(self.gate.file_status("box", id, token)[1]["state"], "denied")
        self.assertEqual(sorted(p.name for p in (self.inbox / id).iterdir()), ["approval.json"])
        self.assertIsNone(self.gate.requests[id]["content"])
        self.assertFalse(self.opened.exists())
        self.assertEqual(self.entries("panel"), [])

    def test_only_the_sender_with_its_token(self):
        id, token = self.submit()
        self.assertEqual(self.gate.file_status("box", id, None)[0], 404)
        self.assertEqual(self.gate.file_status("box", id, "0" * 32)[0], 404)
        self.assertEqual(self.gate.file_status("other", id, token)[0], 404)
        self.assertEqual(self.gate.withdraw_file("other", id, token)[0], 404)
        self.assertEqual(self.gate.status("box", id)[0], 404)
        self.assertEqual(self.gate.secret_status("box", id, token)[0], 404)

    def test_withdraw_queued_and_open(self):
        id, token = self.submit()
        self.assertEqual(self.gate.withdraw_file("box", id, token), (200, {"id": id, "state": "withdrawn"}))
        self.assertNotIn(id, self.gate.queue)
        self.assertEqual(self.gate.withdraw_file("box", id, token)[0], 409)

        id, token = self.submit()
        os.environ["PANEL_HOLD"] = "1"
        self.decide(id, 0)
        self.panel_up(id)
        self.assertEqual(self.gate.withdraw_file("box", id, token)[0], 200)
        self.assertEqual(self.settle(id), "withdrawn")
        approval = self.inbox / id / "approval.json"
        for _ in range(200):
            if json.loads(approval.read_text())["state"] == "withdrawn":
                break
            time.sleep(0.02)
        self.assertEqual(json.loads(approval.read_text())["state"], "withdrawn")

    def test_at_most_three_files_wait(self):
        senders = ["a", "b", "c"]
        for sender in senders:
            self.assertEqual(self.gate.submit_file("127.0.0.1", sender, body())[0], 202)
        self.assertEqual(self.gate.submit_file("127.0.0.1", "d", body())[0], 429)

    def test_open_file_is_not_pruned(self):
        id, _ = self.submit()
        os.environ["PANEL_HOLD"] = "1"
        self.decide(id, 0)
        self.panel_up(id)
        self.gate.requests[id]["decided_ts"] = time.time() - agent_inbox.REQUEST_RETENTION - 1
        with self.gate.lock:
            self.gate._prune_old_requests_locked()
        self.assertIn(id, self.gate.requests)
        self.gate.requests[id]["panel"].terminate()

    def test_notices_name_the_file(self):
        sent = []
        self.gate.notify = lambda item: sent.append(item["state"])  # watch_file calls notify itself
        id, _ = self.submit(reply_to="buildbox/t7")
        os.environ["PANEL_CODE"] = "1"
        self.decide(id, 0)
        self.settle(id)
        self.assertEqual(sent, ["cancelled"])
        message = self.copy["file_cancelled_message"].format(id=id, name="letter.pdf")
        self.assertIn("letter.pdf", message)


class FilesHttpAndCliTest(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.inbox = self.work / "inbox"
        self.inbox.mkdir()
        copy = json.loads((ROOT / "copy.json").read_text())["en"]
        self.gate = agent_inbox.Gate(
            self.inbox,
            make_helper(self.work, self.work / "helper.jsonl"),
            ["/bin/true"],
            copy,
            tailnet=False,
            files=True,
            opener=[str(make_opener(self.work, self.work / "opened.txt"))],
        )
        self._gap = agent_inbox.DIALOG_GAP
        agent_inbox.DIALOG_GAP = 0
        os.environ["APPROVE_CODE"] = "0"
        os.environ["PANEL_EDIT"] = "% signed by the owner\n"
        threading.Thread(target=self.gate.run, daemon=True).start()
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        threading.Thread(target=agent_inbox.serve, args=(self.gate, "127.0.0.1", port, "test-host"), daemon=True).start()
        self.url = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)

    def tearDown(self):
        agent_inbox.DIALOG_GAP = self._gap
        for key in ("APPROVE_CODE", "PANEL_EDIT"):
            os.environ.pop(key, None)

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-I", str(ROOT / "agent-inbox-sign.py"), *args, "--url", self.url],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_cli_request_returns_the_signed_file(self):
        source = self.work / "letter.pdf"
        source.write_bytes(PDF)
        res = self.run_cli("request", str(source), "--reason", "Please sign loan letter 1.", "--agent", "cli-test")
        self.assertEqual(res.returncode, 0, res.stderr)
        out = self.work / "letter.signed.pdf"
        self.assertEqual(out.read_bytes(), SIGNED)
        self.assertEqual(json.loads(res.stdout)["sha256"], hashlib.sha256(SIGNED).hexdigest())
        umask = os.umask(0)
        os.umask(umask)
        self.assertEqual(out.stat().st_mode & 0o777, 0o666 & ~umask)

        # An existing --out is kept unless --force.
        res = self.run_cli("request", str(source), "--reason", "again")
        self.assertEqual(res.returncode, 1)
        self.assertIn("exists", res.stderr)

    def test_cli_detach_then_wait(self):
        source = self.work / "notes.md"
        source.write_text("# Notes\n")
        out = self.work / "notes-edited.md"
        res = self.run_cli("request", str(source), "--reason", "Edit my notes.", "--out", str(out), "--detach")
        self.assertEqual(res.returncode, 0, res.stderr)
        detached = json.loads(res.stdout)
        self.assertFalse(out.exists())
        res = self.run_cli("wait", detached["poll"], "--out", str(out))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(out.read_text(), "# Notes\n% signed by the owner\n")

    def test_http_file_endpoints(self):
        data = json.dumps(body()).encode()
        req = urllib.request.Request(f"{self.url}/files", data=data, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
            reply = json.loads(resp.read())
        for _ in range(200):
            with urllib.request.urlopen(f"{self.url}{reply['poll']}") as resp:
                status = json.loads(resp.read())
            if status["state"] == "returned":
                break
            time.sleep(0.02)
        with urllib.request.urlopen(f"{self.url}{status['content']}") as resp:
            self.assertEqual(resp.headers.get("Content-Type"), "application/octet-stream")
            self.assertEqual(resp.read(), SIGNED)
        # A body over the /requests limit is fine for /files, not for /requests.
        big = json.dumps(body(data=PDF + b"0" * 100_000)).encode()
        req = urllib.request.Request(f"{self.url}/requests", data=big, headers={"Content-Type": "application/json"}, method="POST")
        with self.assertRaises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req)
        self.assertEqual(err.exception.code, 413)


if __name__ == "__main__":
    unittest.main()
