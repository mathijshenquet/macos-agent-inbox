"""Tests for Touch-ID-gated /secrets broker, pluggable backends, list-access allowlist, and CLI.

Run: python3 -m unittest discover tests
"""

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
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("agent_inbox", ROOT / "agent-inbox.py")
agent_inbox = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent_inbox)
agent_inbox.log = lambda message: None


def make_inbox(work: Path) -> Path:
    inbox = work / "inbox"
    inbox.mkdir()
    subprocess.run(["git", "init", "-q", str(inbox)], check=True)
    subprocess.run(["git", "-C", str(inbox), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(inbox), "config", "user.name", "test"], check=True)
    return inbox


def make_keychain_stub(work: Path, store_path: Path, prompt_log: Path) -> Path:
    stub = work / "approve-stub"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"STORE = {str(store_path)!r}\n"
        f"PROMPT_LOG = {str(prompt_log)!r}\n"
        "def load():\n"
        "    return json.loads(open(STORE).read()) if os.path.exists(STORE) else {}\n"
        "if len(sys.argv) >= 2 and sys.argv[1] == 'keychain':\n"
        "    action = sys.argv[2]\n"
        "    if action == 'list':\n"
        "        print(json.dumps(sorted(load().keys())))\n"
        "        sys.exit(0)\n"
        "    sys.exit(64)\n"
        "prompt = json.loads(open(sys.argv[1]).read())\n"
        "open(PROMPT_LOG, 'a').write(json.dumps(prompt) + '\\n')\n"
        "code = int(os.environ.get('APPROVE_CODE', '0'))\n"
        "if code != 0:\n"
        "    sys.exit(code)\n"
        "if prompt.get('keychain_service') and prompt.get('secrets'):\n"
        "    store = load()\n"
        "    found, missing = {}, []\n"
        "    for name in prompt['secrets']:\n"
        "        if name in store:\n"
        "            found[name] = store[name]\n"
        "        else:\n"
        "            missing.append(name)\n"
        "    print(json.dumps({'secrets': found, 'missing': missing}))\n"
        "sys.exit(0)\n"
    )
    stub.chmod(0o755)
    return stub


class SecretsGateTest(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.inbox = make_inbox(self.work)
        self.store_path = self.work / "store.json"
        self.store_path.write_text(
            json.dumps({"wandb-api-key": "wandb-super-secret", "near-ai-api-key": "near-super-secret"})
        )
        self.prompt_log = self.work / "prompts.jsonl"
        self.helper = make_keychain_stub(self.work, self.store_path, self.prompt_log)
        self.deliver = self.work / "deliver.py"
        self.deliver.write_text("#!/bin/sh\nexit 0\n")
        self.deliver.chmod(0o755)
        self.copy = json.loads((ROOT / "copy.json").read_text())["en"]
        self.gate = agent_inbox.Gate(
            self.inbox,
            self.helper,
            [str(self.deliver)],
            self.copy,
            tailnet=False,
            secret_backend="keychain",
            secret_service="agent-inbox-test",
        )

    def tearDown(self):
        os.environ.pop("APPROVE_CODE", None)

    def decide(self, id: str, code: int = 0):
        item = self.gate.requests[id]
        self.gate.queue.remove(id)
        os.environ["APPROVE_CODE"] = str(code)
        self.gate.handle(item)

    def prompts(self) -> list[dict]:
        if not self.prompt_log.exists():
            return []
        return [json.loads(line) for line in self.prompt_log.read_text().splitlines()]

    def test_disabled_by_default(self):
        gate = agent_inbox.Gate(self.inbox, self.helper, [str(self.deliver)], self.copy, tailnet=False)
        self.assertEqual(gate.get_secret_list("127.0.0.1", "box")[0], 404)
        self.assertEqual(gate.submit_secret("127.0.0.1", "box", {"name": "a", "reason": "r"})[0], 404)
        self.assertEqual(gate.submit_secret_list_access("127.0.0.1", "box", {})[0], 404)

    def test_one_shot_claim_and_no_disk_leak(self):
        status, reply = self.gate.submit_secret(
            "127.0.0.1",
            "box",
            {"names": ["wandb-api-key", "near-ai-api-key"], "reason": "run sweep", "agent": "claude"},
        )
        self.assertEqual(status, 202)
        id = reply["id"]
        self.assertEqual(reply["poll"], f"/secrets/{id}")

        self.decide(id, 0)

        # Prompt passed exact secrets + keychain service to the Swift helper.
        [prompt] = self.prompts()
        self.assertEqual(prompt["secrets"], ["wandb-api-key", "near-ai-api-key"])
        self.assertEqual(prompt["keychain_service"], "agent-inbox-test")

        # Namespace isolation: /requests/<id> cannot see secret requests.
        self.assertEqual(self.gate.status("box", id)[0], 404)

        # Another sender cannot claim or wipe the secret.
        self.assertEqual(self.gate.secret_status("other", id)[0], 404)

        # First poll returns the secrets and immediately wipes them.
        st1, body1 = self.gate.secret_status("box", id)
        self.assertEqual(st1, 200)
        self.assertEqual(body1["state"], "approved")
        self.assertEqual(
            body1["secrets"],
            {"wandb-api-key": "wandb-super-secret", "near-ai-api-key": "near-super-secret"},
        )

        # Second poll returns claimed with no secrets.
        st2, body2 = self.gate.secret_status("box", id)
        self.assertEqual((st2, body2), (200, {"id": id, "state": "claimed"}))

        # Audit record exists in ~/inbox, but NEVER contains any secret value!
        approval = (self.inbox / id / "approval.json").read_text()
        self.assertIn("wandb-api-key", approval)
        self.assertNotIn("wandb-super-secret", approval)
        self.assertNotIn("near-super-secret", approval)
        git_log = subprocess.run(["git", "-C", str(self.inbox), "log", "-p"], capture_output=True, text=True, check=True).stdout
        self.assertNotIn("wandb-super-secret", git_log)
        self.assertNotIn("near-super-secret", git_log)

    def test_unclaimed_secret_expires(self):
        _, reply = self.gate.submit_secret("127.0.0.1", "box", {"name": "wandb-api-key", "reason": "test"})
        id = reply["id"]
        self.decide(id, 0)
        self.gate.requests[id]["secret_expires_at"] = time.time() - 1
        st, body = self.gate.secret_status("box", id)
        self.assertEqual((st, body), (200, {"id": id, "state": "expired_unclaimed"}))
        self.assertIsNone(self.gate.requests[id]["secret_values"])

    def test_missing_secret_only_revealed_after_approval(self):
        _, reply = self.gate.submit_secret("127.0.0.1", "box", {"name": "does-not-exist", "reason": "test"})
        id = reply["id"]
        self.decide(id, 1)
        self.assertEqual(self.gate.secret_status("box", id)[1], {"id": id, "state": "denied"})

        _, reply2 = self.gate.submit_secret("127.0.0.1", "box", {"name": "does-not-exist", "reason": "test"})
        id2 = reply2["id"]
        self.decide(id2, 0)
        self.assertEqual(
            self.gate.secret_status("box", id2)[1],
            {"id": id2, "state": "missing", "missing": ["does-not-exist"]},
        )

    def test_validation_rejects_bad_names(self):
        for bad in [
            {"reason": "x"},
            {"name": "a", "names": ["a"], "reason": "x"},
            {"names": [], "reason": "x"},
            {"name": "../etc/passwd", "reason": "x"},
            {"name": "has space", "reason": "x"},
            {"name": "a\nb", "reason": "x"},
            {"name": "wandb-api-key", "reason": ""},
            {"names": [f"s{i}" for i in range(11)], "reason": "x"},
        ]:
            self.assertEqual(self.gate.submit_secret("127.0.0.1", "box", bad)[0], 400, bad)

    def test_list_access_requires_one_time_approval_per_host(self):
        # Initially denied with 403.
        self.assertEqual(self.gate.get_secret_list("127.0.0.1", "box")[0], 403)

        # Denied request does not grant access.
        st, rep = self.gate.submit_secret_list_access("127.0.0.1", "box", {"agent": "claude"})
        self.assertEqual(st, 202)
        self.decide(rep["id"], 1)
        self.assertEqual(self.gate.secret_status("box", rep["id"])[1], {"id": rep["id"], "state": "denied"})
        self.assertEqual(self.gate.get_secret_list("127.0.0.1", "box")[0], 403)

        # Approved request remembers the host in secret-list-allow.json.
        st, rep = self.gate.submit_secret_list_access("127.0.0.1", "box", {"agent": "claude", "reason": "discover keys"})
        self.assertEqual(st, 202)
        self.decide(rep["id"], 0)
        st_poll, body_poll = self.gate.secret_status("box", rep["id"])
        self.assertEqual(st_poll, 200)
        self.assertEqual(body_poll["names"], ["near-ai-api-key", "wandb-api-key"])

        # Subsequent GET /secrets AND POST /secrets/list-access succeed without prompting.
        before = len(self.prompts())
        self.assertEqual(self.gate.get_secret_list("127.0.0.1", "box"), (200, {"names": ["near-ai-api-key", "wandb-api-key"]}))
        self.assertEqual(
            self.gate.submit_secret_list_access("127.0.0.1", "box", {}),
            (200, {"state": "approved", "names": ["near-ai-api-key", "wandb-api-key"]}),
        )
        self.assertEqual(len(self.prompts()), before)

        # Another host is still unauthorized.
        self.assertEqual(self.gate.get_secret_list("127.0.0.1", "other-box")[0], 403)

    def test_external_pluggable_backend(self):
        backend = self.work / "ext-backend.py"
        backend.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "DB = {'alpha': 'val-alpha'}\n"
            "if sys.argv[1] == 'list':\n"
            "    print(json.dumps(list(DB)))\n"
            "elif sys.argv[1] == 'get':\n"
            "    if sys.argv[2] in DB:\n"
            "        sys.stdout.write(DB[sys.argv[2]])\n"
            "    else:\n"
            "        sys.exit(44)\n"
        )
        backend.chmod(0o755)
        gate = agent_inbox.Gate(
            self.inbox,
            self.helper,
            [str(self.deliver)],
            self.copy,
            tailnet=False,
            secret_backend=str(backend),
            secret_service="custom-vault",
        )
        _, rep = gate.submit_secret("127.0.0.1", "box", {"name": "alpha", "reason": "test ext"})
        item = gate.requests[rep["id"]]
        gate.queue.remove(rep["id"])
        os.environ["APPROVE_CODE"] = "0"
        gate.handle(item)

        # Prompt showed secrets list, but did NOT pass keychain_service.
        prompt = self.prompts()[-1]
        self.assertEqual(prompt["secrets"], ["alpha"])
        self.assertNotIn("keychain_service", prompt)
        self.assertEqual(gate.secret_status("box", rep["id"])[1]["secrets"], {"alpha": "val-alpha"})


class SecretsHttpAndCliTest(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.inbox = make_inbox(self.work)
        self.store_path = self.work / "store.json"
        self.store_path.write_text(json.dumps({"wandb-api-key": "tok-123", "other-key": "tok-456"}))
        self.prompt_log = self.work / "prompts.jsonl"
        self.helper = make_keychain_stub(self.work, self.store_path, self.prompt_log)
        self.deliver = self.work / "deliver.py"
        self.deliver.write_text("#!/bin/sh\nexit 0\n")
        self.deliver.chmod(0o755)
        copy = json.loads((ROOT / "copy.json").read_text())["en"]
        self.gate = agent_inbox.Gate(
            self.inbox,
            self.helper,
            [str(self.deliver)],
            copy,
            tailnet=False,
            secret_backend="keychain",
            secret_service="test-svc",
        )
        self._orig_secret_gap = agent_inbox.SECRET_DIALOG_GAP
        agent_inbox.SECRET_DIALOG_GAP = 0

        os.environ["APPROVE_CODE"] = "0"
        threading.Thread(target=self.gate.run, daemon=True).start()

        # Pick an ephemeral free port.
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        sock.close()
        threading.Thread(target=agent_inbox.serve, args=(self.gate, "127.0.0.1", self.port, "test-host"), daemon=True).start()
        self.url = f"http://127.0.0.1:{self.port}"
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)

    def tearDown(self):
        agent_inbox.SECRET_DIALOG_GAP = self._orig_secret_gap
        os.environ.pop("APPROVE_CODE", None)

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(ROOT / "agent-inbox-secret.py"), *args],
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_cli_run_get_list_and_revoke(self):
        # 1. list auto-requests one-time approval and returns names.
        res = self.run_cli("list", "--url", self.url, "--agent", "cli-test")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.splitlines(), ["other-key", "wandb-api-key"])

        # 2. HTTP GET /secrets has Cache-Control: no-store.
        with urllib.request.urlopen(f"{self.url}/secrets") as resp:
            self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
            self.assertEqual(json.loads(resp.read()), {"names": ["other-key", "wandb-api-key"]})

        # 3. get fetches single secret raw value.
        res = self.run_cli("get", "wandb-api-key", "--reason", "check value", "--url", self.url)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "tok-123")

        # 4. run injects multiple secrets in-memory and execs the target command.
        res = self.run_cli(
            "run",
            "--url",
            self.url,
            "--env",
            "W_KEY=wandb-api-key",
            "--env",
            "O_KEY=other-key",
            "--reason",
            "run script",
            "--",
            sys.executable,
            "-c",
            "import os; print(os.environ['W_KEY'] + ':' + os.environ['O_KEY'])",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "tok-123:tok-456")

        # 5. revoke-list revokes host access cleanly.
        res = self.run_cli("revoke-list", "test-host", "--inbox", str(self.inbox))
        self.assertEqual(res.returncode, 0, res.stderr)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"{self.url}/secrets")
        self.assertEqual(ctx.exception.code, 403)


if __name__ == "__main__":
    unittest.main()
