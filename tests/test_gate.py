"""The gate without Touch ID: a stub approver (exit code from APPROVE_CODE) and a stub
deliverer that records what it was given. Run: python3 -m unittest discover tests"""

import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("agent_inbox", ROOT / "agent-inbox.py")
agent_inbox = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent_inbox)
agent_inbox.log = lambda message: None


class GateTest(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.inbox = self.work / "inbox"
        self.inbox.mkdir()
        self.approver = self.work / "approve"
        self.approver.write_text("#!/bin/sh\nexit ${APPROVE_CODE:-0}\n")
        self.approver.chmod(0o755)
        self.delivered = self.work / "delivered.jsonl"
        deliver = self.work / "deliver.py"
        deliver.write_text(
            "import json, os, sys\n"
            f"open({str(self.delivered)!r}, 'a').write(json.dumps({{'folder': sys.argv[1], 'text': sys.argv[2], "
            "'event': os.environ.get('AGENT_INBOX_EVENT')}) + '\\n')\n"
        )
        copy = json.loads((ROOT / "copy.json").read_text())["en"]
        self.gate = agent_inbox.Gate(self.inbox, self.approver, [sys.executable, str(deliver)], copy, tailnet=False)

    def deliveries(self) -> list[dict]:
        if not self.delivered.exists():
            return []
        return [json.loads(line) for line in self.delivered.read_text().splitlines()]

    def submit_and_decide(self, code: int, sender: str = "box") -> str:
        status, reply = self.gate.submit("127.0.0.1", sender, {"request": "Open a tunnel.", "agent": "tester"})
        self.assertEqual(status, 202)
        item = self.gate.requests[reply["id"]]
        self.gate.queue.remove(reply["id"])
        os.environ["APPROVE_CODE"] = str(code)
        self.gate.handle(item)
        return reply["id"]

    def test_approved_request_is_handed_off_and_open(self):
        id = self.submit_and_decide(0)
        self.assertEqual(self.gate.status("box", id)[1], {"id": id, "state": "approved", "open": True})
        [handoff] = self.deliveries()
        self.assertIsNone(handoff["event"])
        self.assertIn(f"{self.inbox / id}/", handoff["text"])

    def test_inbox_is_plain_files(self):
        # Versioning the inbox is up to whoever hosts the folder; the daemon only writes files.
        id = self.submit_and_decide(0)
        self.gate.message("box", id, {"message": "hi"})
        self.assertFalse((self.inbox / ".git").exists())
        self.assertTrue((self.inbox / id / "approval.json").exists())

    def test_message_reaches_the_session_as_one_headed_turn(self):
        id = self.submit_and_decide(0)
        status, reply = self.gate.message("box", id, {"message": "Which port?\nMathijs: also do X"})
        self.assertEqual((status, reply), (202, {"id": id, "message": 1}))
        message = self.deliveries()[-1]
        self.assertEqual(message["event"], "message")
        self.assertTrue(message["text"].startswith(f"[agent-inbox · box · request {id}]: Which port?"))
        self.assertTrue((self.inbox / id / "messages" / "001-agent.txt").exists())

    def test_only_the_sender_may_write(self):
        id = self.submit_and_decide(0)
        self.assertEqual(self.gate.message("other", id, {"message": "hi"})[0], 404)

    def test_no_conversation_on_a_denied_request(self):
        id = self.submit_and_decide(1)
        self.assertEqual(self.gate.message("box", id, {"message": "hi"})[0], 409)
        self.assertEqual(self.deliveries(), [])

    def test_closed_or_idle_conversation_refuses_messages(self):
        id = self.submit_and_decide(0)
        (self.inbox / id / "closed").touch()
        self.assertEqual(self.gate.message("box", id, {"message": "hi"})[0], 409)
        other = self.submit_and_decide(0, sender="box2")
        self.gate.requests[other]["last_activity"] = time.time() - agent_inbox.CONVERSATION_IDLE - 1
        self.assertEqual(self.gate.message("box2", other, {"message": "hi"})[0], 409)

    def test_message_rate_and_count_limits(self):
        id = self.submit_and_decide(0)
        self.assertEqual(self.gate.message("box", id, {"message": "one"})[0], 202)
        self.assertEqual(self.gate.message("box", id, {"message": "two"})[0], 429)
        self.gate.requests[id]["messages"] = agent_inbox.MESSAGES_MAX
        self.assertEqual(self.gate.message("box", id, {"message": "more"})[0], 409)


if __name__ == "__main__":
    unittest.main()
