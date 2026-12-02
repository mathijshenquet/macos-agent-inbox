"""Hands an approved request to a Claude Code session in an hc (herdr-core) terminal.

Usage: hc.py <folder> <message>

The session is the live local terminal labelled agent-inbox=session. Without one, it starts
`claude --dangerously-skip-permissions <message>` in a new terminal in the inbox folder: you
approved the request with Touch ID, so the session runs without permission prompts. hc's server
runs on its own, so this keeps working with no terminal app open.

When herdr-app has a space named like the inbox folder, the new terminal joins that space.
With AGENT_INBOX_EVENT=message it only sends to the live session (a message from the sender of
an open request); it never starts one for a message. AGENT_INBOX_CLAUDE overrides the claude command; AGENT_INBOX_MODEL, when set, is its --model.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

LABEL = "agent-inbox=session"


def hc(*args: str) -> str:
    return subprocess.run(["hc", *args], check=True, capture_output=True, text=True).stdout


def herdr_space(name: str) -> str | None:
    try:
        out = subprocess.run(["herdr-app", "ls"], capture_output=True, text=True, timeout=10)
        spaces = json.loads(out.stdout)["spaces"]
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        return None
    return next((space["id"] for space in spaces if space["machine"] is None and space["name"] == name), None)


def main():
    folder, message = Path(sys.argv[1]), sys.argv[2]
    inbox = folder.parent
    terminals = json.loads(hc("ls", "--json", "--label", LABEL))["terminals"]
    session = next((t["address"] for t in terminals if "/" not in t["address"] and t.get("agent") == "claude-code"), None)
    if session:
        hc("send", session, message)
        return
    if os.environ.get("AGENT_INBOX_EVENT") == "message":
        sys.exit("no live agent-inbox session for this message")
    labels = ["--label", LABEL]
    space = herdr_space(inbox.name)
    if space:
        labels += ["--label", f"herdr.space={space}"]
    claude = os.environ.get("AGENT_INBOX_CLAUDE", "claude")
    model = os.environ.get("AGENT_INBOX_MODEL")
    flags = ["--model", model] if model else []
    hc("run", "--bg", "--json", "--no-parent", "--outlive-parent", "--cwd", str(inbox), *labels,
       claude, *flags, "--dangerously-skip-permissions", message)


if __name__ == "__main__":
    main()
