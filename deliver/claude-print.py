"""Hands an approved request to a headless Claude Code run, for a Mac without a terminal manager.

Usage: claude-print.py <folder> <message>

Runs `claude -p --dangerously-skip-permissions <message>` in the inbox folder, in the
background, and writes what it prints to <folder>/session.txt. AGENT_INBOX_CLAUDE overrides the
claude command; AGENT_INBOX_MODEL, when set, is its --model.
"""

import os
import subprocess
import sys
from pathlib import Path


def main():
    folder, message = Path(sys.argv[1]), sys.argv[2]
    if os.environ.get("AGENT_INBOX_EVENT") == "message":
        sys.exit("claude-print takes no messages: a headless run has no conversation to add them to")
    claude = os.environ.get("AGENT_INBOX_CLAUDE", "claude")
    model = os.environ.get("AGENT_INBOX_MODEL")
    flags = ["--model", model] if model else []
    with open(folder / "session.txt", "wb") as output:
        subprocess.Popen(
            [claude, "-p", *flags, "--dangerously-skip-permissions", message],
            cwd=folder.parent,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )


if __name__ == "__main__":
    main()
