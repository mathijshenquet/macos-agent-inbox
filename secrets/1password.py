"""1Password CLI (`op`) secret backend for agent-inbox.

Usage:
  1password.py list
  1password.py get <name>

Reads AGENT_INBOX_SECRET_SERVICE as the 1Password vault name (default: "agent-inbox").
Exit code 44 means the secret does not exist.
"""

import json
import os
import subprocess
import sys

VAULT = os.environ.get("AGENT_INBOX_SECRET_SERVICE") or "agent-inbox"
OP = os.environ.get("AGENT_INBOX_OP", "op")


def op(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([OP, *args], capture_output=True, text=True, timeout=30)


def list_names():
    res = op("item", "list", "--vault", VAULT, "--format", "json")
    if res.returncode != 0:
        sys.exit(res.stderr.strip() or f"op item list failed ({res.returncode})")
    items = json.loads(res.stdout or "[]")
    names = sorted({item["title"] for item in items if isinstance(item.get("title"), str) and item["title"]})
    print(json.dumps(names))


def get_secret(name: str):
    res = op("item", "get", name, "--vault", VAULT, "--format", "json")
    if res.returncode != 0:
        err = (res.stderr or "").lower()
        if "isn't an item" in err or "not found" in err or "could not find" in err:
            sys.exit(44)
        sys.exit(res.stderr.strip() or f"op item get failed ({res.returncode})")
    item = json.loads(res.stdout)
    fields = item.get("fields") or []
    for preferred in ("credential", "password", "value", "secret", "api_key", "token"):
        for field in fields:
            label = (field.get("label") or field.get("id") or "").lower()
            if label == preferred and isinstance(field.get("value"), str) and field["value"]:
                sys.stdout.write(field["value"])
                return
    for field in fields:
        if field.get("type") == "CONCEALED" and isinstance(field.get("value"), str) and field["value"]:
            sys.stdout.write(field["value"])
            return
    sys.exit(44)


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: 1password.py <list|get> [name]")
    action = sys.argv[1]
    if action == "list" and len(sys.argv) == 2:
        list_names()
    elif action == "get" and len(sys.argv) == 3:
        get_secret(sys.argv[2])
    else:
        sys.exit("usage: 1password.py <list|get> [name]")


if __name__ == "__main__":
    main()
