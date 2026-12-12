"""End-to-end check of the running server over the LAN. Stdlib only.

Passes only if: no token -> 401, token -> initialize OK, the exact tool
allowlist is served, and a real read (get_today) succeeds, which proves the
Things DB is reachable (TCC/FDA still granted). The token is read from its
file, never passed on argv where `ps` could see it.
"""

import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from server import ALLOWED_TOOLS, BIND_HOST, BIND_PORT, TOKEN_FILE  # noqa: E402

URL = f"http://{BIND_HOST}:{BIND_PORT}/mcp"
HDRS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def post(payload, token=None):
    h = dict(HDRS)
    if token:
        h["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(URL, json.dumps(payload).encode(), h)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, None


def check() -> str | None:
    token = TOKEN_FILE.read_text().strip()
    status, _ = post({})
    if status != 401:
        return f"no-token request gave {status}, expected 401"
    status, body = post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "healthcheck", "version": "1"}}}, token)
    if status != 200 or "result" not in (body or {}):
        return f"initialize failed ({status})"
    _, body = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, token)
    tools = {t["name"] for t in body["result"]["tools"]}
    if tools != ALLOWED_TOOLS:
        return f"tool set differs: {sorted(tools ^ ALLOWED_TOOLS)}"
    _, body = post({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "get_today", "arguments": {}}}, token)
    if body["result"].get("isError"):
        return "get_today failed (Things DB unreadable? check Full Disk Access)"
    return None


def main() -> int:
    deadline = time.time() + 30  # server may still be starting after a restart
    while True:
        try:
            err = check()
        except Exception as e:  # noqa: BLE001 - connection refused while starting, etc.
            err = f"{type(e).__name__}: {e}"
        if err is None:
            print(f"healthy: {URL}")
            return 0
        if time.time() > deadline:
            print(f"UNHEALTHY: {err}")
            return 1
        time.sleep(2)


if __name__ == "__main__":
    sys.exit(main())
