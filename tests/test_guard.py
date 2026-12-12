"""Guard middleware: IP allowlist, path, auth and body limits, at the ASGI level."""

import asyncio
import os
import sys
import unittest
from pathlib import Path

# Set before import: server.py reads these at import time, and the environment
# takes precedence over any config.env.
os.environ["TMR_ALLOWED_IPS"] = "192.0.2.4"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server  # noqa: E402

TOKEN = b"t" * 43
ALLOWED = ("192.0.2.4", 50000)


def call(headers=(), path="/mcp", client=ALLOWED, chunks=(b"{}",), scope_type="http"):
    """Run one request through Guard; return (status or None, body the app saw)."""
    seen = {}

    async def app(scope, receive, send):
        if scope["type"] != "http":
            seen["scope_type"] = scope["type"]
            return
        msg = await receive()
        seen["body"] = msg["body"]
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    msgs = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1}
            for i, c in enumerate(chunks)]
    sent = []

    async def receive():
        return msgs.pop(0)

    async def send(message):
        sent.append(message)

    scope = {"type": scope_type, "path": path, "client": client, "headers": list(headers)}
    asyncio.run(server.Guard(app, TOKEN)(scope, receive, send))
    status = sent[0]["status"] if sent else None
    return status, seen


def bearer(token=TOKEN):
    return (b"authorization", b"Bearer " + token)


class GuardTest(unittest.TestCase):
    def test_unlisted_ip_is_rejected_before_auth(self):
        self.assertEqual(call([bearer()], client=("198.51.100.7", 1))[0], 403)

    def test_missing_client_is_rejected(self):
        self.assertEqual(call([bearer()], client=None)[0], 403)

    def test_other_paths_are_not_served(self):
        self.assertEqual(call([bearer()], path="/")[0], 404)
        self.assertEqual(call([bearer()], path="/mcp/")[0], 404)

    def test_missing_or_wrong_token_is_rejected(self):
        self.assertEqual(call()[0], 401)
        self.assertEqual(call([bearer(b"x" * 43)])[0], 401)
        self.assertEqual(call([(b"authorization", TOKEN)])[0], 401)  # no "Bearer "
        self.assertEqual(call([(b"x-api-key", b"Bearer " + TOKEN)])[0], 401)

    def test_bearer_token_passes_body_through(self):
        status, seen = call([bearer()], chunks=(b'{"a":', b"1}"))
        self.assertEqual(status, 200)
        self.assertEqual(seen["body"], b'{"a":1}')

    def test_x_api_key_is_accepted(self):
        self.assertEqual(call([(b"x-api-key", TOKEN)])[0], 200)

    def test_declared_oversize_body_is_rejected(self):
        length = str(server.MAX_BODY + 1).encode()
        self.assertEqual(call([bearer(), (b"content-length", length)])[0], 413)

    def test_bad_content_length_is_rejected(self):
        self.assertEqual(call([bearer(), (b"content-length", b"abc")])[0], 400)

    def test_streamed_oversize_body_is_rejected(self):
        chunk = b"x" * (server.MAX_BODY // 2 + 1)
        self.assertEqual(call([bearer()], chunks=(chunk, chunk))[0], 413)

    def test_lifespan_is_passed_through_and_websockets_dropped(self):
        self.assertEqual(call(scope_type="lifespan")[1].get("scope_type"), "lifespan")
        self.assertEqual(call(scope_type="websocket"), (None, {}))


if __name__ == "__main__":
    unittest.main()
