"""Remote Things MCP.

Wraps hald/things-mcp (pinned in .venv) and serves it over Streamable HTTP with:
  - bind to one address only (never 0.0.0.0)
  - client IP allowlist (e.g. the host running the tunnel / reverse proxy)
  - static bearer token, constant-time compare, read from a 0600 file
  - only /mcp served, request bodies capped, risky/UI-only tools removed
  - Things URLs opened without a shell, every subprocess time-limited
"""

import hmac
import logging
import os
import re
import stat
import sys
from pathlib import Path

import uvicorn

CONFIG_FILE = Path(__file__).with_name("config.env")


def _load_config() -> None:
    """Fill TMR_* settings from config.env (KEY=value lines), never overriding the env.

    Deployment details (addresses, allowlist, launchd label) live there, untracked,
    so the repository carries none of them.
    """
    try:
        lines = CONFIG_FILE.read_text().splitlines()
    except FileNotFoundError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key.startswith("TMR_"):
            os.environ.setdefault(key, value)


_load_config()

# Loopback defaults: a missing config.env must never expose the server.
BIND_HOST = os.environ.get("TMR_HOST", "127.0.0.1")
BIND_PORT = int(os.environ.get("TMR_PORT", "8765"))
# Include the server's own address so healthcheck.py can reach it; local processes
# can already read Things directly, so that grants nothing new.
ALLOWED_IPS = frozenset(
    ip.strip()
    for ip in os.environ.get("TMR_ALLOWED_IPS", "127.0.0.1").split(",")
    if ip.strip()
)
TOKEN_FILE = Path(
    os.environ.get("TMR_TOKEN_FILE", Path.home() / ".config/things-mcp-remote/token")
)
MCP_PATH = "/mcp"
MAX_BODY = 256 * 1024  # bytes

# Allowlist: only these tools are exposed. Anything else upstream ships (now or in a
# future version) is removed, and startup fails if one of these goes missing.
ALLOWED_TOOLS = frozenset({
    "get_inbox", "get_today", "get_upcoming", "get_anytime", "get_someday",
    "get_logbook", "get_trash", "get_todos", "get_projects", "get_areas", "get_tags",
    "get_tagged_items", "get_tag_usage", "get_headings", "get_recent",
    "search_todos", "search_advanced",
    "add_todo", "add_project", "update_todo", "update_project",
})
# Reviewed and deliberately not exposed: bulk_update_todos (mass edits),
# add_area/update_area (AppleScript area admin), show_item/search_items (only pop
# UI on the host's screen). A tool in neither set is new upstream and unreviewed:
# hidden all the same, but reported by unreviewed_tools() so it gets a decision.
EXCLUDED_TOOLS = frozenset({
    "bulk_update_todos", "add_area", "update_area", "show_item", "search_items",
})
OSASCRIPT_TIMEOUT = 15  # seconds; a hung osascript/open must not freeze the server

log = logging.getLogger("things-mcp-remote")


def load_token() -> bytes:
    st = TOKEN_FILE.stat()
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        sys.exit(f"{TOKEN_FILE} must be chmod 600")
    if st.st_uid != os.getuid():
        sys.exit(f"{TOKEN_FILE} must be owned by the service user")
    token = TOKEN_FILE.read_text().strip()
    if len(token) < 43:  # >= 256 bits of base64url
        sys.exit("token too short")
    return token.encode()


class Guard:
    """Pure ASGI middleware: IP allowlist, bearer auth, path + body limits."""

    def __init__(self, app, token: bytes):
        self.app = app
        self.token = token
        self.expected = b"Bearer " + token

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":  # lifespan only; websockets rejected below
            if scope["type"] == "lifespan":
                return await self.app(scope, receive, send)
            return

        client_ip = (scope.get("client") or ("?", 0))[0]
        if client_ip not in ALLOWED_IPS:
            log.warning("reject ip=%s path=%s", client_ip, scope.get("path"))
            return await _deny(send, 403)

        if scope.get("path") != MCP_PATH:
            return await _deny(send, 404)

        headers = dict(scope.get("headers") or [])
        supplied = headers.get(b"authorization", b"")
        # Alternate header for clients that reserve Authorization for OAuth (e.g. Grok).
        api_key = headers.get(b"x-api-key", b"")
        ok_bearer = hmac.compare_digest(supplied, self.expected)
        ok_key = hmac.compare_digest(api_key, self.token)
        if not (ok_bearer or ok_key):
            log.warning("bad token ip=%s ua=%r", client_ip, headers.get(b"user-agent", b"")[:80])
            return await _deny(send, 401)

        try:
            if int(headers.get(b"content-length", b"0")) > MAX_BODY:
                return await _deny(send, 413)
        except ValueError:
            return await _deny(send, 400)

        # Buffer the whole (small) body first so oversize chunked uploads get a
        # clean 413 instead of crashing the MCP session handler mid-read.
        body = bytearray()
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            body += msg.get("body", b"")
            if len(body) > MAX_BODY:
                log.warning("body too large ip=%s", client_ip)
                return await _deny(send, 413)
            if not msg.get("more_body", False):
                break

        replayed = False

        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        return await self.app(scope, replay_receive, send)


async def _deny(send, status):
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b""})


def upstream_tool_names() -> set[str]:
    """Every tool upstream registers (call before build_app() removes any)."""
    import asyncio

    from things_mcp.server import mcp

    return {t.name for t in asyncio.run(mcp.list_tools())}


def unreviewed_tools(present) -> set[str]:
    return set(present) - ALLOWED_TOOLS - EXCLUDED_TOOLS


def upstream_sources() -> dict[str, str]:
    """things_mcp's own modules, by dotted name relative to the package."""
    import things_mcp

    root = Path(things_mcp.__file__).parent
    return {
        ".".join(path.relative_to(root).with_suffix("").parts): path.read_text()
        for path in sorted(root.rglob("*.py"))
    }


# Ways to start a process other than url_scheme's `subprocess.run`, which is the
# only one build_app() wraps. things.show()/things.complete() run `open` via
# os.system, i.e. through a shell.
_OTHER_SPAWNS = re.compile(
    r"\bos\.(system|popen|exec\w*|spawn\w*|posix_spawn\w*)\b|\bPopen\b|\bwebbrowser\b"
    r"|\bcreate_subprocess_\w+|\bfrom\s+subprocess\s+import\b|\bimport\s+subprocess\s+as\b"
    r"|\bthings\.(show|complete)\b"
)


def upstream_hook_problems(mcp, url_scheme, sources: dict[str, str]) -> list[str]:
    """Reasons build_app()'s hardening patches would not take effect, if any.

    Assigning a module attribute never fails, so if upstream renamed or stopped
    using what build_app() replaces, a patch would silently do nothing and the
    shell / missing timeouts would be back with every test still passing. So
    check upstream's code before patching, and refuse to start instead.
    """
    import subprocess

    problems = []
    if not hasattr(mcp, "_mask_error_details"):
        problems.append("FastMCP has no _mask_error_details any more (error masking)")
    if not callable(getattr(url_scheme, "execute_url", None)):
        problems.append("things_mcp.url_scheme.execute_url is gone")
    if getattr(url_scheme, "subprocess", None) is not subprocess:
        problems.append("things_mcp.url_scheme no longer uses the subprocess module")
    for name, src in sources.items():
        if hit := _OTHER_SPAWNS.search(src):
            problems.append(f"things_mcp.{name} starts processes another way: {hit.group(0)!r}")
        if re.search(r"\bimport\b[^\n]*\bexecute_url\b", src):
            problems.append(f"things_mcp.{name} imports execute_url by name")
        if name != "url_scheme":
            if re.search(r"\bsubprocess\b", src):
                problems.append(f"things_mcp.{name} uses subprocess outside url_scheme")
            # Calls must go through the module attribute that build_app() replaces.
            if re.search(r"(?<!url_scheme\.)\bexecute_url\b", src):
                problems.append(f"things_mcp.{name} calls execute_url other than via url_scheme")
    return problems


def build_app():
    import asyncio
    import subprocess

    from things_mcp import url_scheme
    from things_mcp.server import mcp

    problems = upstream_hook_problems(mcp, url_scheme, upstream_sources())
    if problems:
        sys.exit("upstream changed under the hardening patches:\n  " + "\n  ".join(problems))

    # Errors go back to the client generic; upstream error text can contain the
    # Things URL-scheme auth token (in the failed `open` URL) and to-do content.
    mcp._mask_error_details = True

    # Bound every subprocess upstream spawns (osascript / open) with a timeout.
    _run = subprocess.run

    def run_with_timeout(*args, **kwargs):
        kwargs.setdefault("timeout", OSASCRIPT_TIMEOUT)
        return _run(*args, **kwargs)

    url_scheme.subprocess = type("S", (), {
        "run": staticmethod(run_with_timeout),
        "CalledProcessError": subprocess.CalledProcessError,
    })

    # Upstream opens Things URLs via `osascript -e 'do shell script "open -g ..."'`,
    # so /bin/sh parses the URL: safe only while every value stays percent-encoded.
    # Run `open -g` directly, and only once (upstream's fallback re-ran it after a
    # failure, which could apply an update twice). Mirrors hald/things-mcp#76.
    def execute_url(url: str) -> None:
        run_with_timeout(["open", "-g", url], check=True, capture_output=True)

    url_scheme.execute_url = execute_url

    present = {t.name for t in asyncio.run(mcp.list_tools())}
    missing = ALLOWED_TOOLS - present
    if missing:
        sys.exit(f"upstream tools missing (renamed?): {sorted(missing)}")
    if new := unreviewed_tools(present):
        log.warning("new upstream tools, not exposed until reviewed: %s", sorted(new))
    for name in present - ALLOWED_TOOLS:
        mcp.local_provider.remove_tool(name)
    exposed = {t.name for t in asyncio.run(mcp.list_tools())}
    if exposed != ALLOWED_TOOLS:
        sys.exit(f"tool set mismatch: {sorted(exposed ^ ALLOWED_TOOLS)}")
    app = mcp.http_app(path=MCP_PATH, stateless_http=True, json_response=True)
    return Guard(app, load_token())


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    uvicorn.run(
        build_app(),
        host=BIND_HOST,
        port=BIND_PORT,
        proxy_headers=False,  # never trust X-Forwarded-For; the real peer is cloudflared
        server_header=False,
        limit_concurrency=8,
        timeout_keep_alive=5,
        date_header=False,
        log_level="info",
        timeout_graceful_shutdown=5,
    )


if __name__ == "__main__":
    main()
