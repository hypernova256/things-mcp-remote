"""Config loading, token checks, tool allowlist and the no-shell URL runner."""

import asyncio
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import server  # noqa: E402


class ConfigTest(unittest.TestCase):
    def test_config_file_fills_only_unset_tmr_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp, "config.env")
            cfg.write_text(
                "# comment\n\nTMR_A = from-file\nTMR_B=from-file\nOTHER=x\nnot a pair\n"
            )
            env = {"TMR_B": "from-env"}
            with mock.patch.object(server, "CONFIG_FILE", cfg), \
                    mock.patch.dict(os.environ, env, clear=True):
                server._load_config()
                self.assertEqual(os.environ["TMR_A"], "from-file")
                self.assertEqual(os.environ["TMR_B"], "from-env")
                self.assertNotIn("OTHER", os.environ)

    @unittest.skipIf(server.CONFIG_FILE.exists(), "a local config.env is present")
    def test_defaults_are_loopback_only(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("TMR_")}
        out = subprocess.run(
            [sys.executable, "-I", "-c",
             "import sys; sys.path.insert(0, sys.argv[1]); import server; "
             "print(server.BIND_HOST, sorted(server.ALLOWED_IPS))", str(ROOT)],
            env=env, capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertEqual(out, "127.0.0.1 ['127.0.0.1']")


class TokenTest(unittest.TestCase):
    def token_file(self, content, mode):
        tmp = tempfile.NamedTemporaryFile("w", delete=False)
        self.addCleanup(os.unlink, tmp.name)
        tmp.write(content)
        tmp.close()
        os.chmod(tmp.name, mode)
        return Path(tmp.name)

    def test_accepts_private_long_token(self):
        path = self.token_file("t" * 43 + "\n", 0o600)
        with mock.patch.object(server, "TOKEN_FILE", path):
            self.assertEqual(server.load_token(), b"t" * 43)

    def test_rejects_group_or_world_readable_file(self):
        path = self.token_file("t" * 43, 0o640)
        with mock.patch.object(server, "TOKEN_FILE", path), self.assertRaises(SystemExit):
            server.load_token()

    def test_rejects_short_token(self):
        path = self.token_file("t" * 42, 0o600)
        with mock.patch.object(server, "TOKEN_FILE", path), self.assertRaises(SystemExit):
            server.load_token()


class UpstreamHookTest(unittest.TestCase):
    """build_app() must refuse to start when its patches would silently not apply."""

    MCP = types.SimpleNamespace(_mask_error_details=False)

    def problems(self, sources=None, mcp=None, **url_scheme):
        ns = {"execute_url": lambda url: None, "subprocess": subprocess, **url_scheme}
        sources = {"server": "url_scheme.execute_url(url)\n"} if sources is None else sources
        return server.upstream_hook_problems(mcp or self.MCP, types.SimpleNamespace(**ns), sources)

    def test_current_upstream_source_passes(self):
        self.assertEqual(self.problems(server.upstream_sources()), [])

    def test_missing_hooks_are_reported(self):
        self.assertTrue(self.problems(mcp=object()))
        self.assertTrue(self.problems(execute_url=None))
        self.assertTrue(self.problems(subprocess=types.SimpleNamespace()))

    def test_bypassing_execute_url_is_reported(self):
        for src in ("from .url_scheme import execute_url\nexecute_url(u)\n",
                    "from things_mcp.url_scheme import construct_url, execute_url\n",
                    "run = execute_url\n"):
            with self.subTest(src=src):
                self.assertTrue(self.problems({"server": src}))

    def test_other_ways_to_spawn_are_reported(self):
        for name, src in (("url_scheme", "os.system(f'open {url}')"),
                          ("url_scheme", "from subprocess import run"),
                          ("url_scheme", "subprocess.Popen(['open', url])"),
                          ("server", "subprocess.run(['open', url])"),
                          ("server", "things.show(uuid)"),
                          ("formatters", "import webbrowser")):
            with self.subTest(name=name, src=src):
                self.assertTrue(self.problems({name: src}))

    def test_upstream_has_no_unreviewed_tools(self):
        # Fresh interpreter: build_app() elsewhere in this run removes tools.
        # Fails in CI's weekly run against upstream main when a tool is added,
        # which is the cue to put it in ALLOWED_TOOLS or EXCLUDED_TOOLS.
        out = subprocess.run(
            [sys.executable, "-I", "-c",
             "import sys; sys.path.insert(0, sys.argv[1]); import server; "
             "print(sorted(server.unreviewed_tools(server.upstream_tool_names())))", str(ROOT)],
            capture_output=True, text=True, check=True,
        ).stdout.strip().splitlines()[-1]
        self.assertEqual(out, "[]")

    def test_unreviewed_tools(self):
        self.assertEqual(
            server.unreviewed_tools({"get_inbox", "bulk_update_todos", "brand_new"}), {"brand_new"}
        )


class BuildAppTest(unittest.TestCase):
    """build_app() against the pinned upstream package (no Things database needed)."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        token = Path(tmp.name, "token")
        token.write_text("t" * 43)
        token.chmod(0o600)
        # build_app() wraps the subprocess.run it finds, so patch that first.
        cls.run = mock.patch("subprocess.run").start()
        cls.addClassCleanup(mock.patch.stopall)
        with mock.patch.object(server, "TOKEN_FILE", token):
            cls.app = server.build_app()

    def setUp(self):
        self.run.reset_mock(side_effect=True)

    def test_returns_guarded_app(self):
        self.assertIsInstance(self.app, server.Guard)

    def test_exposes_exactly_the_allowlist(self):
        from things_mcp.server import mcp
        names = {t.name for t in asyncio.run(mcp.list_tools())}
        self.assertEqual(names, server.ALLOWED_TOOLS)

    def test_urls_are_opened_without_a_shell_and_with_a_timeout(self):
        from things_mcp import url_scheme
        url = "things:///add?title=%24%28touch%20x%29%60id%60"
        url_scheme.execute_url(url)
        self.run.assert_called_once_with(
            ["open", "-g", url], check=True, capture_output=True,
            timeout=server.OSASCRIPT_TIMEOUT,
        )

    def test_failure_raises_without_running_twice(self):
        from things_mcp import url_scheme
        self.run.side_effect = subprocess.CalledProcessError(1, "open")
        with self.assertRaises(subprocess.CalledProcessError):
            url_scheme.execute_url("things:///update?id=x")
        self.assertEqual(self.run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
