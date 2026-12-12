"""Config loading, token checks, tool allowlist and the no-shell URL runner."""

import asyncio
import os
import subprocess
import sys
import tempfile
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
