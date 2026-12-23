# things-mcp-remote

> [!WARNING]
> **Retired (December 2026).** This project is no longer maintained or deployed.
> Things 3.26 and later include official MCP servers from Cultured Code, both a
> local one on the Mac and a cloud one. Use those instead:
> [Using AI Apps with Things](https://culturedcode.com/things/support/articles/8842121/).
>
> The code stays here for reference only. Dependencies are no longer updated, so
> please don't expose it to a network.

A hardened remote front end for [hald/things-mcp](https://github.com/hald/things-mcp):
it serves the [Things 3](https://culturedcode.com/things/) MCP server over
Streamable HTTP so remote AI clients (Claude, Grok, …) can use it through a
tunnel, and keeps itself up to date without supervision.

Upstream is used unmodified as a pinned dependency. This repository adds the
security layer around it and the machinery to update it safely.

Not affiliated with or endorsed by Cultured Code (makers of Things) or the
things-mcp project.

## Security model

The server runs on the Mac that has Things, behind a tunnel or reverse proxy
on another host (e.g. Cloudflare Tunnel). Each request has to pass:

| Layer | What it does |
|---|---|
| Bind address | One address only (loopback by default), never `0.0.0.0` |
| IP allowlist | Only the tunnel host (and the server itself, for health checks) may connect. `X-Forwarded-For` is never trusted |
| Bearer token | ≥ 256-bit token from a `0600` file, constant-time comparison; `X-API-Key` accepted for clients that reserve `Authorization` for OAuth |
| Path and size | Only `/mcp` is served; bodies over 256 KB are rejected, including chunked uploads |
| Tool allowlist | 21 tools exposed. Mass edits (`bulk_update_todos`), area administration and UI-only tools are removed, and anything upstream adds later stays hidden. Startup fails if an allowed tool disappears |
| Error masking | Clients get generic errors: upstream error text can contain the Things URL-scheme auth token |
| Subprocesses | Every `osascript`/`open` call has a 15 s timeout. Things URLs are opened with `open -g` directly, not through a shell (same fix as hald/things-mcp#76) |
| Fail closed on upstream drift | The patches above replace upstream internals. Before applying them, startup checks upstream's source: if a patched hook moved, a URL could bypass `execute_url`, or a process could be started another way (e.g. `os.system`), the server refuses to start rather than run unpatched |

## Unattended updates

`bin/deploy` runs nightly on the host. The install directory is a checkout of
this repository, and each run has two phases:

1. **Code.** Fast-forward to `origin/main`, but only if every new commit is
   signed by a key in an `allowed_signers` file kept outside the repository, or
   touches nothing that runs on the host (CI, tests, docs). A push to GitHub, by
   anyone, deploys nothing on its own, and unverified code is never executed.
2. **Dependencies.** Resolve the newest versions allowed by `requirements.in`,
   with a **3-day release-age cooldown** (malicious releases are usually yanked
   within days). The cooldown is waived when the running set has a known
   vulnerability. The deploy is refused if the new set has any OSV advisory,
   and it never downgrades. The new lock file is committed (signed with a
   deploy key that can write to this repository only) and pushed.

Both phases install into a staging venv from a hash-locked `requirements.txt`,
run the server's startup checks against it, swap it in, restart the service
and run `healthcheck.py`. The health check expects a 401 without the token,
exactly the allowed tool set, and a real Things read. If it fails, the previous
code and venv are restored automatically.

The interpreter is a dedicated Python that nothing else uses: the macOS
firewall exception and Full Disk Access are granted to it alone and never move.
A major version bump is a deliberate edit to `requirements.in`, because new
upstream versions can add tools.

**Interpreter updates** can't be unattended: the two grants belong to one
binary path and take a person to give. `bin/switch-python prepare <version>`
installs a new CPython alongside and prints the grants to make;
`bin/switch-python activate <version>` checks the firewall grant, rebuilds the
venv on it, restarts, and rolls back if the health check (which proves Full
Disk Access) fails. `.python-version` is the version CI tests with.

CI (GitHub Actions, read-only token, actions pinned by SHA) runs the unit tests
against the locked dependencies on macOS, checks that the lock matches
`requirements.in`, checks the lock against OSV weekly, and lints `bin/deploy`.

## Staying in line with upstream

- **Releases in the pinned series** (`things-mcp~=0.8.1`) are deployed
  automatically after the 3-day cooldown.
- **A new series** (0.9, 1.0, or a new major of a direct dependency) is a
  deliberate edit to `requirements.in`. The host checks weekly whether one is
  installable and files a to-do if so.
- **Unreleased upstream changes:** a weekly CI job runs the tests against
  hald/things-mcp's default branch. A change that breaks a patch, renames a tool or adds
  one fails there first.
- **New upstream tools** stay hidden until reviewed. Each is added to
  `ALLOWED_TOOLS` or `EXCLUDED_TOOLS`; until then it's logged at startup and
  reported weekly on the host.
- **When hald/things-mcp#76 ships,** the duplicate no-shell patch can go.

## Layout

| Path | Purpose |
|---|---|
| `server.py` | Guard middleware, tool allowlist, hardening patches; serves with uvicorn |
| `healthcheck.py` | End-to-end check of the running server (stdlib only) |
| `check_vulns.py` | Checks a lock file against the OSV database (stdlib only) |
| `bin/deploy` | Verified code deploys and dependency updates with rollback |
| `bin/switch-python` | Moves the server to a new CPython release, with rollback |
| `.python-version` | CPython version for CI (and new installs) |
| `requirements.in` / `requirements.txt` | Allowed ranges / hash-locked set |
| `config.env.example` | Host settings; copy to `config.env` (untracked) |
| `launchd/` | LaunchAgent template |

## Setup (macOS)

```sh
git clone https://github.com/hypernova256/things-mcp-remote ~/.local/share/things-mcp-remote
cd ~/.local/share/things-mcp-remote
uv python install --no-bin --install-dir ./python "$(cat .python-version)"  # dedicated interpreter
uv venv --python python/cpython-*/bin/python3.14 .venv
uv pip install --python .venv/bin/python --require-hashes -r requirements.txt
cp config.env.example config.env                    # then edit it
```

Then:

1. Create the token file named in `config.env` (`chmod 600`).
2. Install the LaunchAgent from `launchd/things-mcp-remote.plist.example`.
3. Grant **Full Disk Access** to the interpreter under `python/` (Things'
   database), and allow it through the application firewall if that's on.
4. For `bin/deploy`: create a deploy key with write access to your fork and
   point `TMR_DEPLOY_KEY` at it. Set `core.sshCommand` for the checkout to use
   it, and list your commit-signing keys plus the deploy key in
   `~/.config/things-mcp-remote/allowed_signers`.
5. Run `.venv/bin/python -I healthcheck.py`, then schedule `bin/deploy`
   (e.g. from a nightly LaunchAgent). `bin/deploy --dry-run` changes nothing.

## Development

```sh
.venv/bin/python -m unittest discover -s tests
```

Commits to `main` that change runtime files must be signed with a key in the
host's `allowed_signers`, so push them from your machine. A pull request merged
in GitHub's web UI is signed by GitHub, not by you, and will only deploy if it
touches nothing that runs on the host (e.g. a Dependabot update to a workflow).

## License

MIT. hald/things-mcp is a separate MIT-licensed project.
