"""Minimal MCP stdio client, enough to drive one tool collection in a test.

The collection under test is served by `hayward-mcp` (from the hayward repo),
which runs this component through the *same* wasmtime host the worker uses in
production -- same linker, same scope application, same fresh instance per
call. So a test here is evidence about the component under the real sandbox,
not under a bespoke test harness that could drift from it.

There's no MCP SDK dependency on purpose: this repo builds a C component with
cmake and a wasi-sdk, and a `pip install` in its test path would be a second
package ecosystem to keep working in CI for the sake of ~60 lines. The stdio
transport is one JSON object per line.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def find_server() -> str | None:
    """Locate the `hayward-mcp` binary.

    `HAYWARD_MCP` wins, which is how CI points at a downloaded release. The
    fallback assumes the hayward repo is checked out beside this one -- true
    for a normal dev layout, and the reason a missing binary skips rather than
    fails: a contributor working only on this component shouldn't be forced to
    build the worker to run anything.
    """
    override = os.environ.get("HAYWARD_MCP")
    if override:
        return override if Path(override).exists() else None
    sibling = REPO_ROOT.parent.parent / "hayward/apps/worker/target/debug/hayward-mcp"
    if sibling.exists():
        return str(sibling)
    return shutil.which("hayward-mcp")


def component_built() -> bool:
    """Mirrors how hayward-mcp resolves a collection's component: the C and
    jco-built bundles write dist/component.wasm, the Rust ones land in cargo's
    own target dir."""
    if (REPO_ROOT / "dist/component.wasm").exists():
        return True
    return any((REPO_ROOT / "target/wasm32-wasip2/release").glob("*.wasm"))


class ToolError(Exception):
    """A tool that ran and reported failure (MCP `isError: true`).

    Distinct from a transport/protocol error, which raises RuntimeError --
    the difference is exactly what a component's error handling is judged on,
    so the client keeps the two apart rather than collapsing them into one
    exception.
    """


class McpSession:
    """One server process, for the lifetime of a `with` block."""

    def __init__(self, workspace: Path, config: dict[str, str] | None = None, allow_private_network: bool = False):
        self.workspace = workspace
        self.config = config or {}
        self.allow_private_network = allow_private_network
        self._proc: subprocess.Popen | None = None
        self._next_id = 0

    def __enter__(self) -> "McpSession":
        server = find_server()
        assert server, "hayward-mcp not found"
        argv = [server, "--collection", str(REPO_ROOT), "--workspace", str(self.workspace)]
        if self.allow_private_network:
            argv.append("--allow-private-network")
        for key, value in self.config.items():
            argv += ["--config", f"{key}={value}"]
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
        self._notify("notifications/initialized")
        return self

    def __exit__(self, *exc) -> None:
        if not self._proc:
            return
        # Closing stdin is the shutdown signal: the server's read loop ends at
        # EOF and the process exits on its own.
        self._proc.stdin.close()
        try:
            self._proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()
        self._proc.stdout.close()
        self._proc.stderr.close()

    def _send(self, message: dict) -> None:
        self._proc.stdin.write(json.dumps(message) + "\n")
        self._proc.stdin.flush()

    def _notify(self, method: str, params: dict | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def _request(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params or {}})
        line = self._proc.stdout.readline()
        if not line:
            stderr = self._proc.stderr.read()
            raise RuntimeError(f"hayward-mcp exited without replying to {method}: {stderr}")
        message = json.loads(line)
        if "error" in message:
            raise RuntimeError(f"{method} failed: {message['error']['message']}")
        return message["result"]

    def list_tools(self) -> list[dict]:
        return self._request("tools/list")["tools"]

    def call(self, name: str, **arguments):
        """Call a tool, returning its parsed JSON result.

        Raises ToolError if the tool reported failure, so a test asserting on
        a failure says so explicitly (`assertRaises`) rather than checking a
        flag it could forget to check.
        """
        result = self._request("tools/call", {"name": name, "arguments": arguments})
        text = result["content"][0]["text"]
        if result.get("isError"):
            raise ToolError(text)
        return json.loads(text)
