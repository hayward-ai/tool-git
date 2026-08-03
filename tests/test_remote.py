"""Clone and push against a real remote.

Opt-in, because it needs one: set HAYWARD_GIT_TEST_REMOTE to a clone URL and,
for an SSH remote, HAYWARD_GIT_TEST_SSH_KEY to a private key file that can
read it. Without those this module skips -- there is no way to exercise the
SSH transport (libssh2 + wolfSSL over raw wasi:sockets) or the smart-HTTP
subtransport offline, and pretending otherwise with a mock would test the
mock.

    HAYWARD_GIT_TEST_REMOTE=git@github.com:you/scratch.git \\
    HAYWARD_GIT_TEST_SSH_KEY=~/.ssh/id_ed25519 \\
    python3 -m unittest discover -s tests -t tests

The worker used to carry a version of this that drove a hand-rolled Node SSH
server from a hardcoded scratchpad path in someone's /tmp. It rotted, as that
shape does. This one asks for a remote instead of assuming one.

Pushing is gated separately (HAYWARD_GIT_TEST_PUSH=1) since it writes to the
remote -- it creates a uniquely named branch and deletes it afterwards, but
that is still someone's repository.
"""

import os
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path

from mcp_client import McpSession, component_built, find_server

REMOTE = os.environ.get("HAYWARD_GIT_TEST_REMOTE")
SSH_KEY = os.environ.get("HAYWARD_GIT_TEST_SSH_KEY")
PUSH_ALLOWED = os.environ.get("HAYWARD_GIT_TEST_PUSH") == "1"


def remote_config() -> dict[str, str]:
    config = {"GIT_REPO_URL": REMOTE}
    if SSH_KEY:
        config["GIT_SSH_PRIVATE_KEY"] = Path(SSH_KEY).expanduser().read_text()
        passphrase = os.environ.get("HAYWARD_GIT_TEST_SSH_PASSPHRASE")
        if passphrase:
            config["GIT_SSH_PASSPHRASE"] = passphrase
    token = os.environ.get("HAYWARD_GIT_TEST_HTTP_TOKEN")
    if token:
        config["GIT_HTTP_TOKEN"] = token
    return config


@unittest.skipUnless(find_server(), "hayward-mcp not found (set HAYWARD_MCP, or check out hayward beside this repo)")
@unittest.skipUnless(component_built(), "dist/component.wasm not built -- run ./build.sh first")
@unittest.skipUnless(REMOTE, "HAYWARD_GIT_TEST_REMOTE not set -- clone/push not exercised")
class GitRemoteTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        self.session = McpSession(self.workspace, config=remote_config())
        self.session.__enter__()
        self.addCleanup(self.session.__exit__, None, None, None)

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.workspace, capture_output=True, text=True, check=True
        ).stdout.strip()

    def test_clone_produces_a_working_repository(self):
        """The transport is chosen by the URL's scheme, so whichever remote is
        configured is the one under test -- SSH via libssh2 over raw sockets,
        or smart-HTTP over wasi:http with the host terminating TLS."""
        result = self.session.call("git_clone")
        self.assertTrue(result["ok"])
        self.assertTrue((self.workspace / ".git").is_dir(), "no .git directory after clone")
        # The host's git agrees it's a real repository with real history.
        self.assertTrue(self.git("log", "--oneline", "-1"))

    def test_clone_of_a_named_branch_checks_that_branch_out(self):
        default = self.session.call("git_clone")
        self.assertTrue(default["ok"])
        branch = self.git("rev-parse", "--abbrev-ref", "HEAD")
        # Re-cloning the branch we're already on is the assertion that the
        # argument is honoured without needing to know the remote's layout.
        self._tmp.cleanup()
        self.setUp()
        result = self.session.call("git_clone", branch=branch)
        self.assertEqual(result["branch"], branch)
        self.assertEqual(self.git("rev-parse", "--abbrev-ref", "HEAD"), branch)

    def test_shallow_clone_is_shallow(self):
        self.session.call("git_clone", depth=1)
        self.assertEqual(len(self.git("log", "--oneline").splitlines()), 1)

    @unittest.skipUnless(PUSH_ALLOWED, "HAYWARD_GIT_TEST_PUSH!=1 -- not writing to the remote")
    def test_push_creates_the_current_branch_on_the_remote(self):
        branch = f"hayward-test-{uuid.uuid4().hex[:8]}"
        self.session.call("git_clone")
        self.session.call("git_checkout", branch=branch, create=True)
        (self.workspace / "hayward-test.txt").write_text("from the git tool test\n")
        self.session.call("git_add", filepath="hayward-test.txt")
        self.session.call("git_commit", message=f"test commit from {branch}")

        self.addCleanup(lambda: subprocess.run(["git", "push", "origin", "--delete", branch], cwd=self.workspace))
        result = self.session.call("git_push")
        self.assertTrue(result["ok"])

        remote_branches = self.git("ls-remote", "--heads", "origin")
        self.assertIn(branch, remote_branches, "the branch was not created on the remote")


if __name__ == "__main__":
    unittest.main()
