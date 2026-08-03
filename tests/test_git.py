"""What this component does to a real repository.

Every assertion is cross-checked against the host's own `git` binary wherever
one can be: this component *is* a git implementation, so its own report of
what it did is not evidence that it did it. `git-clone`/`git-push` need a
remote and live in test_remote.py.

These used to live in the worker's tool_runtime tests, which meant a change to
this component was verified in a different repo that had to shell out to this
one's build. They run here now, against `hayward-mcp` serving this collection.
"""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from mcp_client import McpSession, ToolError, component_built, find_server


@unittest.skipUnless(find_server(), "hayward-mcp not found (set HAYWARD_MCP, or check out hayward beside this repo)")
@unittest.skipUnless(component_built(), "dist/component.wasm not built -- run ./build.sh first")
class GitToolTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "test")
        (self.workspace / "README.md").write_text("hello\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "initial commit")
        # Whichever branch `git init` picked -- init.defaultBranch is a host
        # setting, so it's read rather than assumed.
        self.initial_branch = self.git("rev-parse", "--abbrev-ref", "HEAD")

    def git(self, *args: str) -> str:
        """The host's git, as the independent witness."""
        result = subprocess.run(
            ["git", *args], cwd=self.workspace, capture_output=True, text=True, check=True
        )
        return result.stdout.strip()

    def session(self, **kwargs) -> McpSession:
        session = McpSession(self.workspace, **kwargs)
        session.__enter__()
        self.addCleanup(session.__exit__, None, None, None)
        return session

    # -- the manifest itself ---------------------------------------------

    def test_every_declared_tool_is_served(self):
        """tool.json and the component's exports agreeing is a real failure
        mode: a manifest naming an export the wasm doesn't have fails only at
        call time, per tool, in production."""
        tools = {tool["name"] for tool in self.session().list_tools()}
        declared = {tool["name"] for tool in json.loads((Path(__file__).parent.parent / "tool.json").read_text())["tools"]}
        self.assertEqual(tools, declared)

    def test_declared_tools_all_dispatch(self):
        """Calling each one with no arguments proves the export named in
        tool.json resolves -- a missing export surfaces as a protocol error,
        which `call` raises rather than returning."""
        session = self.session()
        for name in (tool["name"] for tool in session.list_tools()):
            with self.subTest(tool=name):
                try:
                    session.call(name)
                except ToolError:
                    pass  # ran and refused (e.g. missing required argument) -- still dispatched

    # -- reading a repository --------------------------------------------

    def test_log_reports_commits(self):
        commits = self.session().call("git_log")["commits"]
        self.assertEqual(commits[0]["message"].strip(), "initial commit")
        self.assertEqual(commits[0]["oid"], self.git("rev-parse", "HEAD"))

    def test_status_and_diff_report_a_new_file(self):
        (self.workspace / "hello.txt").write_text("Hello world\n")
        session = self.session()

        status = session.call("git_status")
        self.assertEqual([f["filepath"] for f in status["files"]], ["hello.txt"])

        diff = session.call("git_diff")["files"][0]
        self.assertEqual(diff["change"], "added")
        self.assertIn("+Hello world", diff["patch"])

    def test_status_of_a_nonexistent_file_is_a_tool_error(self):
        with self.assertRaises(ToolError):
            self.session().call("git_status", filepath="nope.txt")

    def test_add_and_commit(self):
        (self.workspace / "hello.txt").write_text("Hello world\n")
        session = self.session()
        session.call("git_add", filepath="hello.txt")
        result = session.call("git_commit", message="add hello.txt")

        self.assertEqual(result["oid"], self.git("rev-parse", "HEAD"))
        self.assertIn("add hello.txt", self.git("log", "--oneline"))
        # The default identity, since no author was supplied.
        self.assertEqual(self.git("log", "-1", "--format=%an"), "agent")

    # -- branching --------------------------------------------------------

    def test_branch_lists_the_current_branch(self):
        result = self.session().call("git_branch")
        self.assertEqual(result["current"], self.initial_branch)
        self.assertEqual(
            result["branches"],
            [{"name": self.initial_branch, "remote": False, "current": True, "oid": self.git("rev-parse", "HEAD")}],
        )

    def test_checkout_creates_and_switches(self):
        result = self.session().call("git_checkout", branch="feature/hello", create=True)
        self.assertTrue(result["created"])
        self.assertEqual(result["previous"], self.initial_branch)
        self.assertEqual(self.git("rev-parse", "--abbrev-ref", "HEAD"), "feature/hello")

    def test_checkout_switches_back_without_creating(self):
        session = self.session()
        session.call("git_checkout", branch="feature/hello", create=True)
        result = session.call("git_checkout", branch=self.initial_branch)

        self.assertFalse(result["created"])
        self.assertEqual(result["previous"], "feature/hello")
        self.assertEqual(self.git("rev-parse", "--abbrev-ref", "HEAD"), self.initial_branch)

    def test_create_over_an_existing_branch_is_refused(self):
        """Succeeding here would silently drop 'start_point', leaving the
        agent committing onto a branch it believes it just branched off
        somewhere else."""
        session = self.session()
        session.call("git_checkout", branch="feature/hello", create=True)
        with self.assertRaises(ToolError) as caught:
            session.call("git_checkout", branch="feature/hello", create=True)
        self.assertIn("already exists", str(caught.exception))

    def test_checkout_starts_a_branch_at_a_start_point(self):
        first = self.git("rev-parse", "HEAD")
        (self.workspace / "second.txt").write_text("second\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "second commit")

        self.session().call("git_checkout", branch="from-first", create=True, start_point=first)
        self.assertEqual(self.git("rev-parse", "HEAD"), first)
        self.assertFalse((self.workspace / "second.txt").exists())

    def test_checkout_refuses_to_discard_uncommitted_work(self):
        """The reason git_checkout has no 'force': the workspace is the only
        copy of an uncommitted edit, so a conflicting switch must fail rather
        than overwrite it."""
        session = self.session()
        session.call("git_checkout", branch="feature/hello", create=True)
        (self.workspace / "README.md").write_text("on the feature branch\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "diverge README")
        session.call("git_checkout", branch=self.initial_branch)

        (self.workspace / "README.md").write_text("uncommitted local edit\n")
        with self.assertRaises(ToolError) as caught:
            session.call("git_checkout", branch="feature/hello")

        self.assertIn("conflict", str(caught.exception))
        self.assertEqual((self.workspace / "README.md").read_text(), "uncommitted local edit\n")
        self.assertEqual(self.git("rev-parse", "--abbrev-ref", "HEAD"), self.initial_branch)

    def test_checkout_materialises_a_branch_that_only_exists_on_origin(self):
        """`git checkout <name>` for a branch only the remote has -- the DWIM
        every "work on the branch the PR is on" flow starts with. No network:
        a ref under refs/remotes/origin/ plus a configured remote is all the
        component reads, and the URL is never dialled."""
        self.git("remote", "add", "origin", "https://example.invalid/repo.git")
        self.git("update-ref", "refs/remotes/origin/upstream-only", "HEAD")
        session = self.session()

        listing = session.call("git_branch", remote=True)
        self.assertIn("origin/upstream-only", [b["name"] for b in listing["branches"] if b["remote"]])

        result = session.call("git_checkout", branch="upstream-only")
        self.assertTrue(result["created"])
        self.assertEqual(result["tracking"], "origin/upstream-only")
        self.assertEqual(self.git("rev-parse", "--abbrev-ref", "upstream-only@{upstream}"), "origin/upstream-only")

    def test_checkout_accepts_an_origin_prefix(self):
        self.git("remote", "add", "origin", "https://example.invalid/repo.git")
        self.git("update-ref", "refs/remotes/origin/prefixed", "HEAD")

        result = self.session().call("git_checkout", branch="origin/prefixed")
        self.assertEqual(result["branch"], "prefixed")
        self.assertEqual(self.git("rev-parse", "--abbrev-ref", "HEAD"), "prefixed")

    def test_checkout_of_an_unknown_branch_says_how_to_create_it(self):
        with self.assertRaises(ToolError) as caught:
            self.session().call("git_checkout", branch="does-not-exist")
        self.assertIn("create", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
