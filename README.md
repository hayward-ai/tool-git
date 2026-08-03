# Git tool

> Work with Git repositories: clone a project, switch or start a branch, then review, stage, commit, and push changes.

A [Hayward](https://github.com/hayward-ai) tool collection, compiled to a WebAssembly component and distributed through the Hayward tool registry.

- **Build:** C/native → `wasm32-wasip2` (see build.sh)
- **Manifest:** [`tool.json`](./tool.json) (validated against Hayward's `tool-manifest.schema.json`)

## Exports

- `git_clone` — Clone repository
- `git_status` — Git status
- `git_add` — Stage changes
- `git_commit` — Commit changes
- `git_push` — Push commits
- `git_log` — Commit history
- `git_diff` — Show diff
- `git_branch` — List branches
- `git_checkout` — Switch branch

## Building

```sh
./build.sh
```

The build produces a single `*.wasm` component. [`.github/workflows/build.yml`](./.github/workflows/build.yml) builds it on every push and uploads it as a workflow artifact; on a `v*` tag it also pushes it to `ghcr.io/<owner>/hayward-tools/git` as a single-layer OCI artifact.

That publishes the **bytes**, not the collection: nothing can install it until a version is recorded in the Hayward registry, which is manual today (the tag run's summary prints the exact command) and moves to the registry backend later. This repo holds no credential that can write to the registry — the push uses `GITHUB_TOKEN`, which reaches only this repo's own packages.

The WIT interface is committed at [`wit/`](./wit), pinned by sha256 digest in `wkg.lock` and resolved from `ghcr.io/hayward-ai/` via [hayward-ai.github.io](https://hayward-ai.github.io/.well-known/wasm-pkg/registry.json). Nothing is fetched at build time — update it with `wkg fetch --config wasm-pkg.toml` and commit the diff.

## Tests

```sh
./build.sh
python3 -m unittest discover -s tests -t tests
```

The tests drive this component through
`hayward-mcp`,
which serves this collection over MCP using the *same* wasmtime host the Hayward
worker runs tools under in production — same scope application, same fresh instance
per call. So what passes here is what a deployment gets, not what a test harness
approximates.

The binary comes from the hayward repo. `HAYWARD_MCP=/path/to/hayward-mcp` points at
one explicitly; otherwise a sibling checkout of `hayward` is used. Without either,
the suite skips rather than fails — working on this component shouldn't require
building the worker.

`test_remote.py` additionally exercises clone and push against a real remote, and
skips unless `HAYWARD_GIT_TEST_REMOTE` is set — there is no way to test the SSH or
smart-HTTP transports offline without testing a mock instead.

The first run pays a one-off wasm compile (up to a couple of minutes for the larger
components); wasmtime caches it on disk by content hash, so later runs start in
seconds.
