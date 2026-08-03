Patches applied by `../build.sh` to local copies of `libgit2`/`libssh2`/`wolfssl`
before compiling — none of the three support wasm32-wasip2 out of the box.
Applied to `.vendor/libgit2`, `.vendor/libssh2`, `.vendor/wolfssl`
(git-ignored, re-fetched by every build from a pinned tag).

wolfSSL itself needs zero source patches — everything on the crypto-backend
side is either a build flag or an added file (`wolfssl_ed25519_shim.c` /
`wolfssl_seed.h` below), not a change to wolfSSL's own source.

## libgit2

- **001-libgit2-size_t-overflow-builtin.patch**: on wasm32-wasip2, `size_t`
  is `unsigned long`, but `UINT_MAX == ULONG_MAX` on this (32-bit-long)
  target, so libgit2's own `#if (SIZE_MAX == UINT_MAX)` portability check
  (meant to pick the right `__builtin_u*_overflow` variant) matches the
  `unsigned int` branch first — a hard type mismatch against the
  `size_t *`/`unsigned long *` values callers actually pass, since Clang's
  overflow builtins pattern-match the exact parameter type, not just a
  same-width one. Adds a `__wasi__`-specific branch ahead of the generic
  chain that picks the `*l` (`unsigned long`) builtin variants instead,
  matching what `size_t` actually is here.

- **002-libgit2-sysdir-wasi.patch**: WASI has no passwd database and no
  user/setuid concept at all (no `pwd.h`, `getuid`, `geteuid`). Stubs the
  passwd-lookup fallback (already optional — real callers only reach it
  after a `$HOME`-style env var lookup fails) to fail cleanly instead of
  not compiling, and hardcodes `uid == euid` at both call sites (the same
  conclusion a single-user system reaches, taking the `$HOME`-trusting path
  instead of the passwd-db fallback).

- **003-libgit2-fs_path-no-geteuid.patch**: `git_fs_path_owner_is` uses
  `geteuid()` (unavailable) to decide whether a config file is "owned by
  the current user" before trusting it. This sandbox's filesystem scope
  grant is the real trust boundary, not file-owner bits — treats every
  file as owned by us (same effect a single-user system has), set *after*
  `p_lstat` populates `st` since `st.st_uid` isn't valid before that.

- **004-libgit2-rand-no-process-identity.patch**: a non-cryptographic PRNG
  seed's rare fallback path (used only when `/dev/urandom` can't be opened,
  which is always true here) XORs in `getpid`/`getppid`/`getpgid`/`getsid`/
  `getuid`/`getgid` — none of which exist under WASI. Skips that mixing
  step under `__wasi__`; real crypto seeding uses `getentropy()` via
  wolfSSL's own hook (see `wolfssl_seed.h`), not this function.

- **005-libgit2-process-stub.patch**: WASI has no process fork/exec at all.
  Stubs `unix/process.c`'s entire `git_process_*` API (always-fail
  implementations, just enough to link) — its only reachable caller in this
  build is `transports/ssh_exec.c` (the "shell out to the local `ssh`
  binary" subtransport), which this tool never uses since `USE_SSH=libssh2`
  is selected instead, so these stubs are safe dead code.

- **009-libgit2-ssh-known-hosts-no-homedir.patch**: `ssh_libssh2.c`'s
  `load_known_hosts()` already treats a *missing* `~/.ssh/known_hosts` file
  as "trust nothing, not an error" — but it treated being unable to
  *resolve* `~/.ssh` at all (no `$HOME`, which is always true here: this
  sandbox has no per-user home directory) as a hard failure instead, one
  that aborts the SSH handshake before `git_clone`/`git_push` ever reach
  this tool's own `certcheck_cb` (`src/main.c`) — which does its own
  verification independent of this file (a bundled github.com/gitlab.com
  /bitbucket.org fingerprint table, extendable via `GIT_SSH_KNOWN_HOSTS`)
  and never consults it. Makes the no-`$HOME` case fall through to the
  same empty-known-hosts-set path the missing-file case already takes.

- **011-libgit2-hayward-inflate-profile.patch**: same profiling motivation as
  `010` above — instruments `git_zstream_get_output_chunk`'s `inflate()` call
  specifically (not `deflate()`, irrelevant to `git-clone`) with
  `hayward_profile_inflate_ns`.

- **012-libgit2-hayward-hash-profile.patch**: same motivation again —
  instruments `git_hash_sha1_update` (the collision-detection SHA-1 backend
  this build uses, `USE_SHA1` defaults to `CollisionDetection`) with
  `hayward_profile_hash_ns`, covering every object-hash-verification call
  during pack indexing.

- **014-libgit2-hayward-stage-profile.patch**: `010`-`013` instrument specific
  *primitives* (decrypt/inflate/hash) and turned out to account for well
  under 1% of a >99%-CPU-bound transfer combined — the wrong altitude to be
  guessing at. This instruments the actual pack-receive *loop* instead
  (`git_smart__download_pack`, `src/libgit2/transports/smart_protocol.c`),
  splitting it into the three stages that loop actually has: `recv_pkt`
  (blocked waiting on the SSH channel for the next packet —
  `hayward_profile_recv_ns`), `writepack->append` (feeding each received
  chunk to the indexer as it arrives — `hayward_profile_append_ns`), and
  `writepack->commit` (the final pass once every byte is in — thin-pack
  delta fixups, `.idx` write — `hayward_profile_commit_ns`). Answers "network
  wait vs. per-chunk processing vs. final finalization" without needing to
  guess which specific algorithm inside any of those is hot.

- **015-libgit2-hayward-mmap-profile.patch** + **016-libgit2-hayward-mwindow-free-count.patch**:
  `014` narrowed the cost to `append` specifically, but `010`-`013`'s
  primitives (decrypt/inflate/hash) turned out negligible even inside
  `append` — meaning something else in the per-object loop dominates. Reading
  `git_indexer_append` (`src/libgit2/indexer.c`) found a real candidate:
  `git_mwindow_free_all` runs on *every* call — i.e. once per received
  network packet, not once per object — invalidating every open pack-file
  mmap window ("as the file grows any windows we try to use will be out of
  date"). This build compiles libgit2 with `-DNO_MMAP` (WASI has no real
  `mmap`), so every window re-open after that invalidation goes through
  `p_mmap`'s `NO_MMAP` fallback (`src/util/posix.c`) — `malloc()` + a real
  `pread()` loop, a genuine WASI host-boundary crossing, unlike the
  purely-in-wasm work `010`-`013` measured. `015` times `p_mmap`'s fallback
  path and counts its calls (`hayward_profile_mmap_ns`/`_mmap_calls`); `016`
  counts `git_mwindow_free_all` calls (`hayward_profile_mwindow_free_calls`)
  to confirm how often the invalidation itself fires. Together they test a
  specific hypothesis — thousands of small malloc+pread cycles from window
  churn, not any single algorithm — rather than adding another guess.

- **017-libgit2-skip-mwindow-invalidation-no-mmap.patch**: the actual fix
  `015`/`016` were built to confirm the need for. Profiling a real clone
  found `mmap_ms` (cumulative time in `p_mmap`'s `NO_MMAP` fallback) at
  ~95% of total wall-clock time, `mmap_calls` tracking `mwindow_free_calls`
  almost 1:1 (~1450 of each in one run), and ~107ms average per `p_mmap`
  call — for what should be a small `malloc()` + `pread()`. Root cause:
  `git_indexer_append`'s `git_mwindow_free_all(mwf)` call (with the comment
  "as the file grows any windows we try to use will be out of date") fires
  on *every* invocation — once per received network packet, not once per
  object — invalidating every open pack-file window. Under a real `mmap`
  that's cheap; under this build's `NO_MMAP` emulation, each window is
  already a `pread()`-populated snapshot, not a live view, so it can never
  actually go stale as the file grows (the pack is append-only — bytes
  already read never change) — `git_mwindow_open`'s own
  `contains(offset, extra)` check already reuses a still-open window
  correctly without needing this invalidation, and `new_window_locked`'s
  `git_mwindow__mapped_limit` LRU eviction (`mwindow.c`) already bounds
  memory independently of it. Skips that one call site under `NO_MMAP`
  (real-mmap builds keep the original unconditional behavior); the other
  `git_mwindow_free_all` call sites in `indexer.c` (finalization/error
  cleanup, each running once per clone, not once per packet) are untouched
  since they were never the hot path.

- Link flag, not a patch: `-Wl,-z,stack-size=4194304` in `build.sh`. The
  default wasm32 shadow-stack size is too small for this call chain
  (`git_clone` → … → `git_config_set_bool` → … → `git_filebuf_open`, ~16
  frames deep with several KB-sized stack buffers along the way) — without
  it, the stack silently overflows into linear memory and manifests as an
  unrelated-looking "out of bounds memory access" trap deep inside
  `wasi-libc`'s `access()`, not a clean "stack exhausted" error. Confirmed
  by first ruling out data corruption (the flagged string was verified byte
  -for-byte correct) before finding the real cause.

## libssh2

- **006-libssh2-no-msg-nosignal.patch**: wasi-libc *declares* `MSG_NOSIGNAL`
  (for header/API portability) but its `recv()`/`send()` shim doesn't
  actually implement it — passing it makes every socket call fail
  immediately with `ENOTSUP`. WASI has no signal delivery at all, so
  "don't raise SIGPIPE" is moot anyway; excludes `__wasi__` from the
  `#ifdef MSG_NOSIGNAL` check that opts into passing the flag.

- **010-libssh2-hayward-decrypt-profile.patch**: not a portability fix like
  the others — instruments `_libssh2_cipher_crypt` (the single call site
  every SSH packet's en/decryption passes through, regardless of negotiated
  cipher) with `clock_gettime(CLOCK_MONOTONIC)` brackets, accumulating into
  `hayward_profile_decrypt_ns`. Added to answer a concrete question: a real
  clone was found to spend ~99.5% of a CPU core, continuously, inside its
  `git.transfer_pack` OTel span —
  this says how much of that is SSH-layer decryption specifically, versus
  `011`/`012` below for the other two candidates (zlib inflate, SHA-1
  verification). Read and reported as a `git.clone` span attribute by
  `src/main.c`. Independent of `007`/`008` below — `build.sh` just applies
  it last since all three touch `openssl.c`.

- **013-libssh2-hayward-chachapoly-decrypt-profile.patch**: `010` above only
  covers `_libssh2_cipher_crypt`, the generic EVP-based cipher path — but
  that's not the one actually exercised against GitHub, which negotiates
  `chacha20-poly1305@openssh.com` by default. That cipher has its own
  from-scratch code path (`cipher-chachapoly.c`, ported from OpenSSH, not an
  EVP wrapper at all — ChaCha20-Poly1305's two-key MAC-then-encrypt
  construction doesn't fit OpenSSL's generic cipher interface) that never
  touches `010`'s instrumentation. Found by the first real profiling run
  reporting `decrypt_ms: 0.0` against a >99%-CPU-bound phase — a bug, not a
  finding. Instruments `chachapoly_crypt` (the single entry point covering
  both the header/payload ChaCha20 en/decryption and the Poly1305 MAC
  compute/verify) into the *same* `hayward_profile_decrypt_ns` counter `010`
  uses, since only one of the two cipher code paths is ever active per SSH
  session.

- **007-libssh2-wolfssl-evp-raw-key-decls.patch** +
  **008-libssh2-wolfssl-ed25519-sign-verify.patch**: wolfSSL 5.9.2's OpenSSL-compat
  EVP layer implements the raw-key *constructors*
  (`EVP_PKEY_new_raw_private_key`/`new_raw_public_key`, `wolfcrypt/src/evp_pk.c`)
  but never got the matching *accessors* libssh2's Ed25519/X25519 code
  needs (`EVP_PKEY_get_raw_private_key`/`get_raw_public_key`) — confirmed
  absent anywhere in wolfSSL's source, not gated behind a missing flag.
  007 adds the prototypes (implemented in `wolfssl_ed25519_shim.c`, a new
  file, not a patch to wolfSSL itself). Separately, wolfSSL's generic
  `EVP_DigestSign`/`Final` *and* `EVP_DigestVerify`/`Final` dispatch
  (`wolfcrypt/src/evp.c`) only has switch cases for RSA and EC — no Ed25519
  case at all, in either direction, so both always fail for that key type
  regardless of 007. 008 adds `LIBSSH2_WOLFSSL`-gated branches in both
  `_libssh2_ed25519_sign` (used for this tool's own SSH user-auth
  signature) and `_libssh2_ed25519_verify` (used to check a *server's*
  Ed25519 host-key signature during KEX — caught by an end-to-end SSH
  clone test against a real ed25519-hostkey server, not by the sign-only
  unit test) that call wolfCrypt's own `wc_ed25519_sign_msg`/
  `wc_ed25519_verify_msg` directly against the same `ed25519_key` wolfSSL's
  constructor already populated, bypassing the incomplete EVP layer
  entirely — including deriving the public-key component
  `wc_ed25519_import_private_only` leaves unset, which signing (not
  verifying — a host key's public component is always present) needs
  internally (`wc_ed25519_make_public`).

None of `001`-`009` touch git/SSH/TLS *logic* — only platform adaptation
(WASI has no processes, no passwd db, different `size_t`) and filling in
one backend's incomplete OpenSSL-compat coverage. `010`-`016` are pure
timing instrumentation
(bracket-and-accumulate, no behavior change) added to chase down a specific
performance question — see each one above for what it measures. `017` is the
one actual behavior change in this whole set: the fix that instrumentation
found, not platform adaptation or measurement.

## Extra files (not patches — copied into place, then compiled as additional
translation units)

- **wolfssl_ed25519_shim.c**: implements the two accessor functions
  007 declares, using wolfSSL's own (non-opaque) `WOLFSSL_EVP_PKEY` struct
  fields and wolfCrypt's native `wc_ed25519_export_*`/`wc_curve25519_export_*_ex`
  — no wolfSSL source modified.
- **wolfssl_seed.h**: forward declaration for `my_wolfssl_seed_gen`
  (implemented in `src/main.c`, wired to wolfSSL's `getentropy()`-backed
  seed source via `CUSTOM_RAND_GENERATE_SEED`) — force-included when
  building wolfSSL so `wolfcrypt/src/random.c` can see the prototype before
  it's used.
