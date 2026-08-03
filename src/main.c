// Git access for a software-engineer agent, backed by libgit2 + libssh2 +
// wolfSSL (see wit/tool.wit's `git` world and this bundle's patches/README.md
// for how the three get cross-compiled for wasm32-wasip2, and the
// conversation this was built in for why: no other backend tried this
// session got both raw-socket networking *and* modern (Ed25519/ECDSA/RSA)
// SSH client-key auth working here). Each export takes/returns the same JSON
// args/result contract as every other tool component in this repo, so
// tool.json and every DB row referencing this tool collection line up
// directly with the exported functions.
//
// Two transports, selected by the remote URL's scheme -- there is no mode
// flag and no second URL config key:
//
//   git@host:org/repo.git, ssh://...  SSH, via libssh2 over raw sockets
//   https://..., http://...           smart-HTTP, via src/http_transport.c
//
// libgit2 is still built with USE_HTTPS=OFF; the HTTP(S) side is a custom
// subtransport speaking git's smart-HTTP protocol over
// `wasi:http/outgoing-handler`, so the *host* terminates TLS rather than a
// TLS stack compiled in here. See http_transport.c and
// docs/git-http-transport.md for why that trade goes the way it does.
//
// The two halves verify their peers by completely different means, which is
// worth keeping straight:
//
//   SSH   -- this sandbox has no persistent ~/.ssh/known_hosts across
//            invocations, so host keys are checked in-process against a small
//            bundled table of well-known hosts' published SHA256 fingerprints
//            (below), extendable via GIT_SSH_KNOWN_HOSTS, failing closed for
//            anything neither covers unless GIT_SSH_STRICT_HOST_KEY_CHECKING
//            is explicitly set to "false" (documented as risky in tool.json).
//   HTTPS -- the host's TLS stack verifies the certificate chain against its
//            own root store. Nothing in this component participates, so
//            GIT_SSH_KNOWN_HOSTS and GIT_SSH_STRICT_HOST_KEY_CHECKING have no
//            effect on an https:// remote, and a private CA has to be trusted
//            at the worker rather than in tool config.

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <git2.h>
#include <cJSON.h>

#include "git.h"
#include "http_transport.h"

// git_error_set() is used throughout libgit2's own source for exactly this
// (a callback reporting a specific, human-readable failure reason that
// git_error_last() then surfaces to the caller), and is a real exported
// symbol in the compiled library -- just not declared in the public
// include/git2/errors.h API, which only exposes git_error_last(). Same
// "declare it ourselves, the implementation exists at link time" pattern as
// wolfssl_ed25519_shim.c.
extern void git_error_set(int error_class, const char *fmt, ...);

// ---------------------------------------------------------------------
// wolfSSL has no working entropy source under wasm32-wasip2 (no
// /dev/urandom, no getrandom()) -- CUSTOM_RAND_GENERATE_SEED is wired to
// this function name when wolfSSL is built (see build.sh + patches/wolfssl_seed.h).
// ---------------------------------------------------------------------
int my_wolfssl_seed_gen(unsigned char *output, unsigned int sz) {
    if (getentropy(output, sz) != 0) return -1;
    return 0;
}

// ---------------------------------------------------------------------
// mwindow tuning for the NO_MMAP build. libgit2's mwindow defaults assume a
// real, lazily-paged mmap: on wasm32 (sizeof(void*)==4) it picks a 32MB
// window and a 256MB mapped-limit (src/libgit2/mwindow.c). But WASI has no
// mmap, so p_mmap (src/util/posix.c) emulates every window as a full
// malloc()+pread() *copy* into linear memory — making a 32MB window a 32MB
// eager copy even to read a few-KB object, and the small mapped-limit force
// constant eviction+re-copy of the same pack regions. Profiling showed this
// path at ~99% of a real clone's wall-clock (patches/015-017, README).
// Shrinking the window (less copied per open) and raising the mapped-limit
// (fewer re-copies) directly attacks that. Both overridable via env for
// sweeping without a rebuild; defaults chosen as a sane starting point.
static unsigned long long env_bytes(const char *name, unsigned long long fallback) {
    const char *v = getenv(name);
    if (!v || !*v) return fallback;
    char *end = NULL;
    unsigned long long n = strtoull(v, &end, 10);
    if (end == v) return fallback;
    return n;
}
static void apply_mwindow_tuning(void) {
    size_t window = (size_t)env_bytes("HAYWARD_MWINDOW_SIZE", (unsigned long long)1 * 1024 * 1024);
    size_t limit = (size_t)env_bytes("HAYWARD_MWINDOW_MAPPED_LIMIT", (unsigned long long)1024 * 1024 * 1024);
    git_libgit2_opts(GIT_OPT_SET_MWINDOW_SIZE, window);
    git_libgit2_opts(GIT_OPT_SET_MWINDOW_MAPPED_LIMIT, limit);
}

// ---------------------------------------------------------------------
// Diagnostic CPU-time counters (patches/010-012, see patches/README.md) --
// accumulated by three instrumented call sites deep in libssh2/libgit2, read
// once at the end of git-clone and reported as span attributes. Fresh per
// invocation with no reset needed: `ToolRuntime::invoke` gives every call a
// new wasm instance, so these BSS globals start at zero every time (see
// otel span comment above on why nothing here is ever `_free()`'d either --
// same one-shot-instance reasoning).
// ---------------------------------------------------------------------
unsigned long long hayward_profile_decrypt_ns = 0;
unsigned long long hayward_profile_inflate_ns = 0;
unsigned long long hayward_profile_hash_ns = 0;
unsigned long long hayward_profile_recv_ns = 0;
unsigned long long hayward_profile_append_ns = 0;
unsigned long long hayward_profile_commit_ns = 0;
unsigned long long hayward_profile_mmap_ns = 0;
unsigned long long hayward_profile_mmap_calls = 0;
unsigned long long hayward_profile_mwindow_free_calls = 0;

// ---------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------

static cJSON *parse_args(const git_string_t *args) {
    if (args->len == 0) return cJSON_CreateObject();
    cJSON *j = cJSON_ParseWithLength((const char *)args->ptr, args->len);
    return j ? j : cJSON_CreateObject();
}

static const char *json_get_string(cJSON *obj, const char *key, const char *fallback) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsString(v) ? v->valuestring : fallback;
}

static int json_get_int(cJSON *obj, const char *key, int fallback) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsNumber(v) ? v->valueint : fallback;
}

static bool json_get_bool(cJSON *obj, const char *key, bool fallback) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, key);
    return cJSON_IsBool(v) ? cJSON_IsTrue(v) : fallback;
}

// git_string_set() (unlike git_string_dup()) transfers ownership of exactly
// the pointer given -- no copy -- and the host frees it after the call
// returns (see gen/git.c's post-return cleanup). None of the strings this
// file produces are already allocated via the component's own allocator in
// a way that's safe to hand off directly (cJSON's own malloc'd buffers,
// string literals, stack buffers), so every result here uses git_string_dup
// instead, which copies into a fresh allocation the host can safely own.
static bool finish_ok(git_string_t *ret, cJSON *obj) {
    char *s = cJSON_PrintUnformatted(obj);
    cJSON_Delete(obj);
    git_string_dup(ret, s ? s : "{}");
    if (s) cJSON_free(s);
    return true;
}

static bool finish_err(git_string_t *err, const char *message) {
    git_string_dup(err, message);
    return false;
}

// Formats the current libgit2 error (if any) as "<context>: <message>".
static bool finish_git_error(git_string_t *err, const char *context) {
    const git_error *e = git_error_last();
    char buf[600];
    snprintf(buf, sizeof(buf), "%s: %s", context, e ? e->message : "unknown error");
    git_string_dup(err, buf);
    return false;
}

// ---------------------------------------------------------------------
// Transport selection
//
// The URL's scheme picks the transport; there is deliberately no mode
// argument and no second URL config key, so GIT_REPO_URL alone determines
// how the network is reached. `user@host:path` (scp-style, no scheme) is
// SSH by convention, which is why the '@' fallback is an SSH match and not
// a rejection.
// ---------------------------------------------------------------------

static bool url_is_http(const char *url) {
    return strncmp(url, "https://", 8) == 0 || strncmp(url, "http://", 7) == 0;
}

static bool url_transport_supported(const char *url) {
    return url_is_http(url) || strncmp(url, "ssh://", 6) == 0 || strstr(url, "@") != NULL;
}

// git_libgit2_init() plus the custom-transport registration the HTTP(S) side
// needs. Only the two exports that touch the network (clone, push) call
// this; the local-only ones stay on a bare init, so a component invocation
// that never leaves the workspace doesn't build transport state it can't use.
static void libgit2_startup_networked(void) {
    git_libgit2_init();
    // A failure here would leave https:// falling through to libgit2's
    // builtin (TLS-less, USE_HTTPS=OFF) transport, whose error is an opaque
    // "unsupported URL protocol". Nothing actionable can be done at this
    // point, so let that be the diagnostic rather than failing the whole
    // call -- SSH remotes are unaffected either way.
    hayward_http_transport_register();
}

// ---------------------------------------------------------------------
// SSH host-key verification
//
// Bundled fingerprints fetched and verified live against each host
// (`ssh-keyscan -t <type> <host> | ssh-keygen -lf -`) rather than copied
// from documentation, so they reflect real keys the tool has actually seen,
// not values that could have gone stale in someone's docs page.
// ---------------------------------------------------------------------

typedef struct {
    const char *host;
    unsigned char sha256[32];
} known_host_entry;

static const known_host_entry BUNDLED_KNOWN_HOSTS[] = {
    /* github.com */
    { "github.com", { 0xb8, 0xd8, 0x95, 0xce, 0xd9, 0x2c, 0x0a, 0xc0, 0xe1, 0x71, 0xcd, 0x2e, 0xf5, 0xef, 0x01, 0xba, 0x34, 0x17, 0x55, 0x4a, 0x4a, 0x64, 0x80, 0xd3, 0x31, 0xcc, 0xc2, 0xbe, 0x3d, 0xed, 0x0f, 0x6b } }, /* RSA */
    { "github.com", { 0xa7, 0x64, 0x00, 0x31, 0x73, 0x48, 0x0b, 0x54, 0xc9, 0x61, 0x67, 0x88, 0x3a, 0xdb, 0x6b, 0x55, 0xcf, 0x7c, 0xfd, 0x1d, 0x41, 0x50, 0x55, 0xae, 0xdf, 0xf2, 0xe2, 0xc8, 0xa8, 0x14, 0x7d, 0x03 } }, /* ECDSA */
    { "github.com", { 0xf8, 0x38, 0x98, 0xdf, 0x0b, 0xef, 0x57, 0xa4, 0xee, 0x24, 0x98, 0x5b, 0xa5, 0x98, 0xac, 0x17, 0xfc, 0xcb, 0x0c, 0x0d, 0x33, 0x3c, 0xc4, 0xaf, 0x1d, 0xd9, 0x2b, 0xe1, 0x4b, 0xc2, 0x3a, 0xa5 } }, /* Ed25519 */
    /* gitlab.com */
    { "gitlab.com", { 0x44, 0xe4, 0x05, 0xbc, 0xf4, 0xe1, 0x1a, 0xb5, 0xb8, 0x46, 0xe5, 0x8b, 0xa0, 0xbf, 0x6d, 0xab, 0xd2, 0x3d, 0xcc, 0x9e, 0x36, 0x7c, 0xae, 0x17, 0xcb, 0x0c, 0x91, 0xb5, 0xb3, 0xb3, 0xfc, 0x44 } }, /* RSA */
    { "gitlab.com", { 0x1d, 0xb5, 0xb7, 0x83, 0xcc, 0xd4, 0x8c, 0xd4, 0xa4, 0xb0, 0x56, 0xea, 0x4e, 0x25, 0x16, 0x3d, 0x68, 0x36, 0x06, 0xad, 0x71, 0xf3, 0x17, 0x46, 0x52, 0xb9, 0x62, 0x5c, 0x5c, 0xd2, 0x9d, 0x4c } }, /* ECDSA */
    { "gitlab.com", { 0x79, 0x45, 0xc6, 0x1a, 0x6d, 0x58, 0x1a, 0xc3, 0x00, 0x4b, 0xbb, 0xe4, 0x73, 0x1e, 0x89, 0x38, 0x97, 0x4e, 0x18, 0x73, 0xde, 0x9b, 0x98, 0x10, 0xa7, 0x8b, 0x5a, 0x88, 0x27, 0xc2, 0x2c, 0x1f } }, /* Ed25519 */
    /* bitbucket.org */
    { "bitbucket.org", { 0xe3, 0xa3, 0x92, 0x1c, 0x0d, 0x51, 0x9a, 0x3f, 0x04, 0xf0, 0x44, 0x53, 0x0b, 0xac, 0x64, 0x35, 0xc9, 0x86, 0x3b, 0x0f, 0x68, 0x17, 0x16, 0x2b, 0xd1, 0x61, 0x7a, 0xcd, 0x65, 0xbc, 0x97, 0x51 } }, /* RSA */
    { "bitbucket.org", { 0x14, 0x2e, 0xf7, 0x54, 0x1e, 0x82, 0xe0, 0xe4, 0x0b, 0x48, 0x2a, 0xe3, 0x11, 0xac, 0xa1, 0x32, 0x9f, 0x54, 0x33, 0x14, 0xbd, 0xed, 0xc6, 0x83, 0xfd, 0x8c, 0xa2, 0xd9, 0xb8, 0x56, 0xfc, 0x9d } }, /* ECDSA */
    { "bitbucket.org", { 0xc9, 0xb8, 0x26, 0x16, 0x4c, 0xf0, 0x39, 0x2a, 0x2d, 0x1d, 0x31, 0xcb, 0x26, 0x01, 0xce, 0xd1, 0x03, 0x7c, 0x2f, 0x4c, 0x44, 0xaf, 0x0e, 0xaf, 0x77, 0x45, 0x61, 0x14, 0x0f, 0x66, 0xdd, 0x23 } }, /* Ed25519 */
};
#define BUNDLED_KNOWN_HOSTS_COUNT (sizeof(BUNDLED_KNOWN_HOSTS) / sizeof(BUNDLED_KNOWN_HOSTS[0]))

// Minimal base64 decoder for GIT_SSH_KNOWN_HOSTS entries (format: one
// "hostname SHA256:<base64>" pair per line, matching `ssh-keygen -lf`'s own
// display format so operators can paste a fingerprint they already have
// rather than needing to construct real OpenSSH known_hosts syntax).
static int base64_decode(const char *in, size_t in_len, unsigned char *out, size_t out_cap, size_t *out_len) {
    static const signed char T[256] = {
        ['A'] = 0,  ['B'] = 1,  ['C'] = 2,  ['D'] = 3,  ['E'] = 4,  ['F'] = 5,  ['G'] = 6,  ['H'] = 7,
        ['I'] = 8,  ['J'] = 9,  ['K'] = 10, ['L'] = 11, ['M'] = 12, ['N'] = 13, ['O'] = 14, ['P'] = 15,
        ['Q'] = 16, ['R'] = 17, ['S'] = 18, ['T'] = 19, ['U'] = 20, ['V'] = 21, ['W'] = 22, ['X'] = 23,
        ['Y'] = 24, ['Z'] = 25, ['a'] = 26, ['b'] = 27, ['c'] = 28, ['d'] = 29, ['e'] = 30, ['f'] = 31,
        ['g'] = 32, ['h'] = 33, ['i'] = 34, ['j'] = 35, ['k'] = 36, ['l'] = 37, ['m'] = 38, ['n'] = 39,
        ['o'] = 40, ['p'] = 41, ['q'] = 42, ['r'] = 43, ['s'] = 44, ['t'] = 45, ['u'] = 46, ['v'] = 47,
        ['w'] = 48, ['x'] = 49, ['y'] = 50, ['z'] = 51, ['0'] = 52, ['1'] = 53, ['2'] = 54, ['3'] = 55,
        ['4'] = 56, ['5'] = 57, ['6'] = 58, ['7'] = 59, ['8'] = 60, ['9'] = 61, ['+'] = 62, ['/'] = 63,
    };
    size_t n = 0;
    unsigned int buf = 0;
    int bits = 0;
    for (size_t i = 0; i < in_len; i++) {
        char c = in[i];
        if (c == '=') break;
        signed char v = T[(unsigned char)c];
        if (v < 0 && c != 'A') return -1;
        buf = (buf << 6) | (unsigned int)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= out_cap) return -1;
            out[n++] = (unsigned char)((buf >> bits) & 0xFF);
        }
    }
    *out_len = n;
    return 0;
}

// Parses GIT_SSH_KNOWN_HOSTS ("host1 SHA256:xxx\nhost2 SHA256:yyy\n...") and
// checks each line's host against `host`, sha256 against `hash`. Returns
// true on a match.
static bool check_extra_known_hosts(const char *host, const unsigned char hash[32]) {
    const char *extra = getenv("GIT_SSH_KNOWN_HOSTS");
    if (!extra || !*extra) return false;

    const char *line = extra;
    while (*line) {
        const char *nl = strchr(line, '\n');
        size_t line_len = nl ? (size_t)(nl - line) : strlen(line);

        const char *sp = memchr(line, ' ', line_len);
        if (sp) {
            size_t host_len = (size_t)(sp - line);
            if (host_len == strlen(host) && strncmp(line, host, host_len) == 0) {
                const char *fp = sp + 1;
                size_t fp_len = line_len - host_len - 1;
                const char *prefix = "SHA256:";
                size_t prefix_len = strlen(prefix);
                if (fp_len > prefix_len && strncmp(fp, prefix, prefix_len) == 0) {
                    unsigned char decoded[32];
                    size_t decoded_len = 0;
                    if (base64_decode(fp + prefix_len, fp_len - prefix_len, decoded, sizeof(decoded), &decoded_len) == 0 &&
                        decoded_len == 32 && memcmp(decoded, hash, 32) == 0) {
                        return true;
                    }
                }
            }
        }

        line = nl ? nl + 1 : line + line_len;
    }
    return false;
}

static int certcheck_cb(git_cert *cert, int valid, const char *host, void *payload) {
    (void)valid;
    (void)payload;

    const char *strict = getenv("GIT_SSH_STRICT_HOST_KEY_CHECKING");
    bool strict_checking = !(strict && strcmp(strict, "false") == 0);

    if (cert->cert_type != GIT_CERT_HOSTKEY_LIBSSH2) {
        // Only the SSH subtransport ever reaches here: the HTTP(S) one never
        // invokes this callback, because the host's TLS stack has already
        // verified the chain by the time a response exists (an untrusted
        // certificate surfaces as a transport error instead, never as an
        // x509 cert for this function to judge). So anything that isn't an
        // SSH host key is unrecognized -- fail closed rather than silently
        // accept it.
        return strict_checking ? GIT_ECERTIFICATE : 0;
    }

    git_cert_hostkey *hostkey = (git_cert_hostkey *)cert;
    if (!(hostkey->type & GIT_CERT_SSH_SHA256)) {
        return strict_checking ? GIT_ECERTIFICATE : 0;
    }

    for (size_t i = 0; i < BUNDLED_KNOWN_HOSTS_COUNT; i++) {
        if (strcmp(BUNDLED_KNOWN_HOSTS[i].host, host) == 0 &&
            memcmp(BUNDLED_KNOWN_HOSTS[i].sha256, hostkey->hash_sha256, 32) == 0) {
            return 0;
        }
    }

    if (check_extra_known_hosts(host, hostkey->hash_sha256)) {
        return 0;
    }

    return strict_checking ? GIT_ECERTIFICATE : 0;
}

// ---------------------------------------------------------------------
// SSH credentials
//
// SSH-only on purpose: the HTTP(S) subtransport attaches its own
// Authorization header from GIT_HTTP_TOKEN and never routes through
// libgit2's credential callback, so nothing here has to grow a
// userpass-plaintext branch. See http_transport.c's build_authorization.
// ---------------------------------------------------------------------

static int cred_cb(git_credential **out, const char *url, const char *username_from_url,
                    unsigned int allowed_types, void *payload) {
    (void)url;
    (void)payload;

    if (!(allowed_types & (GIT_CREDENTIAL_SSH_KEY | GIT_CREDENTIAL_SSH_MEMORY)))
        return GIT_EAUTH;

    const char *privkey = getenv("GIT_SSH_PRIVATE_KEY");
    if (!privkey || !*privkey) {
        git_error_set(GIT_ERROR_INVALID,
            "GIT_SSH_PRIVATE_KEY is not configured on this tool collection "
            "(required for ssh:// and git@host:path remotes; an https:// remote "
            "would use GIT_HTTP_TOKEN instead)");
        return GIT_EAUTH;
    }

    const char *username = getenv("GIT_SSH_USERNAME");
    if (!username || !*username) username = username_from_url && *username_from_url ? username_from_url : "git";

    const char *pubkey = getenv("GIT_SSH_PUBLIC_KEY");
    const char *passphrase = getenv("GIT_SSH_PASSPHRASE");

    return git_credential_ssh_key_memory_new(
        out, username,
        (pubkey && *pubkey) ? pubkey : NULL,
        privkey,
        (passphrase && *passphrase) ? passphrase : NULL);
}

// ---------------------------------------------------------------------
// Repo helper -- workspace root ("/", the WASI preopen) doubles as both the
// git worktree and the parent of ".git".
// ---------------------------------------------------------------------

static bool open_repo(git_repository **repo, git_string_t *err) {
    if (git_repository_open(repo, ".") != 0) {
        return finish_git_error(err, "failed to open repository");
    }
    return true;
}

// ---------------------------------------------------------------------
// OTel spans (see wit/deps/otel.wit's `hayward:otel/tracing`) -- git_clone
// is one opaque libgit2 call from the outside, which is exactly the problem:
// a clone that ran ~12x longer than the same clone on the host had nothing
// but one big black box to point at. `git_fetch_options.callbacks.transfer_progress`
// and `git_checkout_options.progress_cb` are the only phase boundaries
// libgit2's public API exposes without reimplementing clone from lower-level
// calls, so that's what these spans are built around: connect+SSH-handshake+
// ref-negotiation (before the first transfer_progress call), pack transfer
// (from there to the first checkout progress_cb call), and checkout (from
// there to git_clone() returning).
//
// Every span here ends up a *sibling* of the host's own `tool_call` span,
// not nested under a guest-side "git.clone" parent -- `current-span-context`
// always returns whatever the host had open *before* this component was
// invoked (see otel.wit's doc comment on it), not anything a guest itself
// started, so there's no guest-side span-stack to nest under. Same flat
// convention `tools/git/src/fs-adapter.js`'s `withSpan` already uses.
//
// No `_free()` call on any span/attribute allocation below: `ToolRuntime::invoke`
// gives every call a fresh `Store` (see docs/worker.md's "Tool runtime"),
// so this component's entire linear memory is discarded the moment this
// function returns -- freeing would only add double-free risk for no
// observable benefit in a call that never runs a second time in the same
// instance.
// ---------------------------------------------------------------------

typedef struct {
    hayward_otel_tracing_span_context_t ctx;
    hayward_otel_tracing_span_id_t parent_span_id;
    wasi_clocks_wall_clock_datetime_t start;
    const char *name;
} otel_span_t;

static void hex_encode(const uint8_t *bytes, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[bytes[i] >> 4];
        out[i * 2 + 1] = hex[bytes[i] & 0xF];
    }
    out[len * 2] = '\0';
}

// JSON-quotes `s` into `out` (AnyValue encoding for a string attribute, per
// otel.wit's `key-value.value` doc comment) -- adequate for the identifiers
// this file ever passes through it (git URLs, phase names), not a general
// JSON string escaper.
static void json_quote(char *out, size_t out_cap, const char *s) {
    size_t n = 0;
    out[n++] = '"';
    for (; *s && n + 2 < out_cap; s++) {
        if (*s == '"' || *s == '\\') out[n++] = '\\';
        out[n++] = *s;
    }
    out[n++] = '"';
    out[n] = '\0';
}

static void otel_kv(hayward_otel_tracing_key_value_t *kv, const char *key, const char *json_value) {
    git_string_dup(&kv->key, key);
    git_string_dup(&kv->value, json_value);
}

static otel_span_t otel_span_start(const char *name) {
    otel_span_t span;
    span.name = name;

    hayward_otel_tracing_span_context_t parent;
    hayward_otel_tracing_current_span_context(&parent);
    span.parent_span_id = parent.span_id;

    git_list_u8_t rnd;
    wasi_random_random_get_random_bytes(8, &rnd);
    char span_id_hex[17];
    hex_encode(rnd.ptr, rnd.len < 8 ? rnd.len : 8, span_id_hex);

    span.ctx.trace_id = parent.trace_id;
    git_string_dup(&span.ctx.span_id, span_id_hex);
    span.ctx.trace_flags = parent.trace_flags;
    span.ctx.is_remote = false;
    span.ctx.trace_state = parent.trace_state;

    wasi_clocks_wall_clock_now(&span.start);
    hayward_otel_tracing_on_start(&span.ctx);
    return span;
}

static void otel_span_end_attrs(otel_span_t *span, bool is_error, const char *error_msg,
                                 hayward_otel_tracing_key_value_t *attrs, size_t attrs_len) {
    hayward_otel_tracing_span_data_t data = { 0 };
    data.span_context = span->ctx;
    data.parent_span_id = span->parent_span_id;
    data.span_kind = HAYWARD_OTEL_TRACING_SPAN_KIND_INTERNAL;
    git_string_dup(&data.name, span->name);
    data.start_time = span->start;
    wasi_clocks_wall_clock_now(&data.end_time);
    data.attributes.ptr = attrs;
    data.attributes.len = attrs_len;
    if (is_error) {
        data.status.tag = HAYWARD_OTEL_TRACING_STATUS_ERROR;
        git_string_dup(&data.status.val.error, error_msg ? error_msg : "error");
    } else {
        data.status.tag = HAYWARD_OTEL_TRACING_STATUS_OK;
    }
    git_string_dup(&data.instrumentation_scope.name, "hayward-git");

    hayward_otel_tracing_on_end(&data);
}

static void otel_span_end(otel_span_t *span, bool is_error, const char *error_msg) {
    otel_span_end_attrs(span, is_error, error_msg, NULL, 0);
}

// Threaded through `git_fetch_options.callbacks.payload` /
// `git_checkout_options.progress_payload` to mark the connect/negotiate ->
// transfer -> checkout phase boundaries as libgit2's own progress callbacks
// fire (see comment above).
typedef struct {
    otel_span_t connect_span;
    otel_span_t transfer_span;
    otel_span_t checkout_span;
    bool transfer_started;
    bool checkout_started;
} clone_progress_ctx;

static int clone_transfer_progress_cb(const git_indexer_progress *stats, void *payload) {
    (void)stats;
    clone_progress_ctx *ctx = (clone_progress_ctx *)payload;
    if (!ctx->transfer_started) {
        otel_span_end(&ctx->connect_span, false, NULL);
        ctx->transfer_span = otel_span_start("git.transfer_pack");
        ctx->transfer_started = true;
    }
    return 0;
}

static void clone_checkout_progress_cb(const char *path, size_t completed, size_t total, void *payload) {
    (void)path;
    (void)completed;
    (void)total;
    clone_progress_ctx *ctx = (clone_progress_ctx *)payload;
    if (!ctx->checkout_started) {
        if (ctx->transfer_started) {
            otel_span_end(&ctx->transfer_span, false, NULL);
        } else {
            // No transfer_progress call ever fired (e.g. nothing to fetch) --
            // the connect/negotiate span covers the whole pre-checkout phase.
            otel_span_end(&ctx->connect_span, false, NULL);
        }
        ctx->checkout_span = otel_span_start("git.checkout");
        ctx->checkout_started = true;
    }
}

// Ends whichever phase span was still open when `git_clone()` returned
// (success or failure) -- exactly one of the three is ever open at a time.
static void clone_progress_ctx_finish(clone_progress_ctx *ctx, bool is_error, const char *error_msg) {
    if (ctx->checkout_started) {
        otel_span_end(&ctx->checkout_span, is_error, error_msg);
    } else if (ctx->transfer_started) {
        otel_span_end(&ctx->transfer_span, is_error, error_msg);
    } else {
        otel_span_end(&ctx->connect_span, is_error, error_msg);
    }
}

// ---------------------------------------------------------------------
// git-clone
// ---------------------------------------------------------------------

bool exports_git_git_clone(git_string_t *args, git_string_t *ret, git_string_t *err) {
    libgit2_startup_networked();
    apply_mwindow_tuning();
    cJSON *a = parse_args(args);

    const char *url_src = getenv("GIT_REPO_URL");
    if (!url_src || !*url_src) url_src = json_get_string(a, "url", NULL);
    if (!url_src || !*url_src) {
        cJSON_Delete(a);
        git_libgit2_shutdown();
        return finish_err(err, "no repository URL: pass a 'url' argument, or configure GIT_REPO_URL on this tool collection");
    }
    if (!url_transport_supported(url_src)) {
        cJSON_Delete(a);
        git_libgit2_shutdown();
        return finish_err(err,
            "unsupported remote URL: expected an SSH remote (ssh://... or git@host:path) "
            "or an HTTP(S) one (https://... or http://...)");
    }
    // url_src may point into `a` (the parsed args) when it came from the
    // 'url' argument rather than GIT_REPO_URL -- copy it out before
    // cJSON_Delete(a) below invalidates that pointer (the result JSON still
    // needs it after that point).
    char url[1024];
    snprintf(url, sizeof(url), "%s", url_src);
    int depth = json_get_int(a, "depth", 0);

    // Same lifetime caveat as `url`: `git_clone_options.checkout_branch` is
    // only read during git_clone(), but the result JSON below is built after
    // cJSON_Delete(a), so keep an owned copy either way.
    char branch[512] = {0};
    const char *branch_arg = json_get_string(a, "branch", NULL);
    if (branch_arg && *branch_arg) snprintf(branch, sizeof(branch), "%s", branch_arg);

    // An https:// remote may legitimately carry its credential inline
    // (https://user:token@host/...), and both the span attribute below and
    // the JSON result travel further than this function -- into the trace
    // backend and back to the model respectively. Neither should carry a
    // live token, so everything user-visible uses the scrubbed copy; only
    // git_clone() itself gets the real URL.
    char *url_safe = hayward_url_scrub_userinfo(url);
    const char *url_display = url_safe ? url_safe : url;

    char url_json[sizeof(url) + 16];
    json_quote(url_json, sizeof(url_json), url_display);
    hayward_otel_tracing_key_value_t clone_attrs[14];
    size_t clone_attrs_len = 0;
    otel_kv(&clone_attrs[clone_attrs_len++], "url", url_json);
    char depth_json[32];
    if (depth > 0) {
        snprintf(depth_json, sizeof(depth_json), "%d", depth);
        otel_kv(&clone_attrs[clone_attrs_len++], "depth", depth_json);
    }
    char branch_json[sizeof(branch) + 16];
    if (branch[0]) {
        json_quote(branch_json, sizeof(branch_json), branch);
        otel_kv(&clone_attrs[clone_attrs_len++], "branch", branch_json);
    }
    otel_span_t clone_span = otel_span_start("git.clone");

    clone_progress_ctx progress_ctx = { 0 };
    progress_ctx.connect_span = otel_span_start("git.connect_and_negotiate");

    git_clone_options opts = GIT_CLONE_OPTIONS_INIT;
    opts.fetch_opts.callbacks.credentials = cred_cb;
    opts.fetch_opts.callbacks.certificate_check = certcheck_cb;
    opts.fetch_opts.callbacks.transfer_progress = clone_transfer_progress_cb;
    opts.fetch_opts.callbacks.payload = &progress_ctx;
    opts.checkout_opts.progress_cb = clone_checkout_progress_cb;
    opts.checkout_opts.progress_payload = &progress_ctx;
    if (depth > 0) opts.fetch_opts.depth = depth;
    // Branch to check out after cloning. libgit2 takes a shorthand
    // ("develop"), not a full refname, and fails the whole clone if the
    // remote has no such branch -- which is the useful behaviour here: a
    // silent fallback to the default branch would leave the agent committing
    // onto the wrong one. Omitted, the remote's HEAD decides.
    if (branch[0]) opts.checkout_branch = branch;

    git_repository *repo = NULL;
    int rc = git_clone(&repo, url, ".", &opts);
    cJSON_Delete(a);

    // patches/010-012: how much of the wall-clock time above was spent
    // decrypting SSH packets / inflating pack data / verifying SHA-1s,
    // versus everything else (network wait, delta resolution, disk I/O).
    char decrypt_ms_json[32], inflate_ms_json[32], hash_ms_json[32];
    snprintf(decrypt_ms_json, sizeof(decrypt_ms_json), "%.1f", hayward_profile_decrypt_ns / 1e6);
    snprintf(inflate_ms_json, sizeof(inflate_ms_json), "%.1f", hayward_profile_inflate_ns / 1e6);
    snprintf(hash_ms_json, sizeof(hash_ms_json), "%.1f", hayward_profile_hash_ns / 1e6);
    otel_kv(&clone_attrs[clone_attrs_len++], "decrypt_ms", decrypt_ms_json);
    otel_kv(&clone_attrs[clone_attrs_len++], "inflate_ms", inflate_ms_json);
    otel_kv(&clone_attrs[clone_attrs_len++], "hash_ms", hash_ms_json);

    // patches/014: broad stage split of the pack-receive loop itself --
    // network wait vs. per-chunk indexing vs. final pack commit.
    char recv_ms_json[32], append_ms_json[32], commit_ms_json[32];
    snprintf(recv_ms_json, sizeof(recv_ms_json), "%.1f", hayward_profile_recv_ns / 1e6);
    snprintf(append_ms_json, sizeof(append_ms_json), "%.1f", hayward_profile_append_ns / 1e6);
    snprintf(commit_ms_json, sizeof(commit_ms_json), "%.1f", hayward_profile_commit_ns / 1e6);
    otel_kv(&clone_attrs[clone_attrs_len++], "recv_ms", recv_ms_json);
    otel_kv(&clone_attrs[clone_attrs_len++], "append_ms", append_ms_json);
    otel_kv(&clone_attrs[clone_attrs_len++], "commit_ms", commit_ms_json);

    // patches/015-016: testing the mmap-window-churn hypothesis specifically
    // -- NO_MMAP's malloc+pread emulation cost, and how often the window
    // invalidation that triggers it actually fires.
    char mmap_ms_json[32], mmap_calls_json[32], mwindow_free_calls_json[32];
    snprintf(mmap_ms_json, sizeof(mmap_ms_json), "%.1f", hayward_profile_mmap_ns / 1e6);
    snprintf(mmap_calls_json, sizeof(mmap_calls_json), "%llu", hayward_profile_mmap_calls);
    snprintf(mwindow_free_calls_json, sizeof(mwindow_free_calls_json), "%llu", hayward_profile_mwindow_free_calls);
    otel_kv(&clone_attrs[clone_attrs_len++], "mmap_ms", mmap_ms_json);
    otel_kv(&clone_attrs[clone_attrs_len++], "mmap_calls", mmap_calls_json);
    otel_kv(&clone_attrs[clone_attrs_len++], "mwindow_free_calls", mwindow_free_calls_json);

    // Record the tuning this run actually used (see apply_mwindow_tuning) so
    // each git.clone span self-documents its window size for sweep comparison.
    char mwindow_window_json[32];
    size_t mwindow_window_used = 0;
    git_libgit2_opts(GIT_OPT_GET_MWINDOW_SIZE, &mwindow_window_used);
    snprintf(mwindow_window_json, sizeof(mwindow_window_json), "%zu", mwindow_window_used);
    otel_kv(&clone_attrs[clone_attrs_len++], "mwindow_window_bytes", mwindow_window_json);

    if (rc != 0) {
        const git_error *e = git_error_last();
        const char *msg = e ? e->message : "git_clone failed";
        clone_progress_ctx_finish(&progress_ctx, true, msg);
        otel_span_end_attrs(&clone_span, true, msg, clone_attrs, clone_attrs_len);
        bool ok = finish_git_error(err, "git_clone failed");
        git_libgit2_shutdown();
        return ok;
    }
    clone_progress_ctx_finish(&progress_ctx, false, NULL);
    otel_span_end_attrs(&clone_span, false, NULL, clone_attrs, clone_attrs_len);

    git_repository_free(repo);
    git_libgit2_shutdown();

    cJSON *result = cJSON_CreateObject();
    cJSON_AddBoolToObject(result, "ok", true);
    cJSON_AddStringToObject(result, "url", url_display);
    if (depth > 0) cJSON_AddNumberToObject(result, "depth", depth);
    if (branch[0]) cJSON_AddStringToObject(result, "branch", branch);
    free(url_safe);
    return finish_ok(ret, result);
}

// ---------------------------------------------------------------------
// git-status
// ---------------------------------------------------------------------

// Reports a stable status vocabulary ("added"/"modified"/"deleted"/
// "unmodified", "*"-prefixed when the index and working tree disagree)
// rather than dumping libgit2's raw bitflags, so prompts/parsing written
// against the other two tool collections still make sense here.
static const char *status_string(git_status_t flags, bool *out_needs_star) {
    bool idx_new = flags & GIT_STATUS_INDEX_NEW;
    bool idx_mod = flags & (GIT_STATUS_INDEX_MODIFIED | GIT_STATUS_INDEX_RENAMED | GIT_STATUS_INDEX_TYPECHANGE);
    bool idx_del = flags & GIT_STATUS_INDEX_DELETED;
    bool wt_new = flags & GIT_STATUS_WT_NEW;
    bool wt_mod = flags & (GIT_STATUS_WT_MODIFIED | GIT_STATUS_WT_RENAMED | GIT_STATUS_WT_TYPECHANGE);
    bool wt_del = flags & GIT_STATUS_WT_DELETED;

    *out_needs_star = (idx_new || idx_mod || idx_del) && (wt_new || wt_mod || wt_del);

    if (idx_new || (wt_new && !idx_new && !idx_mod && !idx_del)) return wt_new && !idx_new ? "*added" : "added";
    if (idx_del || wt_del) return "deleted";
    if (idx_mod || wt_mod) return "modified";
    return "unmodified";
}

bool exports_git_git_status(git_string_t *args, git_string_t *ret, git_string_t *err) {
    git_libgit2_init();
    cJSON *a = parse_args(args);
    const char *filepath = json_get_string(a, "filepath", NULL);

    git_repository *repo;
    if (!open_repo(&repo, err)) {
        cJSON_Delete(a);
        git_libgit2_shutdown();
        return false;
    }

    if (filepath) {
        unsigned int flags = 0;
        int rc = git_status_file(&flags, repo, filepath);
        cJSON_Delete(a);
        git_repository_free(repo);
        if (rc != 0) {
            bool ok = finish_git_error(err, "git_status_file failed");
            git_libgit2_shutdown();
            return ok;
        }
        bool star;
        const char *s = status_string((git_status_t)flags, &star);
        git_libgit2_shutdown();

        cJSON *file = cJSON_CreateObject();
        cJSON_AddStringToObject(file, "filepath", filepath);
        cJSON_AddStringToObject(file, "status", s);
        cJSON *files = cJSON_CreateArray();
        cJSON_AddItemToArray(files, file);
        cJSON *result = cJSON_CreateObject();
        cJSON_AddItemToObject(result, "files", files);
        return finish_ok(ret, result);
    }
    cJSON_Delete(a);

    git_status_options opts = GIT_STATUS_OPTIONS_INIT;
    opts.show = GIT_STATUS_SHOW_INDEX_AND_WORKDIR;
    opts.flags = GIT_STATUS_OPT_INCLUDE_UNTRACKED | GIT_STATUS_OPT_RECURSE_UNTRACKED_DIRS;

    git_status_list *list = NULL;
    int rc = git_status_list_new(&list, repo, &opts);
    if (rc != 0) {
        git_repository_free(repo);
        bool ok = finish_git_error(err, "git_status_list_new failed");
        git_libgit2_shutdown();
        return ok;
    }

    cJSON *files = cJSON_CreateArray();
    size_t count = git_status_list_entrycount(list);
    for (size_t i = 0; i < count; i++) {
        const git_status_entry *entry = git_status_byindex(list, i);
        if (entry->status == GIT_STATUS_CURRENT) continue;

        const char *path = NULL;
        if (entry->head_to_index) path = entry->head_to_index->new_file.path;
        else if (entry->index_to_workdir) path = entry->index_to_workdir->new_file.path;
        if (!path) continue;

        bool star;
        const char *s = status_string(entry->status, &star);
        cJSON *file = cJSON_CreateObject();
        cJSON_AddStringToObject(file, "filepath", path);
        cJSON_AddStringToObject(file, "status", s);
        cJSON_AddItemToArray(files, file);
    }
    git_status_list_free(list);
    git_repository_free(repo);
    git_libgit2_shutdown();

    cJSON *result = cJSON_CreateObject();
    cJSON_AddItemToObject(result, "files", files);
    return finish_ok(ret, result);
}

// ---------------------------------------------------------------------
// git-add
// ---------------------------------------------------------------------

bool exports_git_git_add(git_string_t *args, git_string_t *ret, git_string_t *err) {
    git_libgit2_init();
    cJSON *a = parse_args(args);
    const char *filepath = json_get_string(a, "filepath", NULL);
    if (!filepath || !*filepath) {
        cJSON_Delete(a);
        git_libgit2_shutdown();
        return finish_err(err, "missing required 'filepath' argument");
    }

    git_repository *repo;
    if (!open_repo(&repo, err)) {
        cJSON_Delete(a);
        git_libgit2_shutdown();
        return false;
    }

    git_index *index = NULL;
    int rc = git_repository_index(&index, repo);
    if (rc == 0) rc = git_index_add_bypath(index, filepath);
    if (rc == 0) rc = git_index_write(index);

    char filepath_copy[1024];
    snprintf(filepath_copy, sizeof(filepath_copy), "%s", filepath);
    cJSON_Delete(a);
    if (index) git_index_free(index);
    git_repository_free(repo);
    if (rc != 0) {
        bool ok = finish_git_error(err, "git_add failed");
        git_libgit2_shutdown();
        return ok;
    }
    git_libgit2_shutdown();

    cJSON *result = cJSON_CreateObject();
    cJSON_AddBoolToObject(result, "ok", true);
    cJSON_AddStringToObject(result, "filepath", filepath_copy);
    return finish_ok(ret, result);
}

// ---------------------------------------------------------------------
// git-commit
// ---------------------------------------------------------------------

bool exports_git_git_commit(git_string_t *args, git_string_t *ret, git_string_t *err) {
    git_libgit2_init();
    cJSON *a = parse_args(args);
    const char *message = json_get_string(a, "message", NULL);
    if (!message || !*message) {
        cJSON_Delete(a);
        git_libgit2_shutdown();
        return finish_err(err, "missing required 'message' argument");
    }

    const char *name = "agent", *email = "agent@localhost";
    cJSON *author = cJSON_GetObjectItemCaseSensitive(a, "author");
    if (cJSON_IsObject(author)) {
        const char *n = json_get_string(author, "name", NULL);
        const char *e = json_get_string(author, "email", NULL);
        if (n && *n) name = n;
        if (e && *e) email = e;
    }

    git_repository *repo;
    if (!open_repo(&repo, err)) {
        cJSON_Delete(a);
        git_libgit2_shutdown();
        return false;
    }

    git_signature *sig = NULL;
    int rc = git_signature_now(&sig, name, email);

    git_index *index = NULL;
    git_oid tree_oid, commit_oid;
    git_tree *tree = NULL;
    git_reference *head_ref = NULL;
    git_commit *parent = NULL;
    bool has_parent = false;

    if (rc == 0) rc = git_repository_index(&index, repo);
    if (rc == 0) rc = git_index_write_tree(&tree_oid, index);
    if (rc == 0) rc = git_tree_lookup(&tree, repo, &tree_oid);

    if (rc == 0) {
        int head_rc = git_repository_head(&head_ref, repo);
        if (head_rc == 0) {
            git_oid parent_oid;
            git_reference_name_to_id(&parent_oid, repo, "HEAD");
            if (git_commit_lookup(&parent, repo, &parent_oid) == 0) has_parent = true;
        }
    }

    char oid_str[GIT_OID_MAX_HEXSIZE + 1] = {0};
    if (rc == 0) {
        const git_commit *parents[1];
        parents[0] = parent;
        rc = git_commit_create(&commit_oid, repo, "HEAD", sig, sig, NULL, message, tree,
                                has_parent ? 1 : 0, has_parent ? parents : NULL);
        if (rc == 0) git_oid_tostr(oid_str, sizeof(oid_str), &commit_oid);
    }

    cJSON_Delete(a);
    if (parent) git_commit_free(parent);
    if (head_ref) git_reference_free(head_ref);
    if (tree) git_tree_free(tree);
    if (index) git_index_free(index);
    if (sig) git_signature_free(sig);
    git_repository_free(repo);

    if (rc != 0) {
        bool ok = finish_git_error(err, "git_commit failed");
        git_libgit2_shutdown();
        return ok;
    }
    git_libgit2_shutdown();

    cJSON *result = cJSON_CreateObject();
    cJSON_AddBoolToObject(result, "ok", true);
    cJSON_AddStringToObject(result, "oid", oid_str);
    return finish_ok(ret, result);
}

// ---------------------------------------------------------------------
// git-push
// ---------------------------------------------------------------------

bool exports_git_git_push(git_string_t *args, git_string_t *ret, git_string_t *err) {
    (void)args;
    libgit2_startup_networked();

    git_repository *repo;
    if (!open_repo(&repo, err)) {
        git_libgit2_shutdown();
        return false;
    }

    git_reference *head = NULL;
    int rc = git_repository_head(&head, repo);
    if (rc != 0) {
        git_repository_free(repo);
        bool ok = finish_git_error(err, "failed to resolve current branch (no commits yet?)");
        git_libgit2_shutdown();
        return ok;
    }
    const char *branch = git_reference_shorthand(head);

    char refspec_buf[600];
    snprintf(refspec_buf, sizeof(refspec_buf), "refs/heads/%s:refs/heads/%s", branch, branch);
    git_reference_free(head);

    git_remote *remote = NULL;
    rc = git_remote_lookup(&remote, repo, "origin");
    if (rc != 0) {
        const char *url = getenv("GIT_REPO_URL");
        if (!url || !*url) {
            git_repository_free(repo);
            git_libgit2_shutdown();
            return finish_err(err, "no 'origin' remote and no GIT_REPO_URL configured to push to");
        }
        rc = git_remote_create_anonymous(&remote, repo, url);
        if (rc != 0) {
            git_repository_free(repo);
            bool ok = finish_git_error(err, "failed to set up remote");
            git_libgit2_shutdown();
            return ok;
        }
    }

    git_push_options opts = GIT_PUSH_OPTIONS_INIT;
    opts.callbacks.credentials = cred_cb;
    opts.callbacks.certificate_check = certcheck_cb;

    char *refspec_ptr = refspec_buf;
    git_strarray refspecs = { &refspec_ptr, 1 };
    rc = git_remote_push(remote, &refspecs, &opts);

    git_remote_free(remote);
    git_repository_free(repo);
    if (rc != 0) {
        bool ok = finish_git_error(err, "git_push failed");
        git_libgit2_shutdown();
        return ok;
    }
    git_libgit2_shutdown();

    cJSON *result = cJSON_CreateObject();
    cJSON_AddBoolToObject(result, "ok", true);
    return finish_ok(ret, result);
}

// ---------------------------------------------------------------------
// git-log
// ---------------------------------------------------------------------

bool exports_git_git_log(git_string_t *args, git_string_t *ret, git_string_t *err) {
    git_libgit2_init();
    cJSON *a = parse_args(args);
    int depth = json_get_int(a, "depth", 10);
    cJSON_Delete(a);
    if (depth <= 0) depth = 10;

    git_repository *repo;
    if (!open_repo(&repo, err)) {
        git_libgit2_shutdown();
        return false;
    }

    git_revwalk *walk = NULL;
    int rc = git_revwalk_new(&walk, repo);
    if (rc == 0) rc = git_revwalk_push_head(walk);
    if (rc != 0) {
        if (walk) git_revwalk_free(walk);
        git_repository_free(repo);
        bool ok = finish_git_error(err, "git_log failed");
        git_libgit2_shutdown();
        return ok;
    }

    cJSON *commits = cJSON_CreateArray();
    git_oid oid;
    int n = 0;
    while (n < depth && git_revwalk_next(&oid, walk) == 0) {
        git_commit *commit = NULL;
        if (git_commit_lookup(&commit, repo, &oid) != 0) continue;

        char oid_str[GIT_OID_MAX_HEXSIZE + 1] = {0};
        git_oid_tostr(oid_str, sizeof(oid_str), &oid);
        const git_signature *author = git_commit_author(commit);

        cJSON *row = cJSON_CreateObject();
        cJSON_AddStringToObject(row, "oid", oid_str);
        cJSON_AddStringToObject(row, "message", git_commit_message(commit));
        cJSON *author_obj = cJSON_CreateObject();
        cJSON_AddStringToObject(author_obj, "name", author ? author->name : "");
        cJSON_AddStringToObject(author_obj, "email", author ? author->email : "");
        cJSON_AddItemToObject(row, "author", author_obj);
        cJSON_AddItemToArray(commits, row);

        git_commit_free(commit);
        n++;
    }

    git_revwalk_free(walk);
    git_repository_free(repo);
    git_libgit2_shutdown();

    cJSON *result = cJSON_CreateObject();
    cJSON_AddItemToObject(result, "commits", commits);
    return finish_ok(ret, result);
}

// ---------------------------------------------------------------------
// git-diff
// ---------------------------------------------------------------------

static const char *delta_change_string(git_delta_t status) {
    switch (status) {
        case GIT_DELTA_ADDED:
        case GIT_DELTA_UNTRACKED:
            return "added";
        case GIT_DELTA_DELETED:
            return "deleted";
        case GIT_DELTA_RENAMED:
            return "renamed";
        case GIT_DELTA_TYPECHANGE:
            return "typechange";
        default:
            return "modified";
    }
}

bool exports_git_git_diff(git_string_t *args, git_string_t *ret, git_string_t *err) {
    (void)args;
    git_libgit2_init();

    git_repository *repo;
    if (!open_repo(&repo, err)) {
        git_libgit2_shutdown();
        return false;
    }

    git_tree *head_tree = NULL;
    git_object *head_obj = NULL;
    if (git_revparse_single(&head_obj, repo, "HEAD^{tree}") == 0) {
        head_tree = (git_tree *)head_obj;
    }

    git_diff_options opts = GIT_DIFF_OPTIONS_INIT;
    // SHOW_UNTRACKED_CONTENT: without it, a new/untracked file is reported
    // as an "added" delta with no hunks at all (patch comes back empty) --
    // libgit2 only reads the file's actual content into the diff when asked.
    opts.flags = GIT_DIFF_INCLUDE_UNTRACKED | GIT_DIFF_RECURSE_UNTRACKED_DIRS | GIT_DIFF_SHOW_UNTRACKED_CONTENT;

    git_diff *diff = NULL;
    int rc = git_diff_tree_to_workdir_with_index(&diff, repo, head_tree, &opts);
    if (rc != 0) {
        if (head_tree) git_tree_free(head_tree);
        git_repository_free(repo);
        bool ok = finish_git_error(err, "git_diff failed");
        git_libgit2_shutdown();
        return ok;
    }

    cJSON *files = cJSON_CreateArray();
    size_t count = git_diff_num_deltas(diff);
    for (size_t i = 0; i < count; i++) {
        const git_diff_delta *delta = git_diff_get_delta(diff, i);
        const char *path = delta->new_file.path ? delta->new_file.path : delta->old_file.path;
        bool binary = (delta->flags & GIT_DIFF_FLAG_BINARY) != 0;

        cJSON *file = cJSON_CreateObject();
        cJSON_AddStringToObject(file, "filepath", path);
        cJSON_AddStringToObject(file, "change", delta_change_string(delta->status));
        if (binary) {
            cJSON_AddBoolToObject(file, "binary", true);
        } else {
            git_patch *patch = NULL;
            if (git_patch_from_diff(&patch, diff, i) == 0 && patch) {
                git_buf buf = {0};
                if (git_patch_to_buf(&buf, patch) == 0 && buf.ptr) {
                    cJSON_AddStringToObject(file, "patch", buf.ptr);
                }
                git_buf_dispose(&buf);
                git_patch_free(patch);
            }
        }
        cJSON_AddItemToArray(files, file);
    }

    git_diff_free(diff);
    if (head_tree) git_tree_free(head_tree);
    git_repository_free(repo);
    git_libgit2_shutdown();

    cJSON *result = cJSON_CreateObject();
    cJSON_AddItemToObject(result, "files", files);
    return finish_ok(ret, result);
}

// ---------------------------------------------------------------------
// git-branch
//
// Listing only: creating and switching are git-checkout's job, and deleting
// isn't exposed at all (see tool.json). That split is the point -- "let the
// agent see which branches exist" is grantable without also granting "move
// the working tree onto a different one", the same per-tool permission
// reasoning that keeps the `github` bundle fine-grained.
// ---------------------------------------------------------------------

bool exports_git_git_branch(git_string_t *args, git_string_t *ret, git_string_t *err) {
    git_libgit2_init();
    cJSON *a = parse_args(args);
    bool include_remote = json_get_bool(a, "remote", false);
    cJSON_Delete(a);

    git_repository *repo;
    if (!open_repo(&repo, err)) {
        git_libgit2_shutdown();
        return false;
    }

    git_branch_iterator *iter = NULL;
    int rc = git_branch_iterator_new(&iter, repo, include_remote ? GIT_BRANCH_ALL : GIT_BRANCH_LOCAL);
    if (rc != 0) {
        git_repository_free(repo);
        bool ok = finish_git_error(err, "git_branch failed");
        git_libgit2_shutdown();
        return ok;
    }

    cJSON *branches = cJSON_CreateArray();
    char current[512] = {0};
    git_reference *ref = NULL;
    git_branch_t kind;
    while (git_branch_next(&ref, &kind, iter) == 0) {
        const char *name = NULL;
        if (git_branch_name(&name, ref) == 0 && name) {
            bool is_current = kind == GIT_BRANCH_LOCAL && git_branch_is_head(ref) == 1;
            if (is_current) snprintf(current, sizeof(current), "%s", name);

            cJSON *row = cJSON_CreateObject();
            cJSON_AddStringToObject(row, "name", name);
            cJSON_AddBoolToObject(row, "remote", kind == GIT_BRANCH_REMOTE);
            cJSON_AddBoolToObject(row, "current", is_current);
            // NULL for a symbolic ref -- refs/remotes/origin/HEAD is one, and
            // it points at another entry already in this list, so report the
            // branch without an oid rather than resolving to a duplicate.
            const git_oid *target = git_reference_target(ref);
            if (target) {
                char oid_str[GIT_OID_MAX_HEXSIZE + 1] = {0};
                git_oid_tostr(oid_str, sizeof(oid_str), target);
                cJSON_AddStringToObject(row, "oid", oid_str);
            }
            cJSON_AddItemToArray(branches, row);
        }
        git_reference_free(ref);
    }
    git_branch_iterator_free(iter);

    // Nothing claimed HEAD: either it's detached (pointing straight at a
    // commit) or unborn (a branch with no commit on it yet). Worth telling
    // apart from being on a branch, since a commit made from a detached HEAD
    // lands on no branch and git-push would have nothing to push.
    bool detached = current[0] == '\0' && git_repository_head_detached(repo) == 1;
    git_repository_free(repo);
    git_libgit2_shutdown();

    cJSON *result = cJSON_CreateObject();
    cJSON_AddItemToObject(result, "branches", branches);
    if (current[0]) cJSON_AddStringToObject(result, "current", current);
    if (detached) cJSON_AddBoolToObject(result, "detached", true);
    return finish_ok(ret, result);
}

// ---------------------------------------------------------------------
// git-checkout
//
// Switches the working tree onto another branch, creating it first when
// 'create' is set (`git checkout -b`). Two behaviours match what real git
// does, because an agent working from a fresh clone hits both immediately:
//
//   - A branch that exists only on the remote is materialised as a local
//     branch tracking it, the DWIM `git checkout <name>` already performs.
//     Against 'origin' specifically, the same remote git-push hardcodes.
//   - The checkout is GIT_CHECKOUT_SAFE, so a switch that would discard
//     uncommitted work fails with a conflict instead. There is deliberately
//     no 'force' escape hatch: the recovery ("commit or stage it first") is
//     something the model can carry out, whereas an overwritten edit is the
//     one failure here nothing can undo -- the workspace is the only copy.
// ---------------------------------------------------------------------

bool exports_git_git_checkout(git_string_t *args, git_string_t *ret, git_string_t *err) {
    git_libgit2_init();
    cJSON *a = parse_args(args);
    const char *branch_arg = json_get_string(a, "branch", NULL);
    if (!branch_arg || !*branch_arg) {
        cJSON_Delete(a);
        git_libgit2_shutdown();
        return finish_err(err, "missing required 'branch' argument");
    }
    bool create = json_get_bool(a, "create", false);
    // Every string used past this point is copied out of `a` first, for the
    // same reason git-add copies its filepath: the result JSON is built long
    // after cJSON_Delete(a) invalidates anything pointing into it.
    char branch[512];
    snprintf(branch, sizeof(branch), "%s", branch_arg);
    char start_point[512] = {0};
    const char *start_point_arg = json_get_string(a, "start_point", NULL);
    if (start_point_arg && *start_point_arg) snprintf(start_point, sizeof(start_point), "%s", start_point_arg);
    cJSON_Delete(a);

    // "origin/feature" and "feature" name the same local branch to switch
    // to; only the remote-tracking lookup below cares which form was used.
    const char *local_name = branch;
    if (strncmp(branch, "origin/", 7) == 0) local_name += 7;
    if (!*local_name) {
        git_libgit2_shutdown();
        return finish_err(err, "invalid 'branch' argument: a remote prefix alone doesn't name a branch");
    }
    char remote_name[600];
    snprintf(remote_name, sizeof(remote_name), "origin/%s", local_name);

    git_repository *repo;
    if (!open_repo(&repo, err)) {
        git_libgit2_shutdown();
        return false;
    }

    // Read before HEAD moves, so the result reports the switch as a pair
    // rather than just its destination.
    char previous[512] = {0};
    git_reference *head = NULL;
    if (git_repository_head(&head, repo) == 0) {
        const char *shorthand = git_reference_shorthand(head);
        if (shorthand) snprintf(previous, sizeof(previous), "%s", shorthand);
        git_reference_free(head);
    }

    git_reference *branch_ref = NULL;
    bool existed = git_branch_lookup(&branch_ref, repo, local_name, GIT_BRANCH_LOCAL) == 0;
    bool created = false;
    int rc = 0;

    if (existed && create) {
        // Real git refuses this too. Succeeding quietly would be worse than
        // it looks: 'start_point' would have been silently ignored, leaving
        // the agent committing onto a branch it thinks it just branched off
        // somewhere else.
        git_reference_free(branch_ref);
        git_repository_free(repo);
        git_libgit2_shutdown();
        char buf[700];
        snprintf(buf, sizeof(buf),
            "branch '%s' already exists: call this tool again without 'create' to switch to it",
            local_name);
        return finish_err(err, buf);
    }

    if (!existed && create) {
        git_object *start = NULL;
        git_object *start_commit = NULL;
        rc = git_revparse_single(&start, repo, start_point[0] ? start_point : "HEAD");
        if (rc == 0) rc = git_object_peel(&start_commit, start, GIT_OBJECT_COMMIT);
        if (rc == 0) {
            rc = git_branch_create(&branch_ref, repo, local_name, (const git_commit *)start_commit, 0);
            created = rc == 0;
        }
        if (start_commit) git_object_free(start_commit);
        if (start) git_object_free(start);
        if (rc != 0) {
            git_repository_free(repo);
            bool ok = finish_git_error(err,
                start_point[0] ? "failed to create branch at 'start_point'" : "failed to create branch");
            git_libgit2_shutdown();
            return ok;
        }
    }

    if (!existed && !create) {
        // No local branch by that name -- try the remote-tracking one before
        // giving up, which is the case every "work on the branch the PR is
        // on" flow starts from.
        git_reference *remote_ref = NULL;
        if (git_branch_lookup(&remote_ref, repo, remote_name, GIT_BRANCH_REMOTE) != 0) {
            git_repository_free(repo);
            git_libgit2_shutdown();
            char buf[700];
            snprintf(buf, sizeof(buf),
                "no branch '%s' locally or on origin: pass 'create': true to start one",
                local_name);
            return finish_err(err, buf);
        }
        git_object *remote_commit = NULL;
        rc = git_reference_peel(&remote_commit, remote_ref, GIT_OBJECT_COMMIT);
        if (rc == 0) {
            rc = git_branch_create(&branch_ref, repo, local_name, (const git_commit *)remote_commit, 0);
            created = rc == 0;
        }
        // git_branch_create sets no tracking config of its own. Failing to
        // record it isn't worth failing the checkout over -- the branch and
        // its commits are already correct, and git-push names the branch
        // explicitly rather than following upstream.
        if (rc == 0) git_branch_set_upstream(branch_ref, remote_name);
        if (remote_commit) git_object_free(remote_commit);
        git_reference_free(remote_ref);
        if (rc != 0) {
            git_repository_free(repo);
            bool ok = finish_git_error(err, "failed to create a local branch from origin");
            git_libgit2_shutdown();
            return ok;
        }
    }

    // Reported for a pre-existing branch as well as a just-created one, so
    // the shape of the result doesn't depend on which path got here.
    char tracking[600] = {0};
    git_reference *upstream = NULL;
    if (git_branch_upstream(&upstream, branch_ref) == 0) {
        const char *upstream_name = NULL;
        if (git_branch_name(&upstream_name, upstream) == 0 && upstream_name) {
            snprintf(tracking, sizeof(tracking), "%s", upstream_name);
        }
        git_reference_free(upstream);
    }

    git_object *target = NULL;
    rc = git_reference_peel(&target, branch_ref, GIT_OBJECT_TREE);
    if (rc == 0) {
        git_checkout_options co = GIT_CHECKOUT_OPTIONS_INIT;
        co.checkout_strategy = GIT_CHECKOUT_SAFE;
        rc = git_checkout_tree(repo, target, &co);
    }
    if (rc == 0) rc = git_repository_set_head(repo, git_reference_name(branch_ref));
    if (target) git_object_free(target);

    // Formatted here rather than through finish_git_error() below, because
    // the rollback that follows makes further libgit2 calls of its own --
    // whatever they leave in the thread's error state would otherwise
    // replace the conflict message that actually explains the failure.
    char failure[600] = {0};
    if (rc != 0) {
        const git_error *e = git_error_last();
        snprintf(failure, sizeof(failure), "git_checkout failed: %s", e ? e->message : "unknown error");
        // A branch created above but never switched onto would leave the call
        // half-applied: the next attempt would hit "already exists" and
        // refuse to create it, a confusing way to learn the checkout
        // conflicted. Roll it back so a failure leaves the repo as found.
        if (created) git_branch_delete(branch_ref);
    }
    git_reference_free(branch_ref);
    git_repository_free(repo);

    if (failure[0]) {
        git_libgit2_shutdown();
        return finish_err(err, failure);
    }
    git_libgit2_shutdown();

    cJSON *result = cJSON_CreateObject();
    cJSON_AddBoolToObject(result, "ok", true);
    cJSON_AddStringToObject(result, "branch", local_name);
    cJSON_AddBoolToObject(result, "created", created);
    if (previous[0]) cJSON_AddStringToObject(result, "previous", previous);
    if (tracking[0]) cJSON_AddStringToObject(result, "tracking", tracking);
    return finish_ok(ret, result);
}
