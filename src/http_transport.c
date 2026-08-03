// Git over HTTP(S) for wasm32-wasip2 -- a libgit2 smart subtransport that
// speaks git's smart-HTTP protocol over `wasi:http/outgoing-handler` instead
// of over a socket + in-guest TLS stack. See docs/git-http-transport.md for
// the full rationale; the short version is that the host already terminates
// TLS with a real, maintained trust store (wasmtime-wasi-http's
// default_send_request), so compiling a TLS backend into this component
// would mean embedding a CA bundle here and owning its staleness, plus
// paying wasm's bulk-crypto cost on every clone -- a cost already measured
// and patched around on the SSH path (patches/010, /013).
//
// libgit2 is therefore still built with USE_HTTPS=OFF. This registers
// against its `custom_transports` vector, which transport_find_by_url()
// consults *before* the builtin table, so nothing about the working SSH
// path is rebuilt or re-linked.
//
// The subtransport declares rpc=1 (stateless request/response), so libgit2's
// smart transport owns all pkt-line framing and every exchange is a complete
// request followed by a complete response -- meaning wasi:http 0.2's lack of
// full-duplex body streaming is not a constraint here. Each of the four
// services below is one HTTP round trip.

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <git2.h>
#include <git2/sys/transport.h>

#include "git.h"
#include "http_transport.h"

// See main.c -- real exported symbol, just not in the public headers.
extern void git_error_set(int error_class, const char *fmt, ...);

#define MAX_REDIRECTS 7
// WASI output-streams reject a blocking-write-and-flush larger than this.
#define WRITE_CHUNK 4096
#define READ_CHUNK 65536

// ---------------------------------------------------------------------
// Growable byte buffer
// ---------------------------------------------------------------------

typedef struct {
    unsigned char *ptr;
    size_t len;
    size_t cap;
} buf_t;

static int buf_append(buf_t *b, const void *data, size_t len) {
    if (len == 0) return 0;
    if (b->len + len > b->cap) {
        size_t cap = b->cap ? b->cap : 8192;
        while (cap < b->len + len) cap *= 2;
        unsigned char *p = realloc(b->ptr, cap);
        if (!p) return -1;
        b->ptr = p;
        b->cap = cap;
    }
    memcpy(b->ptr + b->len, data, len);
    b->len += len;
    return 0;
}

static void buf_free(buf_t *b) {
    free(b->ptr);
    b->ptr = NULL;
    b->len = b->cap = 0;
}

// ---------------------------------------------------------------------
// URL parsing
//
// Only what git remotes actually need: scheme://[userinfo@]host[:port]/path.
// libgit2's own git_net_url_parse would do, but it lives in src/util and
// isn't in the public headers -- redeclaring its struct here would be a
// silent-breakage risk across vendored bumps, and this is 60 lines.
// ---------------------------------------------------------------------

typedef struct {
    bool https;
    char *userinfo; // NULL if absent; raw "user" or "user:pass"
    char *host;     // no brackets for IPv6
    char *port;     // NULL if default for the scheme
    char *path;     // always starts with '/'
} url_t;

static void url_free(url_t *u) {
    free(u->userinfo);
    free(u->host);
    free(u->port);
    free(u->path);
    memset(u, 0, sizeof(*u));
}

static char *dup_n(const char *s, size_t n) {
    char *p = malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

// git_error_set for a message that has to name a URL. Always goes through
// the scrubber: libgit2 errors surface to the model and into logs, and an
// HTTP(S) remote may legitimately carry its token inline in the userinfo.
// (Declared in http_transport.h, defined below.)
static void error_url(const char *message, const char *url) {
    char *safe = hayward_url_scrub_userinfo(url);
    git_error_set(GIT_ERROR_NET, "%s: %s", message, safe ? safe : "<url>");
    free(safe);
}

static int url_parse(url_t *out, const char *url) {
    memset(out, 0, sizeof(*out));

    const char *rest;
    if (strncmp(url, "https://", 8) == 0) {
        out->https = true;
        rest = url + 8;
    } else if (strncmp(url, "http://", 7) == 0) {
        out->https = false;
        rest = url + 7;
    } else {
        error_url("not an HTTP(S) URL", url);
        return -1;
    }

    const char *slash = strchr(rest, '/');
    size_t authority_len = slash ? (size_t)(slash - rest) : strlen(rest);
    if (authority_len == 0) {
        error_url("URL has no host", url);
        return -1;
    }

    // Last '@' wins: a password may itself contain '@'.
    const char *at = NULL;
    for (size_t i = 0; i < authority_len; i++)
        if (rest[i] == '@') at = rest + i;

    const char *hostport = rest;
    size_t hostport_len = authority_len;
    if (at) {
        out->userinfo = dup_n(rest, (size_t)(at - rest));
        if (!out->userinfo) goto oom;
        hostport = at + 1;
        hostport_len = authority_len - (size_t)(at - rest) - 1;
    }

    // IPv6 literals are bracketed, and their colons are not port separators.
    const char *colon = NULL;
    if (hostport_len > 0 && hostport[0] == '[') {
        const char *close = memchr(hostport, ']', hostport_len);
        if (!close) {
            error_url("malformed IPv6 host in URL", url);
            return -1;
        }
        out->host = dup_n(hostport + 1, (size_t)(close - hostport - 1));
        if (!out->host) goto oom;
        if ((size_t)(close - hostport) + 1 < hostport_len && close[1] == ':')
            colon = close + 1;
    } else {
        colon = memchr(hostport, ':', hostport_len);
        size_t host_len = colon ? (size_t)(colon - hostport) : hostport_len;
        out->host = dup_n(hostport, host_len);
        if (!out->host) goto oom;
    }

    if (colon) {
        size_t off = (size_t)(colon - hostport) + 1;
        out->port = dup_n(colon + 1, hostport_len - off);
        if (!out->port) goto oom;
        // Normalizing the default port away matters: ScopedHttpHooks denies a
        // request whose authority carries no port when allowedPorts is set,
        // so the authority we build must look like every other tool's.
        if ((out->https && strcmp(out->port, "443") == 0) ||
            (!out->https && strcmp(out->port, "80") == 0)) {
            free(out->port);
            out->port = NULL;
        }
    }

    out->path = slash ? dup_n(slash, strlen(slash)) : dup_n("/", 1);
    if (!out->path) goto oom;
    return 0;

oom:
    url_free(out);
    git_error_set(GIT_ERROR_NOMEMORY, "out of memory parsing URL");
    return -1;
}

// "host" or "host:port" -- what wasi:http wants as the authority, and what
// the host's scope check matches against. An IPv6 literal is stored
// unbracketed (that's the form a scope's allowedHosts entry would carry) but
// has to go back into brackets here, or its own colons are indistinguishable
// from the port separator.
static char *url_authority(const url_t *u) {
    bool ipv6 = strchr(u->host, ':') != NULL;
    size_t n = strlen(u->host) + (ipv6 ? 2 : 0) + (u->port ? strlen(u->port) + 1 : 0) + 1;
    char *s = malloc(n);
    if (!s) return NULL;
    if (u->port) snprintf(s, n, ipv6 ? "[%s]:%s" : "%s:%s", u->host, u->port);
    else snprintf(s, n, ipv6 ? "[%s]" : "%s", u->host);
    return s;
}

char *hayward_url_scrub_userinfo(const char *url) {
    const char *sep = strstr(url, "://");
    if (!sep) return dup_n(url, strlen(url));

    const char *authority = sep + 3;
    const char *slash = strchr(authority, '/');
    size_t authority_len = slash ? (size_t)(slash - authority) : strlen(authority);

    const char *at = NULL;
    for (size_t i = 0; i < authority_len; i++)
        if (authority[i] == '@') at = authority + i;
    if (!at) return dup_n(url, strlen(url));

    // Keep the username (useful in a trace, not a secret), drop anything
    // after the first ':' (the password/token), and mark the elision so a
    // reader can tell a credential was present.
    size_t user_len = 0;
    while (authority + user_len < at && authority[user_len] != ':') user_len++;
    bool had_secret = (authority + user_len) < at;

    size_t prefix = (size_t)(authority - url);
    size_t tail_off = (size_t)(at - url);
    size_t n = prefix + user_len + (had_secret ? 5 : 0) + strlen(url + tail_off) + 1;
    char *s = malloc(n);
    if (!s) return NULL;

    size_t o = 0;
    memcpy(s + o, url, prefix); o += prefix;
    memcpy(s + o, authority, user_len); o += user_len;
    if (had_secret) { memcpy(s + o, ":***", 4); o += 4; }
    strcpy(s + o, url + tail_off);
    return s;
}

// ---------------------------------------------------------------------
// Credentials
//
// Auth is a preemptive Authorization header rather than a git_credential
// flowing through cred_cb: this subtransport builds every request anyway, so
// going through libgit2's 401-challenge negotiation would be strictly more
// code for the same result -- and it keeps cred_cb (main.c) purely about SSH.
// Anonymous HTTP(S) needs no configuration at all, unlike SSH.
// ---------------------------------------------------------------------

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *base64_encode(const unsigned char *in, size_t len) {
    char *out = malloc(((len + 2) / 3) * 4 + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        unsigned int v = (unsigned int)in[i] << 16;
        if (i + 1 < len) v |= (unsigned int)in[i + 1] << 8;
        if (i + 2 < len) v |= (unsigned int)in[i + 2];
        out[o++] = B64[(v >> 18) & 0x3F];
        out[o++] = B64[(v >> 12) & 0x3F];
        out[o++] = (i + 1 < len) ? B64[(v >> 6) & 0x3F] : '=';
        out[o++] = (i + 2 < len) ? B64[v & 0x3F] : '=';
    }
    out[o] = '\0';
    return out;
}

// Builds "Basic <base64>" from GIT_HTTP_TOKEN (or the URL's own userinfo),
// or returns NULL when no credential is configured -- which is a normal,
// supported state, not an error. `*is_cleartext_violation` is set when a
// credential exists but the scheme is plain http and the operator hasn't
// opted in.
static char *build_authorization(const url_t *u, bool *is_cleartext_violation) {
    *is_cleartext_violation = false;

    const char *token = getenv("GIT_HTTP_TOKEN");
    char *pair = NULL;

    if (token && *token) {
        // Any non-empty username works with a PAT on GitHub and GitLab;
        // Bitbucket wants the real account name, hence GIT_HTTP_USERNAME.
        const char *user = getenv("GIT_HTTP_USERNAME");
        if (!user || !*user) user = "git";
        size_t n = strlen(user) + strlen(token) + 2;
        pair = malloc(n);
        if (!pair) return NULL;
        snprintf(pair, n, "%s:%s", user, token);
    } else if (u->userinfo && *u->userinfo) {
        pair = dup_n(u->userinfo, strlen(u->userinfo));
        if (!pair) return NULL;
    } else {
        return NULL;
    }

    if (!u->https) {
        const char *allow = getenv("GIT_HTTP_ALLOW_CLEARTEXT_CREDENTIALS");
        if (!(allow && strcmp(allow, "true") == 0)) {
            free(pair);
            *is_cleartext_violation = true;
            return NULL;
        }
    }

    char *b64 = base64_encode((const unsigned char *)pair, strlen(pair));
    // The plaintext pair is a live credential; don't leave it in freed heap.
    memset(pair, 0, strlen(pair));
    free(pair);
    if (!b64) return NULL;

    size_t n = strlen(b64) + 7;
    char *header = malloc(n);
    if (!header) { free(b64); return NULL; }
    snprintf(header, n, "Basic %s", b64);
    free(b64);
    return header;
}

// ---------------------------------------------------------------------
// Services -- one HTTP round trip each, mirroring libgit2's own http.c so
// the wire protocol is identical to what every git server already expects.
// ---------------------------------------------------------------------

typedef struct {
    const char *suffix;
    bool post;
    const char *request_type;
    const char *response_type;
} service_def;

static const service_def SERVICES[] = {
    [GIT_SERVICE_UPLOADPACK_LS] = {
        "/info/refs?service=git-upload-pack", false,
        NULL, "application/x-git-upload-pack-advertisement" },
    [GIT_SERVICE_UPLOADPACK] = {
        "/git-upload-pack", true,
        "application/x-git-upload-pack-request", "application/x-git-upload-pack-result" },
    [GIT_SERVICE_RECEIVEPACK_LS] = {
        "/info/refs?service=git-receive-pack", false,
        NULL, "application/x-git-receive-pack-advertisement" },
    [GIT_SERVICE_RECEIVEPACK] = {
        "/git-receive-pack", true,
        "application/x-git-receive-pack-request", "application/x-git-receive-pack-result" },
};

// ---------------------------------------------------------------------
// Subtransport + stream state
// ---------------------------------------------------------------------

typedef struct {
    git_smart_subtransport parent;
    git_transport *owner;
    // What libgit2 asked for, untouched -- the key for "is this still the
    // same connection?" (see subtransport_action).
    char *requested_url;
    // Effective base URL: an LS redirect rewrites this so the follow-up POST
    // lands on the redirected host, exactly as libgit2's own http transport
    // does via git_net_url_apply_redirect.
    char *base_url;
} http_subtransport;

typedef struct {
    git_smart_subtransport_stream parent;
    http_subtransport *owner;
    const service_def *service;

    buf_t request; // libgit2 writes the whole request before reading (rpc)
    bool sent;

    bool have_response;
    wasi_http_types_own_incoming_response_t response;
    wasi_http_types_own_incoming_body_t body;
    wasi_io_streams_own_input_stream_t in;

    buf_t pending; // response bytes read but not yet handed to libgit2
    size_t pending_off;
} http_stream;

// ---------------------------------------------------------------------
// wasi:http plumbing
// ---------------------------------------------------------------------

static void set_string(git_string_t *s, const char *v) {
    s->ptr = (uint8_t *)v;
    s->len = strlen(v);
}

static bool append_header(wasi_http_types_borrow_fields_t fields, const char *name, const char *value) {
    wasi_http_types_field_name_t n;
    wasi_http_types_field_value_t v;
    wasi_http_types_header_error_t err;
    set_string(&n, name);
    v.ptr = (uint8_t *)value;
    v.len = strlen(value);
    return wasi_http_types_method_fields_append(fields, &n, &v, &err);
}

static const char *http_error_message(const wasi_http_types_error_code_t *code) {
    switch (code->tag) {
    case WASI_HTTP_TYPES_ERROR_CODE_CONNECTION_REFUSED:
        // Overwhelmingly the scope check rather than a real refusal:
        // ScopedHttpHooks answers a disallowed host with exactly this.
        return "connection refused -- the host may not be permitted by this "
               "tool's http-client scope (check allowedHosts, and note that "
               "setting allowedPorts denies URLs with no explicit port)";
    case WASI_HTTP_TYPES_ERROR_CODE_DNS_ERROR:
        return "DNS resolution failed";
    case WASI_HTTP_TYPES_ERROR_CODE_TLS_PROTOCOL_ERROR:
        return "TLS protocol error";
    case WASI_HTTP_TYPES_ERROR_CODE_TLS_CERTIFICATE_ERROR:
        return "TLS certificate error -- the server's certificate was not "
               "trusted by the host's TLS stack";
    case WASI_HTTP_TYPES_ERROR_CODE_TLS_ALERT_RECEIVED:
        return "TLS alert received";
    default:
        return "HTTP request failed";
    }
}

// Reads a single-valued response header, or NULL. Caller frees.
static char *response_header(wasi_http_types_borrow_incoming_response_t response, const char *name) {
    wasi_http_types_own_headers_t headers = wasi_http_types_method_incoming_response_headers(response);
    wasi_http_types_field_name_t n;
    wasi_http_types_list_field_value_t values;
    set_string(&n, name);
    wasi_http_types_method_fields_get(wasi_http_types_borrow_fields(headers), &n, &values);

    char *out = NULL;
    if (values.len > 0) out = dup_n((const char *)values.ptr[0].ptr, values.ptr[0].len);

    wasi_http_types_list_field_value_free(&values);
    wasi_http_types_fields_drop_own(headers);
    return out;
}

// One HTTP round trip. On success `*out_response` owns the response.
static int do_request(
    http_stream *s,
    const char *url,
    wasi_http_types_own_incoming_response_t *out_response,
    uint16_t *out_status)
{
    url_t u;
    if (url_parse(&u, url) < 0) return -1;

    bool cleartext_violation = false;
    char *authorization = build_authorization(&u, &cleartext_violation);
    if (cleartext_violation) {
        // Note the ordering: the host has to be read before url_free, and the
        // message must never fall back to interpolating `url` -- the very
        // case that triggers this branch can be an inline credential
        // (http://user:token@host/...), which would then be echoed straight
        // back to the model in an error string.
        git_error_set(GIT_ERROR_NET,
            "refusing to send credentials over plain http:// to '%s' -- they would "
            "cross the network in the clear. Use an https:// URL, or set "
            "GIT_HTTP_ALLOW_CLEARTEXT_CREDENTIALS to \"true\" if this is a trusted "
            "network and you accept the risk. (Anonymous http:// needs no opt-in.)",
            u.host);
        url_free(&u);
        return -1;
    }

    char *authority = url_authority(&u);
    if (!authority) {
        url_free(&u);
        git_error_set(GIT_ERROR_NOMEMORY, "out of memory building request");
        free(authorization);
        return -1;
    }

    wasi_http_types_own_fields_t fields = wasi_http_types_constructor_fields();
    wasi_http_types_borrow_fields_t bfields = wasi_http_types_borrow_fields(fields);

    bool ok = true;
    ok = ok && append_header(bfields, "user-agent", "git/2.0 (libgit2; hayward-wasi-http)");
    ok = ok && append_header(bfields, "accept", s->service->response_type);
    if (authorization) ok = ok && append_header(bfields, "authorization", authorization);

    char content_length[32];
    if (s->service->post) {
        snprintf(content_length, sizeof(content_length), "%zu", s->request.len);
        ok = ok && append_header(bfields, "content-type", s->service->request_type);
        ok = ok && append_header(bfields, "content-length", content_length);
    }

    if (authorization) {
        memset(authorization, 0, strlen(authorization));
        free(authorization);
    }

    if (!ok) {
        wasi_http_types_fields_drop_own(fields);
        free(authority);
        url_free(&u);
        git_error_set(GIT_ERROR_NET, "failed to build request headers");
        return -1;
    }

    wasi_http_types_own_outgoing_request_t request = wasi_http_types_constructor_outgoing_request(fields);
    wasi_http_types_borrow_outgoing_request_t brequest = wasi_http_types_borrow_outgoing_request(request);

    wasi_http_types_method_t method;
    method.tag = s->service->post ? WASI_HTTP_TYPES_METHOD_POST : WASI_HTTP_TYPES_METHOD_GET;
    wasi_http_types_method_outgoing_request_set_method(brequest, &method);

    wasi_http_types_scheme_t scheme;
    scheme.tag = u.https ? WASI_HTTP_TYPES_SCHEME_HTTPS : WASI_HTTP_TYPES_SCHEME_HTTP;
    wasi_http_types_method_outgoing_request_set_scheme(brequest, &scheme);

    git_string_t authority_s;
    set_string(&authority_s, authority);
    wasi_http_types_method_outgoing_request_set_authority(brequest, &authority_s);

    git_string_t path_s;
    set_string(&path_s, u.path);
    wasi_http_types_method_outgoing_request_set_path_with_query(brequest, &path_s);

    // The body handle must be taken before `handle` consumes the request.
    wasi_http_types_own_outgoing_body_t out_body;
    if (!wasi_http_types_method_outgoing_request_body(brequest, &out_body)) {
        wasi_http_types_outgoing_request_drop_own(request);
        free(authority);
        url_free(&u);
        git_error_set(GIT_ERROR_NET, "failed to acquire request body");
        return -1;
    }

    wasi_http_outgoing_handler_own_future_incoming_response_t future;
    wasi_http_outgoing_handler_error_code_t send_err;
    if (!wasi_http_outgoing_handler_handle(request, NULL, &future, &send_err)) {
        wasi_http_types_outgoing_body_drop_own(out_body);
        git_error_set(GIT_ERROR_NET, "%s (%s)", http_error_message(&send_err), authority);
        free(authority);
        url_free(&u);
        return -1;
    }

    // Body is written after `handle` so the host is already draining it.
    if (s->service->post && s->request.len > 0) {
        wasi_http_types_own_output_stream_t body_stream;
        if (!wasi_http_types_method_outgoing_body_write(wasi_http_types_borrow_outgoing_body(out_body), &body_stream)) {
            wasi_http_types_outgoing_body_drop_own(out_body);
            wasi_http_types_future_incoming_response_drop_own(future);
            free(authority);
            url_free(&u);
            git_error_set(GIT_ERROR_NET, "failed to open request body stream");
            return -1;
        }

        wasi_io_streams_borrow_output_stream_t bstream = wasi_io_streams_borrow_output_stream(body_stream);
        size_t off = 0;
        while (off < s->request.len) {
            size_t n = s->request.len - off;
            if (n > WRITE_CHUNK) n = WRITE_CHUNK;
            git_list_u8_t chunk = { s->request.ptr + off, n };
            wasi_io_streams_stream_error_t werr;
            if (!wasi_io_streams_method_output_stream_blocking_write_and_flush(bstream, &chunk, &werr)) {
                wasi_io_streams_output_stream_drop_own(body_stream);
                wasi_http_types_outgoing_body_drop_own(out_body);
                wasi_http_types_future_incoming_response_drop_own(future);
                free(authority);
                url_free(&u);
                git_error_set(GIT_ERROR_NET, "failed writing request body");
                return -1;
            }
            off += n;
        }
        wasi_io_streams_output_stream_drop_own(body_stream);
    }

    wasi_http_types_error_code_t finish_err;
    wasi_http_types_static_outgoing_body_finish(out_body, NULL, &finish_err);

    // Block until the response head arrives.
    wasi_http_types_result_result_own_incoming_response_error_code_void_t result;
    while (!wasi_http_types_method_future_incoming_response_get(
               wasi_http_types_borrow_future_incoming_response(future), &result)) {
        wasi_io_poll_own_pollable_t p = wasi_http_types_method_future_incoming_response_subscribe(
            wasi_http_types_borrow_future_incoming_response(future));
        wasi_io_poll_method_pollable_block(wasi_io_poll_borrow_pollable(p));
        wasi_io_poll_pollable_drop_own(p);
    }
    wasi_http_types_future_incoming_response_drop_own(future);

    if (result.is_err) {
        free(authority);
        url_free(&u);
        git_error_set(GIT_ERROR_NET, "HTTP response was already consumed");
        return -1;
    }
    if (result.val.ok.is_err) {
        git_error_set(GIT_ERROR_NET, "%s (%s)", http_error_message(&result.val.ok.val.err), authority);
        free(authority);
        url_free(&u);
        return -1;
    }

    *out_response = result.val.ok.val.ok;
    *out_status = wasi_http_types_method_incoming_response_status(
        wasi_http_types_borrow_incoming_response(*out_response));

    free(authority);
    url_free(&u);
    return 0;
}

// Derives the new *base* repo URL from a redirect of a service request:
// the Location points at the redirected service endpoint, so the service
// suffix has to come back off. Mirrors git_net_url_apply_redirect's rule.
static char *redirect_base(const char *location, const char *suffix) {
    size_t loc_len = strlen(location);
    size_t suf_len = strlen(suffix);
    if (loc_len <= suf_len || strcmp(location + loc_len - suf_len, suffix) != 0) {
        error_url("server redirected somewhere that is not the same git service, refusing to follow", location);
        return NULL;
    }
    return dup_n(location, loc_len - suf_len);
}

// Sends the stream's request, following redirects, and leaves the response
// body's input-stream ready for read().
static int http_send(http_stream *s) {
    char *base = dup_n(s->owner->base_url, strlen(s->owner->base_url));
    if (!base) {
        git_error_set(GIT_ERROR_NOMEMORY, "out of memory");
        return -1;
    }

    for (int redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
        size_t n = strlen(base) + strlen(s->service->suffix) + 1;
        char *url = malloc(n);
        if (!url) {
            free(base);
            git_error_set(GIT_ERROR_NOMEMORY, "out of memory");
            return -1;
        }
        snprintf(url, n, "%s%s", base, s->service->suffix);

        wasi_http_types_own_incoming_response_t response;
        uint16_t status = 0;
        if (do_request(s, url, &response, &status) < 0) {
            free(url);
            free(base);
            return -1;
        }
        free(url);

        wasi_http_types_borrow_incoming_response_t bresponse =
            wasi_http_types_borrow_incoming_response(response);

        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            char *location = response_header(bresponse, "location");
            wasi_http_types_incoming_response_drop_own(response);
            if (!location) {
                free(base);
                git_error_set(GIT_ERROR_NET, "server sent a %d redirect with no Location header", status);
                return -1;
            }
            char *next = redirect_base(location, s->service->suffix);
            free(location);
            if (!next) {
                free(base);
                return -1;
            }
            free(base);
            base = next;
            // A redirect on the ls-refs probe must stick, or the follow-up
            // POST goes back to the pre-redirect host.
            free(s->owner->base_url);
            s->owner->base_url = dup_n(base, strlen(base));
            continue;
        }

        if (status == 401 || status == 403) {
            wasi_http_types_incoming_response_drop_own(response);
            free(base);
            git_error_set(GIT_ERROR_NET,
                "authentication failed (HTTP %d) -- %s", status,
                getenv("GIT_HTTP_TOKEN")
                    ? "GIT_HTTP_TOKEN was rejected; check the token's scopes and expiry"
                    : "no GIT_HTTP_TOKEN is configured on this tool collection");
            return -1;
        }

        if (status != 200) {
            wasi_http_types_incoming_response_drop_own(response);
            free(base);
            git_error_set(GIT_ERROR_NET, "unexpected HTTP status %d", status);
            return -1;
        }

        wasi_http_types_own_incoming_body_t body;
        if (!wasi_http_types_method_incoming_response_consume(bresponse, &body)) {
            wasi_http_types_incoming_response_drop_own(response);
            free(base);
            git_error_set(GIT_ERROR_NET, "failed to consume HTTP response body");
            return -1;
        }

        wasi_io_streams_own_input_stream_t in;
        if (!wasi_http_types_method_incoming_body_stream(wasi_http_types_borrow_incoming_body(body), &in)) {
            wasi_http_types_incoming_body_drop_own(body);
            wasi_http_types_incoming_response_drop_own(response);
            free(base);
            git_error_set(GIT_ERROR_NET, "failed to open HTTP response stream");
            return -1;
        }

        s->response = response;
        s->body = body;
        s->in = in;
        s->have_response = true;
        s->sent = true;
        free(base);
        return 0;
    }

    free(base);
    git_error_set(GIT_ERROR_NET, "too many HTTP redirects (limit %d)", MAX_REDIRECTS);
    return -1;
}

// ---------------------------------------------------------------------
// git_smart_subtransport_stream vtable
// ---------------------------------------------------------------------

static int stream_read(git_smart_subtransport_stream *st, char *buffer, size_t buf_size, size_t *bytes_read) {
    http_stream *s = (http_stream *)st;
    *bytes_read = 0;

    if (!s->sent && http_send(s) < 0) return -1;

    if (s->pending_off >= s->pending.len) {
        s->pending.len = 0;
        s->pending_off = 0;

        git_list_u8_t chunk;
        wasi_io_streams_stream_error_t err;
        if (!wasi_io_streams_method_input_stream_blocking_read(
                wasi_io_streams_borrow_input_stream(s->in), READ_CHUNK, &chunk, &err)) {
            // A closed stream is ordinary end-of-body, not a failure.
            if (err.tag == WASI_IO_STREAMS_STREAM_ERROR_CLOSED) return 0;
            git_error_set(GIT_ERROR_NET, "failed reading HTTP response body");
            return -1;
        }
        if (chunk.len == 0) {
            git_list_u8_free(&chunk);
            return 0;
        }
        if (buf_append(&s->pending, chunk.ptr, chunk.len) < 0) {
            git_list_u8_free(&chunk);
            git_error_set(GIT_ERROR_NOMEMORY, "out of memory buffering response");
            return -1;
        }
        git_list_u8_free(&chunk);
    }

    size_t avail = s->pending.len - s->pending_off;
    size_t n = avail < buf_size ? avail : buf_size;
    memcpy(buffer, s->pending.ptr + s->pending_off, n);
    s->pending_off += n;
    *bytes_read = n;
    return 0;
}

// rpc=1, so libgit2 hands over the complete request before reading a byte of
// the response; buffering here is what lets the request carry a real
// Content-Length instead of chunked encoding. Note this holds a whole
// packfile in linear memory on push -- native libgit2's non-chunked path
// does the same, see docs/git-http-transport.md.
static int stream_write(git_smart_subtransport_stream *st, const char *buffer, size_t len) {
    http_stream *s = (http_stream *)st;
    if (buf_append(&s->request, buffer, len) < 0) {
        git_error_set(GIT_ERROR_NOMEMORY, "out of memory buffering request");
        return -1;
    }
    return 0;
}

static void stream_release(http_stream *s) {
    if (s->have_response) {
        wasi_io_streams_input_stream_drop_own(s->in);
        wasi_http_types_incoming_body_drop_own(s->body);
        wasi_http_types_incoming_response_drop_own(s->response);
        s->have_response = false;
    }
}

static void stream_free(git_smart_subtransport_stream *st) {
    http_stream *s = (http_stream *)st;
    stream_release(s);
    buf_free(&s->request);
    buf_free(&s->pending);
    free(s);
}

// ---------------------------------------------------------------------
// git_smart_subtransport vtable
// ---------------------------------------------------------------------

static int subtransport_action(
    git_smart_subtransport_stream **out,
    git_smart_subtransport *transport,
    const char *url,
    git_smart_service_t action)
{
    http_subtransport *t = (http_subtransport *)transport;

    if (action < GIT_SERVICE_UPLOADPACK_LS || action > GIT_SERVICE_RECEIVEPACK) {
        git_error_set(GIT_ERROR_NET, "unknown git service requested");
        return -1;
    }

    // Two URLs are tracked, not one, so that a redirect survives exactly as
    // long as it should. libgit2 passes the *original* url on every action,
    // including the UPLOADPACK that follows an UPLOADPACK_LS with no close()
    // in between -- so comparing against base_url alone would see the
    // redirect we just applied, read it as a different repo, and reset it,
    // sending the POST back to the pre-redirect host. Comparing against the
    // untouched requested_url instead distinguishes "libgit2 asked for
    // something new" from "we rewrote this ourselves".
    if (!t->requested_url || strcmp(t->requested_url, url) != 0) {
        free(t->requested_url);
        free(t->base_url);
        t->requested_url = dup_n(url, strlen(url));
        t->base_url = dup_n(url, strlen(url));
        if (!t->requested_url || !t->base_url) {
            git_error_set(GIT_ERROR_NOMEMORY, "out of memory");
            return -1;
        }
    }

    http_stream *s = calloc(1, sizeof(http_stream));
    if (!s) {
        git_error_set(GIT_ERROR_NOMEMORY, "out of memory");
        return -1;
    }

    s->parent.subtransport = transport;
    s->parent.read = stream_read;
    s->parent.write = stream_write;
    s->parent.free = stream_free;
    s->owner = t;
    s->service = &SERVICES[action];

    *out = &s->parent;
    return 0;
}

static int subtransport_close(git_smart_subtransport *transport) {
    http_subtransport *t = (http_subtransport *)transport;
    free(t->requested_url);
    free(t->base_url);
    t->requested_url = NULL;
    t->base_url = NULL;
    return 0;
}

static void subtransport_free(git_smart_subtransport *transport) {
    http_subtransport *t = (http_subtransport *)transport;
    free(t->requested_url);
    free(t->base_url);
    free(t);
}

static int subtransport_new(git_smart_subtransport **out, git_transport *owner, void *param) {
    (void)param;

    http_subtransport *t = calloc(1, sizeof(http_subtransport));
    if (!t) {
        git_error_set(GIT_ERROR_NOMEMORY, "out of memory");
        return -1;
    }

    t->owner = owner;
    t->parent.action = subtransport_action;
    t->parent.close = subtransport_close;
    t->parent.free = subtransport_free;

    *out = &t->parent;
    return 0;
}

static git_smart_subtransport_definition hayward_http_definition = {
    subtransport_new,
    1, // rpc: stateless request/response, same as libgit2's own http
    NULL,
};

int hayward_http_transport_register(void) {
    int error = git_transport_register("https", git_transport_smart, &hayward_http_definition);
    if (error < 0) return error;

    // Plain http is supported deliberately -- internal mirrors and caching
    // proxies are a real deployment. Credentials over it are what's gated
    // (see build_authorization), not the transport itself.
    return git_transport_register("http", git_transport_smart, &hayward_http_definition);
}
