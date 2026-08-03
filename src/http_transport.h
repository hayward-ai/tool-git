// Git over HTTP(S) via wasi:http -- see http_transport.c for the design and
// docs/git-http-transport.md for why the host terminates TLS rather than the
// component.

#ifndef HAYWARD_HTTP_TRANSPORT_H
#define HAYWARD_HTTP_TRANSPORT_H

// Registers the smart-HTTP subtransport for the "https" and "http" schemes.
// Call once, after git_libgit2_init(). Returns 0, or a libgit2 error code.
//
// libgit2 checks its custom-transport vector before the builtin table, so
// this takes precedence over the (TLS-less, USE_HTTPS=OFF) native transport
// without any change to how libgit2 is built.
int hayward_http_transport_register(void);

// Returns a copy of `url` with any password/token in the userinfo replaced by
// "***", for logging and span attributes. `https://user:token@host/x` becomes
// `https://user:***@host/x`; URLs without userinfo come back unchanged.
// Caller frees. Returns NULL only on allocation failure.
char *hayward_url_scrub_userinfo(const char *url);

#endif
