// wolfSSL 5.9.2's OpenSSL-compat EVP layer implements the raw-key
// *constructors* (EVP_PKEY_new_raw_private_key/new_raw_public_key,
// wolfcrypt/src/evp_pk.c) but never got the matching *accessors*
// (EVP_PKEY_get_raw_private_key/get_raw_public_key) that libssh2's
// openssl.c backend needs for Ed25519 (client auth) and X25519 (KEX).
// Confirmed by grepping the full wolfSSL source tree: no definition
// anywhere, not gated behind a missing build flag — genuinely absent from
// this release. This is unrelated to WASI/wasm32-wasip2; it would fail
// identically on any platform linking libssh2 against this wolfSSL version.
//
// wolfSSL's own OpenSSL-compat WOLFSSL_EVP_PKEY struct is not opaque
// (wolfssl/ssl.h) and already exposes exactly the fields needed
// (`type`, `ed25519`, `curve25519`) — the same fields
// wolfSSL_EVP_PKEY_new_raw_private_key itself populates. These two
// functions round out the accessor pair using wolfCrypt's own native
// export calls (wc_ed25519_export_*/wc_curve25519_export_*_ex) instead of
// wolfSSL's incomplete EVP shim, going through the exact same key material
// wolfSSL already parsed rather than re-deriving anything.

#include <wolfssl/options.h>
#include <wolfssl/openssl/evp.h>
#include <wolfssl/openssl/ssl.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/ed25519.h>

int EVP_PKEY_get_raw_private_key(const WOLFSSL_EVP_PKEY *pkey, unsigned char *priv, size_t *len) {
    if (!pkey || !len) return 0;

    if (pkey->type == EVP_PKEY_ED25519) {
        if (!priv) { *len = ED25519_KEY_SIZE; return 1; }
        if (!pkey->ed25519) return 0;
        word32 outLen = (word32)*len;
        if (wc_ed25519_export_private_only((const ed25519_key *)pkey->ed25519, priv, &outLen) != 0) return 0;
        *len = outLen;
        return 1;
    }

    if (pkey->type == EVP_PKEY_X25519) {
        if (!priv) { *len = CURVE25519_KEYSIZE; return 1; }
        if (!pkey->curve25519) return 0;
        word32 outLen = (word32)*len;
        if (wc_curve25519_export_private_raw_ex((curve25519_key *)pkey->curve25519, priv, &outLen,
                                                  EC25519_LITTLE_ENDIAN) != 0) {
            return 0;
        }
        *len = outLen;
        return 1;
    }

    return 0;
}

int EVP_PKEY_get_raw_public_key(const WOLFSSL_EVP_PKEY *pkey, unsigned char *pub, size_t *len) {
    if (!pkey || !len) return 0;

    if (pkey->type == EVP_PKEY_ED25519) {
        if (!pub) { *len = ED25519_KEY_SIZE; return 1; }
        if (!pkey->ed25519) return 0;
        word32 outLen = (word32)*len;
        if (wc_ed25519_export_public((const ed25519_key *)pkey->ed25519, pub, &outLen) != 0) return 0;
        *len = outLen;
        return 1;
    }

    if (pkey->type == EVP_PKEY_X25519) {
        if (!pub) { *len = CURVE25519_KEYSIZE; return 1; }
        if (!pkey->curve25519) return 0;
        word32 outLen = (word32)*len;
        if (wc_curve25519_export_public_ex((curve25519_key *)pkey->curve25519, pub, &outLen,
                                            EC25519_LITTLE_ENDIAN) != 0) {
            return 0;
        }
        *len = outLen;
        return 1;
    }

    return 0;
}
