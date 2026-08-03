#!/usr/bin/env bash
# Builds this tool bundle into dist/component.wasm. Requires `cmake`,
# `wit-bindgen` (>=0.59, C output), and a wasi-sdk (>=22, for wasm32-wasip2 +
# wasi-sockets) with WASI_SDK_PREFIX pointing at it, on PATH/env — same
# "assumed pre-installed" posture this repo already takes for
# `cargo`/`rustc` or `go`/`tinygo` on the other tool bundles.
#
# Vendors and cross-compiles three C libraries fresh every build, in
# dependency order: wolfSSL (crypto backend) -> libssh2 (SSH transport,
# against wolfSSL) -> libgit2 (git plumbing + porcelain, against libssh2).
# See patches/README.md for why each of the ~10 patches applied along the
# way is needed and what it does — none of the three support wasm32-wasip2
# out of the box.
set -euo pipefail
cd "$(dirname "$0")"

if [ -z "${WASI_SDK_PREFIX:-}" ]; then
    echo "error: WASI_SDK_PREFIX must point at a wasi-sdk >=22 install (needed for wasi-sockets support)" >&2
    exit 1
fi
SDK="$WASI_SDK_PREFIX"
TOOLCHAIN="$SDK/share/cmake/wasi-sdk-p2.cmake"
if [ ! -f "$TOOLCHAIN" ]; then
    echo "error: $TOOLCHAIN not found -- WASI_SDK_PREFIX doesn't look like a wasi-sdk install with wasm32-wasip2 support" >&2
    exit 1
fi

WOLFSSL_VERSION="v5.9.2-stable"
LIBSSH2_VERSION="libssh2-1.11.1"
LIBGIT2_VERSION="v1.9.4"
CJSON_VERSION="v1.7.19"

VENDOR_DIR="$(pwd)/.vendor"
PATCHES_DIR="$(pwd)/patches"
rm -rf "$VENDOR_DIR" gen dist
mkdir -p "$VENDOR_DIR" gen dist

clone() {
    local dir="$1" url="$2" tag="$3"
    git clone --quiet --depth 1 --branch "$tag" "$url" "$dir"
}

clone "$VENDOR_DIR/wolfssl" https://github.com/wolfSSL/wolfssl.git "$WOLFSSL_VERSION"
clone "$VENDOR_DIR/libssh2" https://github.com/libssh2/libssh2.git "$LIBSSH2_VERSION"
clone "$VENDOR_DIR/libgit2" https://github.com/libgit2/libgit2.git "$LIBGIT2_VERSION"
clone "$VENDOR_DIR/cjson" https://github.com/DaveGamble/cJSON.git "$CJSON_VERSION"

echo "applying patches..."
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/001-libgit2-size_t-overflow-builtin.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/002-libgit2-sysdir-wasi.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/003-libgit2-fs_path-no-geteuid.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/004-libgit2-rand-no-process-identity.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/005-libgit2-process-stub.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/009-libgit2-ssh-known-hosts-no-homedir.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/011-libgit2-hayward-inflate-profile.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/012-libgit2-hayward-hash-profile.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/014-libgit2-hayward-stage-profile.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/015-libgit2-hayward-mmap-profile.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/016-libgit2-hayward-mwindow-free-count.patch"
patch -p1 -d "$VENDOR_DIR/libgit2" < "$PATCHES_DIR/017-libgit2-skip-mwindow-invalidation-no-mmap.patch"
patch -p1 -d "$VENDOR_DIR/libssh2" < "$PATCHES_DIR/006-libssh2-no-msg-nosignal.patch"
patch -p1 -d "$VENDOR_DIR/libssh2" < "$PATCHES_DIR/007-libssh2-wolfssl-evp-raw-key-decls.patch"
patch -p1 -d "$VENDOR_DIR/libssh2" < "$PATCHES_DIR/008-libssh2-wolfssl-ed25519-sign-verify.patch"
patch -p1 -d "$VENDOR_DIR/libssh2" < "$PATCHES_DIR/010-libssh2-hayward-decrypt-profile.patch"
patch -p1 -d "$VENDOR_DIR/libssh2" < "$PATCHES_DIR/013-libssh2-hayward-chachapoly-decrypt-profile.patch"

# --- wolfSSL (crypto backend for the SSH transport) ---------------------
echo "building wolfSSL..."
cmake -G "Unix Makefiles" \
    -S "$VENDOR_DIR/wolfssl" -B "$VENDOR_DIR/wolfssl/build" \
    -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
    -DWASI_SDK_PREFIX="$SDK" \
    -DWOLFSSL_OPENSSLEXTRA=yes \
    -DWOLFSSL_ED25519=yes \
    -DWOLFSSL_CURVE25519=yes \
    -DWOLFSSL_AESCTR=yes \
    -DWOLFSSL_SINGLE_THREADED=yes \
    -DWOLFSSL_EXAMPLES=no \
    -DWOLFSSL_CRYPT_TESTS=no \
    -DBUILD_SHARED_LIBS=off \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_FLAGS="-DCUSTOM_RAND_GENERATE_SEED=my_wolfssl_seed_gen -include $PATCHES_DIR/wolfssl_seed.h -DWOLFSSL_PYTHON" \
    >/dev/null
cmake --build "$VENDOR_DIR/wolfssl/build" --target wolfssl -j"$(nproc)" >/dev/null

# --- libssh2 (SSH transport) ---------------------------------------------
echo "building libssh2..."
cmake -G "Unix Makefiles" \
    -S "$VENDOR_DIR/libssh2" -B "$VENDOR_DIR/libssh2/build" \
    -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
    -DWASI_SDK_PREFIX="$SDK" \
    -DCRYPTO_BACKEND=wolfSSL \
    -DWOLFSSL_INCLUDE_DIR="$VENDOR_DIR/wolfssl" \
    -DWOLFSSL_LIBRARY="$VENDOR_DIR/wolfssl/build/libwolfssl.a" \
    -DCMAKE_C_FLAGS="-I$VENDOR_DIR/wolfssl/build -DWOLFSSL_PYTHON" \
    -DENABLE_ZLIB_COMPRESSION=OFF \
    -DBUILD_SHARED_LIBS=OFF \
    -DBUILD_TESTING=OFF \
    -DBUILD_EXAMPLES=OFF \
    -DCMAKE_BUILD_TYPE=Release \
    >/dev/null
cmake --build "$VENDOR_DIR/libssh2/build" --target libssh2_static -j"$(nproc)" >/dev/null

# --- libgit2 (git plumbing + porcelain) ---------------------------------
# USE_HTTPS stays OFF deliberately: HTTP(S) remotes are served by the custom
# smart-HTTP subtransport in src/http_transport.c, which goes through
# wasi:http so the *host* terminates TLS. Turning this on would mean
# compiling a TLS backend and embedding a CA bundle in the component. See
# docs/git-http-transport.md.
echo "building libgit2..."
cmake -G "Unix Makefiles" \
    -S "$VENDOR_DIR/libgit2" -B "$VENDOR_DIR/libgit2/build" \
    -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
    -DWASI_SDK_PREFIX="$SDK" \
    -DUSE_SSH=libssh2 \
    -DLIBSSH2_INCLUDE_DIR="$VENDOR_DIR/libssh2/include" \
    -DLIBSSH2_LIBRARY="$VENDOR_DIR/libssh2/build/src/libssh2.a" \
    -DUSE_HTTPS=OFF \
    -DREGEX_BACKEND=builtin \
    -DUSE_BUNDLED_ZLIB=ON \
    -DUSE_ICONV=OFF \
    -DUSE_THREADS=OFF \
    -DBUILD_TESTS=OFF \
    -DBUILD_CLI=OFF \
    -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_C_FLAGS="-DNO_MMAP" \
    -DCMAKE_BUILD_TYPE=Release \
    >/dev/null
cmake --build "$VENDOR_DIR/libgit2/build" --target libgit2package -j"$(nproc)" >/dev/null

# --- WIT bindings, regenerated fresh every build (never committed) so they
# can never drift from the real WIT world. ---
echo "generating WIT bindings..."
wit-bindgen c --world git --out-dir gen wit >/dev/null

# --- this tool's own source + cJSON, then link everything together ------
echo "compiling..."
CC="$SDK/bin/clang"
CFLAGS="--target=wasm32-wasip2 -O2 -I gen -I $VENDOR_DIR/libgit2/build/include -I $VENDOR_DIR/libgit2/include -I $VENDOR_DIR/cjson"

"$CC" $CFLAGS -c "$VENDOR_DIR/cjson/cJSON.c" -o "$VENDOR_DIR/cjson.o"
"$CC" $CFLAGS -c src/main.c -o "$VENDOR_DIR/main.o"
# Smart-HTTP over wasi:http -- registered as a libgit2 custom transport, so
# libgit2 itself stays USE_HTTPS=OFF (see src/http_transport.c).
"$CC" $CFLAGS -c src/http_transport.c -o "$VENDOR_DIR/http_transport.o"
"$CC" $CFLAGS -c gen/git.c -o "$VENDOR_DIR/git_bindings.o"
# Implements the EVP_PKEY_get_raw_*_key accessors 007 declares -- see
# patches/README.md. Needs wolfSSL's own headers (its non-opaque
# WOLFSSL_EVP_PKEY struct + wolfCrypt's native export calls), not libgit2's.
"$CC" --target=wasm32-wasip2 -O2 -I "$VENDOR_DIR/wolfssl" -I "$VENDOR_DIR/wolfssl/build" \
    -c "$PATCHES_DIR/wolfssl_ed25519_shim.c" -o "$VENDOR_DIR/wolfssl_ed25519_shim.o"

echo "linking..."
"$CC" --target=wasm32-wasip2 -O2 -Wl,-z,stack-size=4194304 \
    "$VENDOR_DIR/main.o" "$VENDOR_DIR/http_transport.o" "$VENDOR_DIR/cjson.o" "$VENDOR_DIR/git_bindings.o" gen/git_component_type.o \
    "$VENDOR_DIR/wolfssl_ed25519_shim.o" \
    "$VENDOR_DIR/libgit2/build/libgit2.a" \
    "$VENDOR_DIR/libssh2/build/src/libssh2.a" \
    "$VENDOR_DIR/wolfssl/build/libwolfssl.a" \
    -o dist/component.wasm

echo "built dist/component.wasm"
