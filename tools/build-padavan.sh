#!/bin/sh
set -eu

archive=${1:-${OPENSSL_TARBALL:?Provide openssl-3.5.10.tar.gz as argument or OPENSSL_TARBALL}}
sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
printf '%s  %s\n' "$sha256" "$archive" | sha256sum -c -

root=$(cd "$(dirname "$0")/.." && pwd)
ssl=$root/build/openssl-3.5.10
zig=${ZIG:-zig}
export CC="$zig cc -target mipsel-linux-musleabi -mcpu=mips32r2+soft_float"
export AR="$zig ar" RANLIB="$zig ranlib"
export ZIG_GLOBAL_CACHE_DIR=${ZIG_GLOBAL_CACHE_DIR:-$root/build/zig-cache}

if [ ! -f "$ssl/Makefile" ] || [ "$0" -nt "$ssl/Makefile" ]; then
  mkdir -p "$root/build"
  tar -xf "$archive" -C "$root/build"
  # Zig's MIPS target lacks __atomic_is_lock_free. Use OpenSSL's pthread locks.
  (cd "$ssl" && ./Configure linux-generic32 --openssldir=/etc/ssl \
    no-shared no-asm no-tests no-dso no-module no-engine no-legacy \
    no-apps no-docs no-async no-comp no-quic no-dtls no-tls1 no-tls1_1 \
    no-srp no-psk no-camellia no-aria no-cmp no-cms no-ts \
    no-ml-dsa no-ml-kem no-slh-dsa -DBROKEN_CLANG_ATOMICS -Os \
    -ffunction-sections -fdata-sections)
fi
make -s -C "$ssl" -j"${JOBS:-4}" build_libs
cd "$root"
make -B -C src/server BUILD=../../build/linux-mipsle CC="$CC" \
  CPPFLAGS="-I$ssl/include" CFLAGS="-Os -ffunction-sections -fdata-sections" \
  LDFLAGS="-L$ssl -static -s -Wl,--gc-sections"
