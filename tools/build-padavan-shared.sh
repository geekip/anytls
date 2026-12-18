#!/bin/sh
set -eu

archive=${1:?usage: build-padavan-shared.sh openssl-1.1.1k.tar.gz firmware-lib-dir}
libs=$(cd "${2:?provide the directory containing libssl.so.1.1 and libcrypto.so.1.1}" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
ssl=$root/build/openssl-1.1.1k
sha256=892a0875b9872acd04a9fde79b1f943075d5ea162415de3047c327df33fbaee5
printf '%s  %s\n' "$sha256" "$archive" | sha256sum -c -

# Only generate headers. The router supplies both shared libraries.
if [ ! -f "$ssl/include/openssl/opensslconf.h" ]; then
  mkdir -p "$root/build"
  tar -xf "$archive" -C "$root/build"
  (cd "$ssl" && ./Configure linux-mips32 && make include/openssl/opensslconf.h)
fi

make -B -C "$root/src/server" BUILD=../../build/padavan-shared \
  CC="${CC:-mipsel-linux-uclibc-gcc}" CPPFLAGS="-D_POSIX_C_SOURCE=200809L -I$ssl/include" \
  CFLAGS="-Os -ffunction-sections -fdata-sections" \
  LDFLAGS="-s -Wl,--gc-sections -Wl,--dynamic-linker=/lib/ld-uClibc.so.1" \
  LDLIBS="$libs/libssl.so.1.1 $libs/libcrypto.so.1.1"
