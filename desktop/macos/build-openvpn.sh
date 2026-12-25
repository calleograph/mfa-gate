#!/bin/bash
# OpenVPN для macOS из исходников, со статической OpenSSL: build-openvpn.sh <arm64|x64> <каталог>. Контрольные суммы — в openvpn.sums.
set -euo pipefail
ARCH="$1"; HERE="$(cd "$(dirname "$0")" && pwd)"; mkdir -p "$2"; OUT="$(cd "$2" && pwd)"
export MACOSX_DEPLOYMENT_TARGET=12.0
[ "$ARCH" = arm64 ] && A=arm64 T=darwin64-arm64-cc H=aarch64-apple-darwin || { A=x86_64 T=darwin64-x86_64-cc H=x86_64-apple-darwin; }
W="$(mktemp -d)"; cd "$W"
read -r _ SSL < <(grep openssl "$HERE/openvpn.sums"); read -r _ OVPN < <(grep openvpn "$HERE/openvpn.sums")
curl -fsSLO "https://github.com/openssl/openssl/releases/download/${SSL%.tar.gz}/$SSL"
curl -fsSLO "https://build.openvpn.net/downloads/releases/$OVPN"
shasum -a 256 -c "$HERE/openvpn.sums"
tar xzf "$SSL"; tar xzf "$OVPN"
(cd "${SSL%.tar.gz}" && ./Configure "$T" no-shared no-tests no-docs no-module --prefix="$W/ssl" >/dev/null && make -j"$(sysctl -n hw.ncpu)" >/dev/null && make install_sw >/dev/null)
cd "${OVPN%.tar.gz}"
CC="clang -arch $A" OPENSSL_CFLAGS="-I$W/ssl/include" OPENSSL_LIBS="-L$W/ssl/lib -lssl -lcrypto" ./configure --host="$H" --disable-lzo --disable-lz4 --disable-plugins --disable-debug >/dev/null
make -j"$(sysctl -n hw.ncpu)" >/dev/null
strip src/openvpn/openvpn; cp src/openvpn/openvpn "$OUT/openvpn"
file "$OUT/openvpn"; otool -L "$OUT/openvpn"
