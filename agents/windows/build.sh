#!/usr/bin/env bash
# mfa-gate-login.exe для Windows: помощник на Go, внутри — MfaGateProvider.dll (собирается mingw-w64 в контейнере).
set -euo pipefail
cd "$(dirname "$0")/.."
version="$(tr -d '[:space:]' < ../VERSION)"
mkdir -p dist
image="$(printf 'FROM debian:13-slim\nRUN apt-get update -q && apt-get install -y -q --no-install-recommends g++-mingw-w64-x86-64\n' | docker build -q -)"
docker run --rm -i -v "$PWD/windows:/src:ro" "$image" sh -euc '
  cd /src && x86_64-w64-mingw32-windres provider.rc /tmp/r.o
  x86_64-w64-mingw32-g++ -std=c++17 -Wall -Wextra -Werror -Wno-missing-field-initializers -O2 -s -shared -static -fno-exceptions -fno-rtti -D_WIN32_WINNT=0x0A00 \
    -o /tmp/p.dll provider.cpp provider.def /tmp/r.o -lole32 -lshlwapi -lsecur32 -lcredui -lwtsapi32 -ladvapi32 -luuid -lgdi32
  cat /tmp/p.dll' < /dev/null > helper/provider.dll
(cd helper && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$version" -o "../dist/mfa-gate-login-$version-windows.exe" .)
echo "$PWD/dist/mfa-gate-login-$version-windows.exe"
