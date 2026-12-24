#!/bin/sh
# Builds the libcurl used in the Windows release: HTTP and HTTPS only, with the
# TLS and international name support of Windows. It links no OpenSSL and no LGPL
# library. Run it in an MSYS2 UCRT64 shell. Usage: build_curl_windows.sh [prefix]
# The prefix records which patch it was built with, and the build of the program
# refuses a libcurl whose record does not fit the patch in the source.
set -eu
VERSION=8.24.0
# Applies third_party/curl/no-certificate-fetch.patch, which explains itself.
# Release archive signed by curl's maintainer, key 27EDEAF22F3ABCEB50DB9A125CC908FDB71E12C2.
SHA256=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174
command -v patch > /dev/null || { echo "patch is missing: pacman -S patch"; exit 1; }
root=$(cd "$(dirname "$0")/.." && pwd)
prefix=${1:-$root/build/libcurl}
mkdir -p "$prefix/src"
prefix=$(cd "$prefix" && pwd)
cd "$prefix/src"
archive=curl-$VERSION.tar.xz
[ -f "$archive" ] || { curl -sSfL -o "$archive.part" "https://curl.se/download/$archive" && mv "$archive.part" "$archive"; }
echo "$SHA256 *$archive" | sha256sum -c - || { echo "delete $prefix/src/$archive and try again"; exit 1; }
# A new folder for every run, so an interrupted one leaves nothing half done in use.
work=$(mktemp -d "$prefix/src/run.XXXXXX")
trap 'rm -rf "$work"' EXIT
tar xf "$archive" -C "$work"
(cd "$work/curl-$VERSION" && patch -s -p1 < "$root/third_party/curl/no-certificate-fetch.patch")
src=$(cygpath -m "$work/curl-$VERSION")
cd "$work"
off=
for p in DICT FILE FTP GOPHER IMAP IPFS LDAP LDAPS MQTT POP3 RTSP SMTP TELNET TFTP WEBSOCKETS KERBEROS_AUTH NEGOTIATE_AUTH; do
  off="$off -DCURL_DISABLE_$p=ON"
done
# Fixed paths and no date keep the library identical from one build to the next.
cmake -S "$src" -B obj -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$(cygpath -m "$prefix")" -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_C_FLAGS="-ffile-prefix-map=$src=curl -D_WIN32_WINNT=0x0A00" \
  -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON -DBUILD_CURL_EXE=OFF -DBUILD_TESTING=OFF \
  -DBUILD_EXAMPLES=OFF -DBUILD_LIBCURL_DOCS=OFF -DBUILD_MISC_DOCS=OFF -DENABLE_CURL_MANUAL=OFF \
  $off -DCURL_USE_SCHANNEL=ON -DCURL_USE_OPENSSL=OFF -DUSE_WIN32_IDN=ON -DUSE_LIBIDN2=OFF \
  -DCURL_USE_LIBPSL=OFF -DCURL_USE_LIBSSH2=OFF -DUSE_NGHTTP2=OFF -DCURL_ZLIB=OFF -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF > configure.log 2>&1 || { cat configure.log; exit 1; }
grep -E "Protocols:|Features:|SSL backends:" configure.log
# A renamed curl option would silently bring other protocols or libraries back.
grep -q "Protocols: http https$" configure.log || { echo "unexpected protocols in libcurl"; exit 1; }
! grep -q "not used by the project" configure.log || { echo "unknown curl option"; exit 1; }
cmake --build obj -j "${JOBS:-6}"
cmake --install obj
mkdir -p "$prefix/licenses"
cp "$src/COPYING" "$prefix/licenses/curl.txt"
sha256sum < "$root/third_party/curl/no-certificate-fetch.patch" | cut -c1-64 > "$prefix/sniff-patch.sha256"
