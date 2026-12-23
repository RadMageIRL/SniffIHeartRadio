#!/bin/sh
# Builds the original, unmodified programs against the fake WinINet and records
# their output for each fixture. Windows (MSYS2 UCRT64) only. Usage:
#   sh tests/legacy/capture_baseline.sh <build-dir> <output-dir>
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd -W)
SRC=$ROOT; [ ! -f "$ROOT/legacy/SniffIHeartRadio.cpp" ] || SRC=$ROOT/legacy  # wherever the original sources are kept
BUILD=$1; OUT=$2
mkdir -p "$BUILD/temp" "$OUT"
FLAGS="-std=c++20 -O1 -w -I$ROOT/tests/legacy/shim -I$ROOT"
g++ $FLAGS -c "$ROOT/tests/legacy/shim/shim.cpp" -o "$BUILD/shim.o"
g++ $FLAGS "$SRC/SniffIHeartRadio.cpp" "$SRC/IHeartRadio.cpp" "$BUILD/shim.o" -o "$BUILD/sniff.exe"
g++ $FLAGS "$SRC/LatencyProbe.cpp" "$BUILD/shim.o" -o "$BUILD/latency.exe"
g++ $FLAGS "$SRC/StreamHandshakeProbe.cpp" "$BUILD/shim.o" -o "$BUILD/handshake.exe"
TMP=$(cygpath -w "$(cd "$BUILD/temp" && pwd)"); TEMP=$TMP; TZ=UTC0; export TMP TEMP TZ
URL=https://stream.revma.ihrhls.com/zc4366/hls.m3u8
CACHE="$BUILD/temp/re-moct-iheart-stations.json"
clean() { sed -e 's/\r$//' -e 's#[A-Z]:\\[^ ]*\\re-moct#<TEMP>/re-moct#g' "$1"; }
run() { # name, command...
  n=$1; shift; rc=0
  "$@" > "$BUILD/raw.txt" 2>&1 || rc=$?
  { clean "$BUILD/raw.txt"; echo "[exit $rc]"; } > "$OUT/$n.txt"
}
for sc in song break down missing malformed; do
  SNIFF_FIXTURE="$ROOT/tests/fixtures/$sc"; export SNIFF_FIXTURE
  for m in S M P; do
    rm -f "$CACHE"
    run "$sc.$m" "$BUILD/sniff.exe" -$m $URL
    if [ -f "$CACHE" ]; then sed 's/\r$//' "$CACHE" > "$OUT/$sc.$m.cache.json"; fi
  done
  run "$sc.latency" "$BUILD/latency.exe" $URL
  run "$sc.handshake" "$BUILD/handshake.exe" $URL
done
SNIFF_FIXTURE="$ROOT/tests/fixtures/song"; export SNIFF_FIXTURE
rm -f "$CACHE"; "$BUILD/sniff.exe" -S $URL > /dev/null
run "song.S-then-M" "$BUILD/sniff.exe" -M $URL
printf '%s' '{"zc4366":{"station_id":4366,"meta_url":"https://api.iheart.com/api/v3/live-meta/stream/4366/trackHistory","station_name":"My Name","name_source":"user"},"zc1":{"station_id":1,"meta_url":"x","station_name":"Keep"}}' > "$CACHE"
run "song.S-user-name" "$BUILD/sniff.exe" -S $URL
sed 's/\r$//' "$CACHE" > "$OUT/song.S-user-name.cache.json"
printf '%s' '{"zc4366": {"station_id": 4366, "meta_url"' > "$CACHE"
run "song.S-corrupt" "$BUILD/sniff.exe" -S $URL
