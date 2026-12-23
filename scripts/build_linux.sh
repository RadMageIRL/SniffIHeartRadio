#!/bin/sh
# Builds and tests on Linux. The build tree goes outside the source folder so a
# Windows checkout mounted in WSL works too. Usage: build_linux.sh [build dir]
set -eu
src=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$HOME/.cache/sniffiheartradio-build}
cmake -S "$src" -B "$out" -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build "$out" -j "${JOBS:-6}"
ctest --test-dir "$out" --output-on-failure
