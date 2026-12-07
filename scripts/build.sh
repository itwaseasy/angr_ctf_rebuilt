#!/usr/bin/env bash
# Build every level for one or more architectures into dist/<arch>/.
# Runs in the build image (docker/Dockerfile) or on any Linux host with a
# multilib gcc (for -m32), CMake 3.24+ and Python 3 with jinja2.
#
# Usage:  build.sh [arch ...]     arch is x64 or x86, without args it builds both
# Env:    ANGRCTF_SEED            generation seed (default: "default")
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)   # repo root (script is in <root>/scripts)
seed=${ANGRCTF_SEED:-default}

build_arch() {
  local arch=$1 toolchain
  case "$arch" in
    x64) toolchain=x86_64-linux-gnu ;;
    x86) toolchain=i686-linux-gnu ;;
    *)   echo "unknown arch '$arch' (use x64 or x86)" >&2; exit 1 ;;
  esac

  echo ">> building $arch ($toolchain), seed=$seed"
  cmake --fresh -S "$root" -B "$root/build/$arch" \
        -DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/$toolchain.cmake" \
        -DANGRCTF_SEED="$seed"
  cmake --build "$root/build/$arch"
}

# No args: build both architectures.
if [ $# -eq 0 ]; then
  set -- x64 x86
fi

for arch in "$@"; do
  build_arch "$arch"
done

echo ">> done -> $root/dist/"
