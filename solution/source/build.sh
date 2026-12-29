#!/bin/sh
# Builds environment/samples/sample.bin from this directory's source.
#
# Usage (from the repository root, inside a container or any Linux x86-64
# host with gcc and python3):
#   solution/source/build.sh
#
# This must run on a Linux x86-64 toolchain: the sample.bin it produces is
# an ELF binary (see the task's Platform requirement), so building it on
# Windows directly will not work -- use the gcc:13 Docker image, WSL, or a
# native Linux machine.
set -eu

cd "$(dirname "$0")"

OUT_DIR="../../environment/samples"
mkdir -p "$OUT_DIR"

echo "[1/3] compiling main.c"
gcc -Wall -Wextra -O2 -s main.c -o "$OUT_DIR/sample.bin"

echo "[2/3] generating the encrypted config record"
python3 gen_config.py

echo "[3/3] appending CFG1 + encrypted config to sample.bin"
cat config_blob.bin >> "$OUT_DIR/sample.bin"
rm -f config_blob.bin

echo "done: $OUT_DIR/sample.bin ($(wc -c < "$OUT_DIR/sample.bin") bytes)"
