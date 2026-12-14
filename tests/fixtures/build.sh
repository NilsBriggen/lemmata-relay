#!/bin/sh
# Rebuilds sample.so (ELF + DWARF) used by the symbolication tests.
set -eu
cd "$(dirname "$0")"
gcc -g -O0 -fPIC -shared -Wl,--build-id -o sample.so sample.c
nm -n sample.so | grep relay_
