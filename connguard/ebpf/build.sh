#!/usr/bin/env bash
# Rebuilds ebpf/drop.bpf.o. Needs clang and the kernel's UAPI headers
# (linux-libc-dev).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
clang -O2 -g -Wall -Werror -mcpu=v3 -target bpf -fdebug-compilation-dir=. \
  -I"/usr/include/$(uname -m)-linux-gnu" -c drop.bpf.c -o drop.bpf.o
