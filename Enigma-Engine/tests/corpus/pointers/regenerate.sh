#!/bin/sh
# Rebuild pointers.*.elf with clang and lld, which need no cross toolchain.
set -e
cd "$(dirname "$0")"
build() {
    out=$1; shift
    clang "$@" -O1 -ffreestanding -fno-pic -fno-asynchronous-unwind-tables -nostdlib -static -fuse-ld=lld \
        -Wl,--build-id=none -o "pointers.$out.elf" pointers.c
}
build x86_64 --target=x86_64-linux-gnu -fcf-protection=none
build i386 --target=i386-linux-gnu -fcf-protection=none
build ppc64 --target=powerpc64-linux-gnu -mabi=elfv2
