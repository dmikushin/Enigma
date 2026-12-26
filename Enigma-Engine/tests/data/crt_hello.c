// Built with x86_64-w64-mingw32-gcc -O1 -s crt_hello.c -o crt_hello.bin; main() is at 0x1400015ae.
#include <stdio.h>
#include <string.h>
__attribute__((noinline)) int helper(int n) { return n < 2 ? n : helper(n-1) + helper(n-2); }
int main(int argc, char **argv) { printf("%d %s\n", helper(argc), argv[0]); return strlen(argv[0]) > 3; }
