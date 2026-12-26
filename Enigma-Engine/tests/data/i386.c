/* Source of i386.elf: one 32-bit x86 function, one-byte stubs for its callees and nothing behind the last
   instruction, a call that does not return. Rebuild (gcc 16.2.1) with
     gcc -m32 -std=c23 -O2 -fno-pic -fcf-protection=none -fno-stack-protector -fno-asynchronous-unwind-tables \
         -fno-reorder-blocks-and-partition -c i386.c -o i386.o
     ld -m elf_i386 -e 0 -z noseparate-code -T i386.ld i386.o -o i386.elf */
void stop(const char *) __attribute__((noreturn));
int log_value(int);

int dispatch(int kind, int value)
{
    switch (kind) {
    case 0: return value + 11;
    case 1: return log_value(value);
    case 2: return value * 33;
    case 3: return value ^ 44;
    case 4: return value - 55;
    case 5: return log_value(value + 66);
    }
    stop("bad kind");
}
__asm__(".section .stubs,\"ax\"\n.globl stop,log_value\n.type stop,@function\n.type log_value,@function\nstop: ret\nlog_value: ret\n");
