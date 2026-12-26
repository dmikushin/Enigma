/* A shared object with a lazy PLT: two imported functions and one of its own. */
extern int first(int);
extern int second(int);
int twice(int x) { return first(x) + second(x); }
/* Rebuild (clang and lld 23, gcc 16, GNU ld 2.47):
     clang --target=riscv64-linux-gnu -march=rv64gc -mabi=lp64d -O1 -fPIC -fno-asynchronous-unwind-tables -c plt.c -o r.o
     ld.lld -shared -z lazy --hash-style=gnu -s r.o -o plt_riscv64.elf
     riscv64-linux-gnu-ld -m elf64lriscv -shared -z lazy -s -z noseparate-code r.o -o plt_riscv64_gnu.elf
     clang --target=riscv32-linux-gnu -march=rv32gc -mabi=ilp32d -O1 -fPIC -fno-asynchronous-unwind-tables -c plt.c -o r32.o
     ld.lld -shared -z lazy --hash-style=gnu -s r32.o -o plt_riscv32.elf
     gcc -m32 -O1 -fPIC -fno-asynchronous-unwind-tables -c plt.c -o i.o
     ld -m elf_i386 -shared -z lazy -s -z noseparate-code i.o -o plt_i386.elf */
