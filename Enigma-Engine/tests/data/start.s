# Input of tests/test_main_recognition.cpp: one image, linked with two entry points.
#   as start.s -o start.o
#   ld -Ttext 0x401000 -e libc_start start.o -o start_libc.elf && strip start_libc.elf
#   ld -Ttext 0x401000 -e plain_start start.o -o start_plain.elf && strip -K _work start_plain.elf
        .intel_syntax noprefix
        .text
        .globl libc_start, plain_start, _work
        .type _work, @function
libc_start:                     # 0x401000, the _start of static musl programs
        xor     rbp, rbp
        mov     rdi, rsp
        and     rsp, -16
        call    1f
1:      mov     rsi, [rdi]
        lea     rdx, [rdi + 8]
        xor     r9d, r9d
        mov     r8d, offset fini
        mov     ecx, offset init
        mov     edi, offset user_main
        jmp     start_main
        .p2align 4
start_main:
        push    rdi
        call    rcx
        pop     rax
        call    rax
        ud2
        .p2align 4
init:   ret
fini:   ret
        .p2align 4
user_main:                      # 0x401050
        lea     eax, [rdi + rdi]
        ret
        .p2align 4
plain_start:                    # 0x401060: no C runtime, but a name with an underscore
        mov     edi, 5
        call    _work
        mov     edi, eax
        mov     eax, 60
        syscall
        ud2
        .p2align 4
_work:                          # 0x401080
        push    rbx
        call    helper
        pop     rbx
        ret
        .size   _work, . - _work
        .p2align 4
helper: lea     eax, [rdi + 1]  # 0x401090
        ret
