# What Ghidra's x86 constant propagation and its stack analysis find in the code of a compiler.
.intel_syntax noprefix
.text
.globl _start
.type _start, @function
_start:
    push rbp
    mov rbp, rsp
    push rbx
    and rsp, -16
    sub rsp, 0x40
    mov rax, [rip + table]              # a pointer in read-only data
    mov edx, [rax]                      # read through it
    mov dword ptr [rax + 4], 7          # write
    add dword ptr [rax + 8], 1          # read and write
    mov [rbp - 0x18], edx               # a local variable by the frame pointer
    mov [rsp + 0x10], rdx               # and by the stack pointer
    lea rdi, [rsp + 0x20]
    mov esi, offset numbers
    call callee                         # numbers is a parameter, in RSI
    test eax, eax
    je 1f
    mov rbx, [rip + table + 8]
    lea rdi, [rbx + 0x10]
    mov ecx, 4
    xor eax, eax
    rep stosd                           # the direction flag is known to be 0
    jmp 2f
1:  mov edi, offset text
    mov esi, 0x20
    call callee
2:  movzx eax, byte ptr [rsp + rcx + 0x10]
    mov qword ptr [rip + saved], offset numbers
    push rax
    mov rax, [rbp + 0x10]               # a parameter on the stack
    pop rdx
    lea rsp, [rbp - 8]
    pop rbx
    pop rbp
    mov edi, offset numbers + 16
    jmp callee                          # a tail call
.size _start, . - _start

.globl callee
.type callee, @function
callee:
    sub rsp, 0x18
    mov [rsp + 8], rdi
    mov eax, offset numbers + 8         # returns an address
    add rsp, 0x18
    ret
.size callee, . - callee

.section .rodata
.balign 8
table: .quad numbers, more
text: .asciz "a string passed to a function"

.data
.balign 16
numbers: .long 1, 2, 3, 4, 5, 6, 7, 8
more: .long 1, 2, 3, 4, 5, 6, 7, 8
saved: .quad 1
