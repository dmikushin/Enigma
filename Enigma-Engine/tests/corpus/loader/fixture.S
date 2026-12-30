/* One program with everything tests/test_loader_fields.py compares.
   build.py links it as a fixed-address executable and as a PIE. */
        .intel_syntax noprefix

        .text
        .globl _start, main_fn, zz_last, _under
        .type _start, @function
_start: call imported_call@PLT
        call no_type@PLT
        mov rax, [rip + imported_data@GOTPCREL]
        mov eax, [rax]
        call main_fn
        ret
        .size _start, . - _start

/* The last function or object symbol of a table names the function ... */
        .type main_fn, @function
        .type zz_last, @function
main_fn:
zz_last:
        lea rax, [rip + zeros]
        ret
        .size main_fn, . - main_fn
        .size zz_last, . - zz_last
/* ... but a name that does not begin with a letter does not displace one that does. */
        .type letter, @function
        .type _under, @function
        .type sized_label, @notype
        .weak letter
letter:
_under: xor eax, eax
        ret
        .size letter, . - letter
        .size _under, . - _under
/* A symbol without a type is a label, also where a function starts. */
        .globl label_at_function, typed
        .type typed, @function
label_at_function:
typed:  nop
        ret
        .size typed, . - typed
inner_label:
        nop
        ret
/* A sized symbol without a type names the function too. */
        .type under_sized, @function
under_sized:
sized_label:
        nop
        ret
        .size sized_label, . - sized_label

/* So the second symbol names the function when Ghidra has loaded the file. Its demangler then
   takes the first one. */
        .type _Z7mangledi, @function
_Z7mangledi:
sized_over_mangled:
        nop
        ret
        .size _Z7mangledi, . - _Z7mangledi
        .size sized_over_mangled, . - sized_over_mangled

/* Code that only the arrays of the dynamic table name. */
.Lpre:  nop
        ret
.Linit0: nop
        ret
.Linit1: nop
        ret
.Lfini: nop
        ret
        .section .init, "ax", @progbits
        .globl old_init
old_init: ret
#ifdef FIXED
        .section .preinit_array, "aw", @preinit_array
        .quad .Lpre
#endif
        .section .init_array, "aw", @init_array
        .quad .Linit0, typed, .Linit1
        .section .fini_array, "aw", @fini_array
        .quad .Lfini

/* build.py takes the section headers of these away: the bytes stay in the segment. */
        .section .hole_code, "ax", @progbits
        .rept 40
        .byte 0x90, 0xc3
        .endr
        .section .hole_text, "a", @progbits
        .ascii "bytes of a segment outside every section"
        .section .hole_zeros, "a", @progbits
        .zero 300
        .section .hole_small, "a", @progbits
        .zero 200
        .section .after_holes, "a", @progbits
        .quad 1

        .section .rodata, "a", @progbits
        .asciz "read-only"

        .section .tdata, "awT", @progbits
tls_value: .quad 7
        .type tls_value, @object
        .size tls_value, 8

        .section .data.rel.ro, "aw", @progbits
        .globl table
        .type table, @object
table:  .quad main_fn, letter + 1, imported_call, imported_data + 4
        .size table, . - table

        .data
        .globl data_start, object, object_alias
        .weak weak_data
data_start:
weak_data:
        .type object, @object
        .type object_alias, @object
object:
object_alias:
        .quad object, 5
        .size object, 16
        .size object_alias, 16
        .globl shared_once
        .type shared_once, @gnu_unique_object
shared_once: .quad 9
        .size shared_once, 8
data_end_label:

#ifdef COPY
        .text
/* A reference without the GOT makes a copy relocation, which gives .bss contents. */
        mov eax, [rip + copied]
#else
/* The address of an imported function in a fixed-address executable is its PLT entry. */
        .text
        .globl take_address
        .type take_address, @function
take_address:
        mov edi, offset address_taken
        ret
        .size take_address, . - take_address
#endif

        .bss
        .type zeros, @object
zeros:  .zero 0x1000
        .size zeros, 0x1000
bss_label:
        .zero 16
        .section .note.GNU-stack, "", @progbits
