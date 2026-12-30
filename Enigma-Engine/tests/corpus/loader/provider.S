/* The shared object that defines what fixture.S imports. */
        .globl imported_call, no_type, address_taken, imported_data, copied
        .type imported_call, @function
        .type address_taken, @function
        .type imported_data, @object
        .type copied, @object
imported_call:
no_type:
address_taken: ret
        .data
imported_data: .zero 24
        .size imported_data, 24
copied: .quad 3
        .size copied, 8
        .section .note.GNU-stack, "", @progbits
