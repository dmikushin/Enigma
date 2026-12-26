SECTIONS {
  .rodata 0x8049000 : { *(.rodata*) }
  .stubs 0x804a000 : { *(.stubs) }
  .text 0x804b000 : { *(.text*) }
  /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment) }
}
