SECTIONS {
  .odd 0x401000 : { *(.text.odd) }
  .product 0x402000 : { *(.text.product) }
  .pair 0x403000 : { *(.text.pair) }
  .block 0x404000 : { *(.text.block) }
  /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment) }
}
