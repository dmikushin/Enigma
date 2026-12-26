SECTIONS {
  .rodata 0x400000 : { *(.rodata*) }
  .stubs 0x401000 : { *(.text.stubs) }
  .scale 0x402000 : { *(.text.scale) }
  .greet 0x403000 : { *(.text.greet) }
  .untyped 0x404000 : { *(.text.untyped) }
  .find 0x405000 : { *(.text.find) }
  .pick 0x405800 : { *(.text.pick) }
  .panic 0x405c00 : { *(.text.panic) }
  .last 0x406000 : { *(.text.last) }
  /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment) }
}
