OUTPUT_ARCH(riscv)
ENTRY(_start)
MEMORY { RAM : ORIGIN = 0x80000000, LENGTH = 256M }
SECTIONS {
  .text : { KEEP(*(.text.start)) *(.text .text.*) } > RAM
  .rodata : ALIGN(8) { *(.rodata .rodata.*) *(.srodata .srodata.*) } > RAM
  .data : ALIGN(8) { *(.data .data.*) *(.sdata .sdata.*) } > RAM
  .bss (NOLOAD) : ALIGN(8) { _sbss = .; *(.sbss .sbss.*) *(.bss .bss.*) *(COMMON) . = ALIGN(8); _ebss = .; } > RAM
  _stack_top = ORIGIN(RAM) + LENGTH(RAM);
  /DISCARD/ : { *(.eh_frame) *(.eh_frame_hdr) }
}
