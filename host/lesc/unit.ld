OUTPUT_ARCH("riscv")
ENTRY(unit_entry)
SECTIONS {
    . = IMG;
    .head : { LONG(0) }
    . = IMG + 0x40;
    .text : {
        KEEP(*(.text.entry))
        *(.text .text.*)
        KEEP(*(.vfy_text))
    }
    . = ALIGN(4);
    .rodata : { *(.rodata .rodata.* .srodata .srodata.*) }
    . = ALIGN(4);
    __data_load = .;
    . = DVA;
    .data : AT(__data_load) {
        __data_start = .;
        *(.data .data.* .sdata .sdata.*)
        __data_end = .;
    }
    .bss (NOLOAD) : {
        __bss_start = .;
        *(.bss .bss.* .sbss .sbss.*)
        *(COMMON)
        __bss_end = .;
    }
    /DISCARD/ : { *(.comment) *(.riscv.attributes) }
}
