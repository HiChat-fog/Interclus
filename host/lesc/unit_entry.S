    .section .text.entry, "ax"
    .globl unit_entry
unit_entry:
    /* .data lives in the LazyMM window: copy it from its flash image. */
    la      t0, __data_load
    la      t1, __data_start
    la      t2, __data_end
1:
    bgeu    t1, t2, 2f
    lw      t3, 0(t0)
    sw      t3, 0(t1)
    addi    t0, t0, 4
    addi    t1, t1, 4
    j       1b
2:
    call    unit_main
    li      a7, 0
    ecall
3:
    j       3b
