#ifndef IC_LESC_ABI_H
#define IC_LESC_ABI_H

/* Lesc sched syscall ABI: a7 = 1000 + n, a0 = arg/ret. A switch restores
 * only ra/s0/a0/mepc, so everything else is a clobber. */

#define IC_SCHED_SEND  1002
#define IC_SCHED_RECV  1003
#define IC_SCHED_YIELD 1004

#define IC_CLOB "t0", "t1", "t2", "t3", "t4", "t5", "t6", \
                "a1", "a2", "a3", "a4", "a5", "a6", "memory"

static inline int ic_send(int t) {
    register int a0 __asm__("a0") = t;
    register int a7 __asm__("a7") = IC_SCHED_SEND;
    __asm__ volatile ("ecall" : "+r"(a0), "+r"(a7) : : IC_CLOB);
    return a0;
}

static inline int ic_recv(int t) {
    register int a0 __asm__("a0") = t;
    register int a7 __asm__("a7") = IC_SCHED_RECV;
    __asm__ volatile ("ecall" : "+r"(a0), "+r"(a7) : : IC_CLOB);
    return a0;
}

static inline int ic_yield(void) {
    register int a0 __asm__("a0") = 0;
    register int a7 __asm__("a7") = IC_SCHED_YIELD;
    __asm__ volatile ("ecall" : "+r"(a0), "+r"(a7) : : IC_CLOB);
    return a0;
}

#endif
