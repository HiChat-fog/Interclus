/* interpreter instruction bench: three fixed workloads (mavlink policy,
 * conflict screening with map helpers, a synthetic ALU loop) timed with
 * rdcycle under `qemu-system-riscv32 -M virt -bios none -icount
 * shift=0,align=off,sleep=off -kernel build/fw_bench.elf -nographic`.
 * One count per instruction, so the deltas are exact insn bills. */

#include <stdint.h>
#include "../core/ebpf.h"
#include "../core/ebpf_asm.h"
#include "../modules/policies/mavlink.h"
#include "../modules/policies/screening.h"

#define UART0 ((volatile uint8_t *)0x10000000u)
#define ROUNDS 200u

static void putc_(char c) { UART0[0] = (uint8_t)c; }
static void puts_(const char *s) { while (*s) putc_(*s++); }
static void putdec(uint32_t v) {
    char d[10];
    int n = 0;
    do { d[n++] = (char)('0' + v % 10u); v /= 10u; } while (v);
    while (n) putc_(d[--n]);
}

static inline void cyc(uint32_t *v) {
    __asm__ volatile ("rdcycle %0" : "=r" (*v) :: "memory");
}

static volatile uint32_t sink;

/* 32 mavlink-shaped frames: msgid 33 / 32 / other / non-sigged */
static uint8_t pkts[32u * 16u];
static uint32_t poff[32], plen[32];

/* conflict swarm: positions inside a 64-cell grid, several alert shapes */
#define SW_N 24u
static uint32_t sw[SW_N][4];
static uint32_t map[64];

static const uint64_t alu_prog[] = {
    EBPF_ENC(0xb7, 2, 0, 0, 50),
    EBPF_ENC(0xb7, 3, 0, 0, 1),
    EBPF_ENC(0xb5, 2, 0, 13, 0),
    EBPF_ENC(0x07, 3, 0, 0, 7),
    EBPF_ENC(0x27, 3, 0, 0, 0x27),
    EBPF_ENC(0x47, 3, 0, 0, 0xf0),
    EBPF_ENC(0x57, 3, 0, 0, 0xffff),
    EBPF_ENC(0x67, 3, 0, 0, 3),
    EBPF_ENC(0x77, 3, 0, 0, 2),
    EBPF_ENC(0xa7, 3, 0, 0, 0x5a),
    EBPF_ENC(0x0f, 3, 2, 0, 0),
    EBPF_ENC(0xbf, 4, 3, 0, 0),
    EBPF_ENC(0x1f, 4, 3, 0, 0),
    EBPF_ENC(0xbf, 3, 4, 0, 0),
    EBPF_ENC(0x17, 2, 0, 0, 1),
    EBPF_ENC(0x05, 0, 0, -14, 0),
    EBPF_ENC(0xbf, 0, 3, 0, 0),
    EXIT(),
};
#define ALU_CNT (sizeof alu_prog / sizeof alu_prog[0])

static uint64_t alu_ret_sum;

int main(void) {
    uint32_t t0, t1, i, r;
    uint64_t mav = 0, conf = 0;
    struct ebpf_prog p;
    struct ebpf_result res;

    for (i = 0; i < 32u; i++) {
        uint8_t *f = pkts + i * 16u;
        f[0] = 0xFDu;
        f[1] = (uint8_t)(8u + (i & 7u));
        f[7] = (uint8_t)(i == 0 ? 33u : i == 1 ? 32u : 200u + i);
        f[8] = 0; f[9] = 0;
        f[10] = (uint8_t)(i * 7u); f[11] = 0x54; f[12] = 0x60; f[13] = 0x35;
        poff[i] = i * 16u;
        plen[i] = 14u;
    }
    for (i = 0; i < SW_N; i++) {
        sw[i][0] = (i & 3u) | ((i % 5u) << 8);          /* id + side */
        sw[i][1] = 400u + (i * 37u);                    /* x */
        sw[i][2] = 400u + (i * 53u);                    /* y */
        sw[i][3] = (i % 7u) + 1u;                       /* dt */
    }

    p.region = 0;
    p.ins = POLICY_MAVLINK;
    p.insn_cnt = POLICY_MAVLINK_CNT;
    p.ctx = pkts;
    p.max_steps = 1000000u;
    p.map = 0;
    p.map_cells = 0u;
    cyc(&t0);
    for (r = 0; r < ROUNDS; r++)
        for (i = 0; i < 32u; i++) {
            p.ctx = pkts + poff[i];
            p.ctx_size = plen[i];
            ebpf_run(&p, &res);
            mav += res.retval;
        }
    cyc(&t1);
    sink = (uint32_t)mav;
    puts_("BENCH mavlink=");
    putdec(t1 - t0);

    p.ins = POLICY_CONFLICT;
    p.insn_cnt = POLICY_CONFLICT_CNT;
    p.map = map;
    p.map_cells = 64u;
    cyc(&t0);
    for (r = 0; r < ROUNDS; r++)
        for (i = 0; i < SW_N; i++) {
            p.ctx = (const uint8_t *)sw[i];
            p.ctx_size = 16u;
            ebpf_run(&p, &res);
            conf += res.retval;
        }
    cyc(&t1);
    sink += (uint32_t)conf;
    puts_(" conflict=");
    putdec(t1 - t0);

    p.ins = alu_prog;
    p.insn_cnt = ALU_CNT;
    p.ctx = pkts;
    p.ctx_size = 16u;
    p.map = 0;
    p.map_cells = 0u;
    alu_ret_sum = 0;
    cyc(&t0);
    for (r = 0; r < ROUNDS; r++) {
        ebpf_run(&p, &res);
        alu_ret_sum += res.retval;
    }
    cyc(&t1);
    sink += (uint32_t)alu_ret_sum;
    puts_(" alu=");
    putdec(t1 - t0);
    puts_(" ret=");
    putdec((uint32_t)(alu_ret_sum & 0xffffu));
    puts_(" sink=");
    putdec(sink);
    puts_("\n== BENCH DONE ==\n");
    for (;;) { __asm__ volatile ("wfi"); }
}

__asm__(
    ".section .text.startup\n"
    ".globl _start\n"
    "_start:\n"
    "  lui  sp, %hi(_stack_top)\n"
    "  addi sp, sp, %lo(_stack_top)\n"
    "  j    main\n"
);
