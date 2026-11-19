/* interval-domain ledger: the verifier's transfer function is audited
 * against the interpreter on singleton states. For every ALU shape and
 * every edge-value operand pair, the concrete result must land inside
 * the inferred interval whenever that interval is finite; a WIDE result
 * carries no constraint and is only counted. Build:
 *   gcc -O2 -o test_ledger tests/test_ledger.c core/ebpf.c */

#include <stdio.h>
#include <stdint.h>
#include "../core/ebpf.h"
#include "../core/ebpf_asm.h"
#include "../core/loader.c"

static int bad, n_scalar, n_wide, n_fault;

static void st_seed(vstate *s, uint32_t a, uint32_t b) {
    st_init(s);
    s->type = set_type(0u, 1u, T_CTX);           /* r1 arrives as PTR_CTX */
    s->type = set_type(s->type, 2u, T_SCALAR);
    s->lo[2] = a; s->hi[2] = a;
    s->type = set_type(s->type, 3u, T_SCALAR);
    s->lo[3] = b; s->hi[3] = b;
}

/* materialize r2=a r3=b, run one operation, return r0 through exit */
static int run_op(uint64_t op, uint32_t a, uint32_t b, uint64_t *out) {
    uint64_t ins[8];
    struct ebpf_prog p;
    struct ebpf_result r;
    static const uint8_t ctx[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
                                     12, 13, 14, 15 };
    static uint32_t map[4] = { 7, 7, 7, 7 };
    uint32_t n = 0;
    ins[n++] = EBPF_ENC(0xb4, 2, 0, 0, (int32_t)a);
    ins[n++] = EBPF_ENC(0xb4, 3, 0, 0, (int32_t)b);
    ins[n++] = op;
    ins[n++] = EBPF_ENC(0xbf, 0, 2, 0, 0);
    ins[n++] = EXIT();
    p.region = 0;
    p.ins = ins;
    p.insn_cnt = n;
    p.ctx = ctx;
    p.ctx_size = 16u;
    p.max_steps = 64u;
    p.map = map;
    p.map_cells = 4u;
    map[0] = 7u; map[1] = 7u; map[2] = 7u; map[3] = 7u;
    if (ebpf_run(&p, &r) != 0) return (int)r.fault;
    *out = r.retval;
    return EBPF_OK;
}

static void audit(uint64_t op, uint8_t dst, uint32_t a, uint32_t b) {
    vstate in, out;
    uint64_t v = 0;
    int f;
    st_seed(&in, a, b);
    st_transfer(op, &in, &out);
    if (reg_type(out.type, dst) != T_SCALAR) { n_wide++; return; }
    f = run_op(op, a, b, &v);
    if (f != EBPF_OK) { n_fault++; return; }
    n_scalar++;
    if (v < out.lo[dst] || v > out.hi[dst]) {
        bad++;
        printf("LEDGER VIOLATION op=%016llx dst=r%u a=%08x b=%08x "
               "actual=%016llx claimed=[%08x,%08x]\n",
               (unsigned long long)op, dst, a, b, (unsigned long long)v,
               out.lo[dst], out.hi[dst]);
    }
}

static const uint32_t V[] = {
    0u, 1u, 2u, 3u, 0x0Fu, 0x7Fu, 0xFFu, 0x100u, 31u, 32u, 33u, 63u, 64u,
    65u, 0xFFFFu, 0x10000u, 0x7FFFFFFEu, 0x7FFFFFFFu, 0x80000000u,
    0x80000001u, 0xC0000000u, 0xF0F0F0F0u, 0xFFFFFFFEu, 0xFFFFFFFFu
};
#define V_N (sizeof V / sizeof V[0])

static void sweep_alu(void) {
    static const uint8_t ops[] = { 0x00, 0x10, 0x20, 0x30, 0x40, 0x50,
                                   0x60, 0x70, 0x90, 0xa0, 0xb0, 0xc0 };
    for (unsigned w = 0; w < 2u; w++) {
        uint8_t cls = w ? 0x07u : 0x04u;
        for (unsigned o = 0; o < sizeof ops / sizeof ops[0]; o++) {
            uint64_t imm = EBPF_ENC((uint8_t)(ops[o] | cls), 2, 0, 0, 0);
            uint64_t reg = EBPF_ENC((uint8_t)(ops[o] | cls | 0x08u), 2, 3, 0, 0);
            if (!opcode_known((uint8_t)imm)) continue;
            for (unsigned i = 0; i < V_N; i++)
                for (unsigned j = 0; j < V_N; j++) {
                    audit(imm | ((uint64_t)V[j] << 32), 2u, V[i], V[j]);
                    audit(reg, 2u, V[i], V[j]);
                }
        }
        audit(EBPF_ENC((uint8_t)(0x80u | cls), 2, 0, 0, 0), 2u, 0u, 0u);
        for (unsigned i = 0; i < V_N; i++)
            audit(EBPF_ENC((uint8_t)(0x80u | cls), 2, 0, 0, 0), 2u, V[i], 0u);
        for (unsigned i = 0; i < V_N; i++)
            for (unsigned k = 0; k < 3u; k++) {
                static const uint32_t sz[3] = { 16u, 32u, 64u };
                audit(EBPF_ENC((uint8_t)(0xd0u | cls | 0x08u), 2, 0, 0,
                               (int32_t)sz[k]), 2u, V[i], 0u);
            }
    }
}

static void sweep_ldx(void) {
    static const uint8_t ops[] = { 0x61, 0x71, 0x69, 0x79, 0x60, 0x68,
                                   0x70, 0x78 };
    static const uint32_t off[3] = { 0u, 1u, 8u };
    for (unsigned o = 0; o < sizeof ops / sizeof ops[0]; o++)
        for (unsigned k = 0; k < 3u; k++) {
            vstate in, out;
            uint64_t op = EBPF_ENC(ops[o], 0, 1, (int16_t)off[k], 0);
            st_seed(&in, 0u, 0u);
            st_transfer(op, &in, &out);
            if (reg_type(out.type, 0u) != T_SCALAR) { n_wide++; continue; }
            {
                struct ebpf_prog p;
                struct ebpf_result r;
                static const uint8_t ctx[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8,
                                                 9, 10, 11, 12, 13, 14, 15 };
                p.region = 0;
                p.ins = &op;
                p.insn_cnt = 1u;
                p.ctx = ctx;
                p.ctx_size = 16u;
                p.max_steps = 16u;
                p.map = 0;
                p.map_cells = 0u;
                if (ebpf_run(&p, &r) != 0) { n_fault++; continue; }
                n_scalar++;
                if (r.retval < out.lo[0u] || r.retval > out.hi[0u]) {
                    bad++;
                    printf("LEDGER VIOLATION ldx op=%02x off=%u "
                           "actual=%016llx claimed=[%08x,%08x]\n",
                           ops[o], off[k], (unsigned long long)r.retval,
                           out.lo[0u], out.hi[0u]);
                }
            }
        }
}

static void sweep_call(void) {
    struct ebpf_prog p;
    struct ebpf_result r;
    static const uint8_t ctx[16] = { 0 };
    static uint32_t map[4] = { 7, 7, 7, 7 };
    vstate in, out;
    uint64_t c1 = CALL(1), c2 = CALL(2);
    st_seed(&in, 0u, 0u);
    st_transfer(c1, &in, &out);
    p.region = 0;
    p.ins = &c1;
    p.insn_cnt = 1u;
    p.ctx = ctx;
    p.ctx_size = 16u;
    p.max_steps = 16u;
    p.map = map;
    p.map_cells = 4u;
    if (ebpf_run(&p, &r) == 0) {
        n_scalar++;
        if (r.retval > out.hi[0u]) {
            bad++;
            printf("LEDGER VIOLATION call1 actual=%016llx claimed=[%08x,%08x]\n",
                   (unsigned long long)r.retval, out.lo[0u], out.hi[0u]);
        }
    }
    st_seed(&in, 9u, 9u);
    st_transfer(c2, &in, &out);
    {
        uint64_t pre[2] = { EBPF_ENC(0xb4, 2, 0, 0, 9), CALL(2) };
        p.ins = pre;
        p.insn_cnt = 2u;
        if (ebpf_run(&p, &r) == 0) {
            n_scalar++;
            if (r.retval != out.lo[0u] || r.retval != out.hi[0u]) {
                bad++;
                printf("LEDGER VIOLATION call2 actual=%016llx "
                       "claimed=[%08x,%08x]\n", (unsigned long long)r.retval,
                       out.lo[0u], out.hi[0u]);
            }
        }
    }
}

static void regress(void) {
    /* mod32/div32 by a register whose low 32 bits are zero while the
       full 64-bit value is not: the zero guard must test the width the
       hardware divides, or the x86 host dies of SIGFPE */
    static const uint8_t ctx[16] = { 0 };
    static uint32_t map[4] = { 7, 7, 7, 7 };
    struct ebpf_prog p;
    struct ebpf_result r;
    uint64_t mod[] = { MOV64I(2, 0x7FFFFFFF), ADD64I(2, 0x7FFFFFFF),
                       ADD64I(2, 2), EBPF_ENC(0x9c, 0, 2, 0, 0), EXIT() };
    uint64_t div[] = { MOV64I(2, 0x7FFFFFFF), ADD64I(2, 0x7FFFFFFF),
                       ADD64I(2, 2), EBPF_ENC(0x3c, 0, 2, 0, 0), EXIT() };
    uint64_t okmod[] = { MOV64I(2, 3), EBPF_ENC(0x9c, 0, 2, 0, 0), EXIT() };
    p.region = 0;
    p.ins = mod;
    p.insn_cnt = 5u;
    p.ctx = ctx;
    p.ctx_size = 16u;
    p.max_steps = 64u;
    p.map = map;
    p.map_cells = 4u;
    if (ebpf_run(&p, &r) != 0 && r.fault == EBPF_FAULT_DIV0) {
        /* the fault is the contract; anything else (crash) is the bug */
    } else {
        bad++;
        printf("REGRESSION mod32 u32-zero divisor: fault=%u\n", r.fault);
    }
    p.ins = div;
    if (ebpf_run(&p, &r) != 0 && r.fault == EBPF_FAULT_DIV0) {
    } else {
        bad++;
        printf("REGRESSION div32 u32-zero divisor: fault=%u\n", r.fault);
    }
    p.ins = okmod;
    p.insn_cnt = 3u;
    if (ebpf_run(&p, &r) == 0 && r.retval == 0) {
    } else {
        bad++;
        printf("REGRESSION mod32 plain: fault=%u ret=%llx\n", r.fault,
               (unsigned long long)r.retval);
    }
}

int main(void) {
    sweep_alu();
    sweep_ldx();
    sweep_call();
    regress();
    printf("DIGEST ledger scalar=%d wide=%d fault=%d\n",
           n_scalar, n_wide, n_fault);
    printf("RESULT: LEDGER %s (%d violations)\n", bad ? "FAIL" : "PASS", bad);
    return bad != 0;
}
