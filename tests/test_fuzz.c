/* structured soundness fuzz. Seeded random programs biased toward
 * boundary arithmetic, context loads, helpers, and well-formed loops.
 * Invariant for every verifier-accepted program: no memory access
 * outside the declared windows — enforced by PROT_NONE guard pages, not
 * by the interpreter's own checks — plus the E35 fault-class theorem
 * (fault ∈ {OK, DIV0, MEM, FP, STEPS}) and run-to-run determinism.
 * Also hammers the verifier with adversarial CFGs under a wall-clock
 * bound: a hang or a crash is a finding. Build:
 *   gcc -O2 -o test_fuzz tests/test_fuzz.c core/ebpf.c
 * Usage: test_fuzz [seed] [count] */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <sys/mman.h>
#include "../core/ebpf.h"
#include "../core/loader.h"
#include "../core/ebpf_asm.h"
#include "../modules/policies/mavlink.h"
#include "../modules/policies/screening.h"

#define MAXI       64u
#define PAGE       4096u
#define DEF_SEED   0xC0FFEEull
#define DEF_COUNT  200000u
#define WATCHDOG   900u

static int violations, accepted, rejected;
static unsigned long long digest;

static uint64_t rng;
static uint32_t rnd(void) {
    rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
    return (uint32_t)((rng * 0x2545F4914F6CDD1Dull) >> 32);
}

/* ---- guard-page sandbox ---- */

static sigjmp_buf jb;
static volatile sig_atomic_t tripped;
static uint8_t *ctx_ring, *map_ring;
static uint8_t *g_ctx;
static uint32_t *g_map;
static uint32_t g_cells;

static void on_segv(int sig, siginfo_t *si, void *uc) {
    (void)sig; (void)si; (void)uc;
    tripped = 1;
    siglongjmp(jb, 1);
}

static void sandbox_init(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGSEGV, &sa, 0);
    sigaction(SIGBUS, &sa, 0);
    ctx_ring = mmap(0, 3u * PAGE, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    map_ring = mmap(0, 3u * PAGE, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ctx_ring == MAP_FAILED || map_ring == MAP_FAILED) {
        printf("RESULT: FUZZ FAIL (mmap)\n");
        exit(2);
    }
    mprotect(ctx_ring, PAGE, PROT_NONE);
    mprotect(ctx_ring + 2u * PAGE, PAGE, PROT_NONE);
    mprotect(map_ring, PAGE, PROT_NONE);
    mprotect(map_ring + 2u * PAGE, PAGE, PROT_NONE);
}

/* ---- generator ---- */

static const int32_t IMMS[] = { 0, 1, -1, 2, -2, 3, 7, 16, 31, 32, 33, 63,
                                64, 255, 256, 1000000, 0x7FFFFFFF,
                                (int32_t)0x80000000, (int32_t)0xFFFFFFF0,
                                (int32_t)0xFFFFFFFF };
#define IMMS_N (sizeof IMMS / sizeof IMMS[0])
static const uint8_t LDXOPS[] = { 0x61, 0x71, 0x69, 0x79 };
static const uint8_t JOPS[] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
                                0xa0, 0xb0, 0xc0, 0xd0 };

static uint32_t pick_written(uint32_t written) {
    uint32_t r = rnd() % 32u, i;
    for (i = 0; i < 11u; i++)
        if (written & (1u << ((r + i) % 11u))) return (r + i) % 11u;
    return 2u;
}

/* returns insn count */
static uint32_t generate(uint64_t *ins, uint32_t *ctx_size, ic_region *reg,
                         int *use_region) {
    uint32_t pc = 0, written = 0;
    int r1_scalar = 0, pure = 1;
    *ctx_size = (rnd() % 2u) ? 16u : (uint32_t)(const uint32_t[]){
        4u, 13u, 14u, 32u, 33u, 128u }[rnd() % 6u];
    *use_region = (int)(rnd() & 1u);
    if (*use_region) {
        reg->base = 0x80216000u;
        reg->cells = (rnd() & 1u) ? 4u : 64u;
        reg->perms = (rnd() % 8u) == 0u ? IC_REGION_R
                                        : (IC_REGION_R | IC_REGION_W);
    }
    while (pc < MAXI - 2u) {
        if (!written) {
            /* first insn must be a blind writer or the program dies on
               the read-before-write gate */
            if (rnd() & 1u) {
                ins[pc++] = EBPF_ENC(0xb7, 2u + rnd() % 8u, 0, 0,
                                     IMMS[rnd() % IMMS_N]);
            } else {
                ins[pc++] = EBPF_ENC(0x61, 2u + rnd() % 8u, 1, 0, 0);
            }
            written |= 1u << (uint32_t)((ins[pc - 1u] >> 8) & 0xfu);
            continue;
        }
        /* the ranking proof replays the whole preamble as straight-line
           code, so a loop is only provable before any jump or exit */
        if (pure && pc + 4u <= MAXI - 2u && (rnd() % 100u) < 15u) {
            uint32_t c = 2u + rnd() % 8u, k0 = 1u + rnd() % 255u;
            uint32_t step = 1u + rnd() % 3u, kind = rnd() % 3u;
            int32_t k = (kind == 0) ? 0
                      : (kind == 1) ? (int32_t)(1u + rnd() % k0)
                      : (int32_t)k0;
            ins[pc++] = EBPF_ENC(0xb7, c, 0, 0, (int32_t)k0);
            ins[pc++] = EBPF_ENC((uint8_t)(kind == 2 ? 0x15u
                              : kind == 1 ? 0xa5u : 0xb5u), c, 0, 3, k);
            ins[pc++] = EBPF_ENC(0x17, c, 0, 0, (int32_t)step);
            ins[pc++] = EBPF_ENC(0x05, 0, 0, -3, 0);
            written |= 1u << c;
            pure = 0;
            continue;
        }
        {
            uint32_t roll = rnd() % 100u;
            if (roll < 34) {
                static const uint8_t aops[] = { 0x00, 0x10, 0x20, 0x30,
                                                0x40, 0x50, 0x60, 0x70,
                                                0x90, 0xa0, 0xb0 };
                uint8_t cls = (rnd() & 1u) ? 0x07u : 0x04u;
                uint8_t ao = aops[rnd() % 11u];
                uint32_t d;
                if (ao == 0xb0u) {
                    d = (rnd() % 16u) ? pick_written(written)
                                      : (rnd() % 10u);
                    if ((rnd() % 32u) == 0u) d = 10u;
                    if (rnd() & 1u) {
                        ins[pc++] = EBPF_ENC((uint8_t)(ao | cls), d, 0, 0,
                                             IMMS[rnd() % IMMS_N]);
                    } else {
                        uint32_t s = (rnd() % 16u) ? pick_written(written)
                                                   : (rnd() % 11u);
                        ins[pc++] = EBPF_ENC((uint8_t)(ao | cls | 0x08u),
                                             d, s, 0, 0);
                    }
                } else {
                    d = pick_written(written);
                    if (ao == 0x60u || ao == 0x70u || ao == 0xc0u ||
                        (rnd() & 1u)) {
                        ins[pc++] = EBPF_ENC((uint8_t)(ao | cls), d, 0, 0,
                                             IMMS[rnd() % IMMS_N]);
                    } else {
                        uint32_t s = (rnd() % 16u) ? pick_written(written)
                                                   : (rnd() % 11u);
                        ins[pc++] = EBPF_ENC((uint8_t)(ao | cls | 0x08u),
                                             d, s, 0, 0);
                    }
                }
                written |= 1u << d;
                if (d == 1u) r1_scalar = 1;
            } else if (roll < 48) {
                uint32_t d = (rnd() % 16u) ? pick_written(written)
                                           : (rnd() % 10u);
                int32_t off;
                uint32_t r = rnd() % 10u;
                if (*ctx_size < 8u || r < 7u)
                    off = (*ctx_size < 4u)
                              ? 0
                              : (int32_t)(rnd() % (*ctx_size - 3u));
                else if (r == 7u) off = (int32_t)*ctx_size - 1;
                else if (r == 8u) off = -1;
                else off = 32767;
                if ((rnd() % 16u) == 0u) d = 10u;
                ins[pc++] = EBPF_ENC(LDXOPS[rnd() % 4u], d,
                                     r1_scalar ? (rnd() & 1u) : 0, off, 0);
                written |= 1u << d;
                if (d == 1u) r1_scalar = 1;
            } else if (roll < 56) {
                if (!(written & 2u)) {
                    ins[pc++] = EBPF_ENC(0xb7, 2, 0, 0,
                                         IMMS[rnd() % IMMS_N]);
                    written |= 2u;
                }
                ins[pc++] = CALL(1u + (rnd() & 1u));
                written |= 1u;
            } else if (roll < 78) {
                uint8_t cls = (rnd() & 1u) ? 0x06u : 0x05u;
                uint8_t jo = JOPS[rnd() % 11u];
                int32_t off;
                /* forward targets keep the program alive; a small wild
                   share feeds the rejection paths */
                off = ((rnd() % 20u) < 18u)
                          ? (int32_t)(rnd() % (MAXI - 2u - pc))
                          : (int32_t)(rnd() % 17u) - 8;
                pure = 0;
                if (rnd() & 1u)
                    ins[pc++] = EBPF_ENC((uint8_t)(jo | cls),
                                         pick_written(written), 0, off,
                                         IMMS[rnd() % IMMS_N]);
                else {
                    uint32_t d = pick_written(written);
                    uint32_t s = (rnd() % 16u) ? pick_written(written)
                                               : (rnd() % 11u);
                    ins[pc++] = EBPF_ENC((uint8_t)(jo | cls | 0x08u), d, s,
                                         off, 0);
                }
            } else if (roll < 86) {
                int32_t joff = ((rnd() % 20u) < 18u)
                                   ? (int32_t)(rnd() % (MAXI - 2u - pc))
                                   : (int32_t)(rnd() % 17u) - 8;
                ins[pc] = EBPF_ENC(0x05, 0, 0, joff, 0);
                pc++;
                pure = 0;
            } else {
                ins[pc++] = EXIT();
                written |= 1u;
                pure = 0;
            }
        }
    }
    if (!(written & 1u))
        ins[pc++] = EBPF_ENC(0xb7, 0, 0, 0, (int32_t)(rnd() % 64u));
    ins[pc++] = EXIT();
    return pc;
}

/* ---- the oracle ---- */

static int benign(uint8_t f) {
    return f == EBPF_OK || f == EBPF_FAULT_DIV0 || f == EBPF_FAULT_MEM ||
           f == EBPF_FAULT_FP || f == EBPF_FAULT_STEPS;
}

static void dump(const uint64_t *ins, uint32_t cnt, uint32_t ctx_size,
                 const ic_region *reg, int use_region, unsigned long long idx) {
    uint32_t i;
    printf("VIOLATION idx=%llu seed=%llu ctx=%u region=%d cells=%u\n",
           idx, (unsigned long long)rng, ctx_size, use_region,
           use_region ? reg->cells : 0u);
    for (i = 0; i < cnt; i++)
        printf("  [%2u] %016llx\n", i, (unsigned long long)ins[i]);
}

static void one_case(uint64_t *ins, unsigned long long idx) {
    ic_region reg;
    uint32_t ctx_size, cnt;
    int use_region;
    ic_status v;
    struct ebpf_prog p;
    struct ebpf_result r1, r2;
    cnt = generate(ins, &ctx_size, &reg, &use_region);
    v = ic_program_check_ctx(ins, cnt, ctx_size, use_region ? &reg : 0);
    if (v != IC_OK) {
        rejected++;
        digest = digest * 3u + (unsigned)v;
#ifdef FUZZ_DBG
        if (rejected <= 40u) {
            uint64_t trial[MAXI];
            uint32_t pc2;
            for (pc2 = 0; pc2 < cnt; pc2++) {
                memcpy(trial, ins, cnt * sizeof trial[0]);
                trial[pc2] = EXIT();
                if (ic_program_check_ctx(trial, cnt, ctx_size,
                                         use_region ? &reg : 0) == IC_OK)
                    break;
            }
            printf("single-exit culprit pc = %u%s\n", pc2,
                   pc2 == cnt ? " (none — multi-insn issue)" : "");
            dump(ins, cnt, ctx_size, &reg, use_region, idx);
        }
#endif
        return;
    }
    accepted++;
    g_ctx = ctx_ring + PAGE + (PAGE - ctx_size);
    {
        uint32_t i;
        for (i = 0; i < ctx_size; i++) g_ctx[i] = (uint8_t)rnd();
    }
    g_cells = use_region ? reg.cells : 4u;
    g_map = (uint32_t *)(map_ring + PAGE + (PAGE - 4u * g_cells));
    {
        static uint32_t map_init[64];
        uint32_t i;
        for (i = 0; i < g_cells; i++) {
            map_init[i] = rnd();
            g_map[i] = map_init[i];
        }
        p.region = use_region ? &reg : 0;
        p.ins = ins;
        p.insn_cnt = cnt;
        p.ctx = g_ctx;
        p.ctx_size = ctx_size;
        p.max_steps = 4096u;
        p.map = g_map;
        p.map_cells = g_cells;
        tripped = 0;
        if (sigsetjmp(jb, 1) == 0) {
            ebpf_run(&p, &r1);
        } else {
            dump(ins, cnt, ctx_size, &reg, use_region, idx);
            printf("  ^ accepted program escaped its windows (SIGSEGV)\n");
            violations++;
            return;
        }
        if (!benign(r1.fault)) {
            dump(ins, cnt, ctx_size, &reg, use_region, idx);
            printf("  ^ accepted program faulted %u\n", r1.fault);
            violations++;
            return;
        }
        /* helper 2 mutates the grid; restore the seed state so the
           determinism check compares like with like */
        for (i = 0; i < g_cells; i++) g_map[i] = map_init[i];
        if (sigsetjmp(jb, 1) == 0) {
            ebpf_run(&p, &r2);
        } else {
            dump(ins, cnt, ctx_size, &reg, use_region, idx);
            printf("  ^ accepted program escaped its windows (SIGSEGV, run 2)\n");
            violations++;
            return;
        }
    }
    if (r1.fault != r2.fault || r1.retval != r2.retval ||
        r1.insns_executed != r2.insns_executed) {
        dump(ins, cnt, ctx_size, &reg, use_region, idx);
        printf("  ^ nondeterministic run\n");
        violations++;
        return;
    }
    digest = digest * 3u + r1.fault;
    digest ^= r1.retval;
    digest = digest * 5u + r1.insns_executed;
}

/* ---- adversarial CFG battery for the verifier itself ---- */

static uint64_t B1[MAXI], B2[MAXI], B3[MAXI], B4[MAXI], B5[MAXI];

static void battery_build(void) {
    uint32_t i;
    for (i = 0; i < MAXI; i++)                    /* overlapping back edges */
        B1[i] = (i % 4u == 3u) ? EBPF_ENC(0x05, 0, 0, -3, 0)
                               : EBPF_ENC(0xb7, 2, 0, 0, (int32_t)i);
    for (i = 0; i < MAXI; i++)                    /* merge diamonds */
        B2[i] = (i % 2u) ? EBPF_ENC(0x15, 2, 0, 1, (int32_t)i)
                         : EBPF_ENC(0xb7, 2, 0, 0, (int32_t)i);
    for (i = 0; i < MAXI; i += 2u) {              /* BOTTOM/SCALAR ping-pong */
        B3[i] = EBPF_ENC(0xb7, 5, 0, 0, (int32_t)i);
        B3[i + 1u] = EBPF_ENC(0x55, 5, 0, 1, (int32_t)i);
    }
    for (i = 0; i < MAXI; i += 4u) {              /* nested bounded shapes */
        B4[i] = EBPF_ENC(0xb7, 2, 0, 0, 9);
        B4[i + 1u] = EBPF_ENC(0xb5, 2, 0, 2, 0);
        B4[i + 2u] = EBPF_ENC(0x17, 2, 0, 0, 1);
        B4[i + 3u] = EBPF_ENC(0x05, 0, 0, -3, 0);
    }
    B5[0] = EBPF_ENC(0x61, 2, 1, 0, 0);           /* widening pump */
    B5[1] = EBPF_ENC(0xb5, 2, 0, 2, 0);
    B5[2] = EBPF_ENC(0x17, 2, 0, 0, 1);
    B5[3] = EBPF_ENC(0x05, 0, 0, -3, 0);
    for (i = 4; i < MAXI; i++) B5[i] = EBPF_ENC(0xb7, 3, 0, 0, (int32_t)i);
}

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void battery(void) {
    const struct { uint64_t *ins; const char *n; } B[] = {
        { B1, "backedges" }, { B2, "diamonds" }, { B3, "pingpong" },
        { B4, "nested" }, { B5, "widen" },
    };
    unsigned k;
    for (k = 0; k < sizeof B / sizeof B[0]; k++) {
        double t0 = now_s();
        ic_status v = ic_program_check(B[k].ins, MAXI);
        double dt = now_s() - t0;
        digest = digest * 3u + (unsigned)v;
        if (v != IC_OK && v != IC_ERR_VALIDATE && v != IC_ERR_ARGUMENT) {
            printf("VIOLATION battery %s odd verdict %d\n", B[k].n, (int)v);
            violations++;
        }
        if (dt > 0.5) {
            printf("VIOLATION battery %s took %.3fs\n", B[k].n, dt);
            violations++;
        }
        printf("  battery %-10s verdict=%d %.4fs\n", B[k].n, (int)v, dt);
    }
    {
        /* sentinel: the shipped policies must keep verifying */
        static const ic_region rw = { 0x80216000u, 64u,
                                      IC_REGION_R | IC_REGION_W };
        if (ic_program_check_ctx(POLICY_MAVLINK, POLICY_MAVLINK_CNT, 14u, 0)
            != IC_OK) {
            printf("VIOLATION sentinel mavlink\n");
            violations++;
        }
        if (ic_program_check_ctx(POLICY_CONFLICT, POLICY_CONFLICT_CNT, 18u,
                                 &rw) != IC_OK) {
            printf("VIOLATION sentinel conflict\n");
            violations++;
        }
    }
}

static void on_alarm(int sig) {
    (void)sig;
    printf("RESULT: FUZZ FAIL (watchdog: verifier hung)\n");
    _exit(3);
}

int main(int argc, char **argv) {
    static uint64_t ins[MAXI];
    unsigned long long i, count = DEF_COUNT;
    double t0;
    signal(SIGALRM, on_alarm);
    alarm(WATCHDOG);
    rng = (argc > 1) ? strtoull(argv[1], 0, 0) : DEF_SEED;
    if (argc > 2) count = strtoull(argv[2], 0, 0);
    if (!rng) rng = 1;
    sandbox_init();
    battery_build();
    battery();
    t0 = now_s();
    for (i = 0; i < count; i++) one_case(ins, i);
    printf("DIGEST fuzz accepted=%u rejected=%u %016llx %.1fs\n",
           accepted, rejected, digest, now_s() - t0);
    printf("RESULT: FUZZ %s (%d violations)\n",
           violations ? "FAIL" : "PASS", violations);
    return violations != 0;
}
