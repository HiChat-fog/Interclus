/* Lesc-hosted unit roles. One raw XIP image per role: ROLE 1 monitor,
 * ROLE 2 coordinator, ROLE 3 attacker. .data/.bss live in the LazyMM
 * window at DVA; the mailbox page is the only IPC channel. */

#include <stdint.h>
#include "../../core/unit.h"
#include "../../core/ebpf_asm.h"
#include "../../core/loader.h"
#include "../../modules/policies/mavlink.h"
#include "abi.h"

#define MB      ((volatile uint32_t *)0x20001400u)
#define MB_CNT  (MB[1])
#define MB_PROG ((volatile uint64_t *)(MB + 64))
#define MB_V    ((volatile uint32_t *)(MB + 192))

/* Baked packets: one per policy outcome. */
static const uint8_t pkts[8][16] = {
    { 0x00, 14, 0, 0, 0, 0, 0, 33, 0, 0, 0x00, 0x00, 0x00, 0x00, 0, 0 },
    { 0xFD, 14, 0, 0, 0, 0, 0, 33, 0, 0, 0x01, 0xE9, 0xA4, 0x35, 0, 0 },
    { 0xFD, 14, 0, 0, 0, 0, 0, 33, 0, 0, 0x00, 0xE9, 0xA4, 0x35, 0, 0 },
    { 0xFD, 14, 0, 0, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0 },
    { 0xFD, 14, 0, 0, 0, 0, 0, 0,  0, 0, 0, 0, 0, 0, 0, 0 },
    { 0xFD, 14, 0, 0, 0, 0, 0, 200, 0, 0, 0, 0, 0, 0, 0, 0 },
    { 0xFD, 241, 0, 0, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0 },
    { 0xFD, 241, 0, 0, 0, 0, 0, 33, 0, 0, 0, 0, 0, 0, 0, 0 },
};
static const uint32_t poff[8] = { 0, 16, 32, 48, 64, 80, 96, 112 };
static const uint32_t plen[8] = { 14, 14, 14, 14, 14, 14, 16, 16 };
static const uint32_t want[8] = { 0, 4, 1, 1, 1, 2, 3, 3 };

static const uint64_t bad_prog[] = { LDXB(0, 1, 16), EXIT() };

#if ROLE == 1

#include "../../modules/monitor.c"

static volatile uint32_t mode_word = IC_UNIT_MODE_MAVLINK;
static volatile uint32_t prog_cnt_self;
static uint32_t out_v[8], out_i[8];
static uint32_t out_f[2];
static ic_vfy_ws ws;
static ic_unit_ctx uc;

static void ctx_init(void) {
    uc.mode = &mode_word;
    uc.pkts = pkts[0];
    uc.off = poff;
    uc.len = plen;
    uc.npkt = 8;
    uc.mav_verd = out_v;
    uc.mav_insns = out_i;
    uc.mav_fault = out_f;
    uc.prog_cnt = &prog_cnt_self;
}

static int role_main(void) {
    ctx_init();
#ifdef STAGE2
    ic_send(2);
    ic_recv(2);
    uc.prog = (const volatile uint64_t *)MB_PROG;
    uc.prog_cnt = (const volatile uint32_t *)&MB_CNT;
    monitor_run(&uc);
    for (uint32_t i = 0; i < 8u; i++) {
        MB_V[i * 2u] = out_v[i];
        MB_V[i * 2u + 1u] = out_i[i];
    }
    ic_send(2);
    return 0;
#else
    if (ic_program_check_ws(POLICY_MAVLINK, POLICY_MAVLINK_CNT, 14u, 0, 0)
        != IC_ERR_ARGUMENT) return 10;
    if (ic_program_check_ws(POLICY_MAVLINK, POLICY_MAVLINK_CNT, 14u, 0,
                            &ws) != IC_OK) return 11;
    if (ic_program_check_ws(bad_prog, 2u, 14u, 0, &ws)
        != IC_ERR_VALIDATE) return 12;
    monitor_run(&uc);
    for (uint32_t i = 0; i < 8u; i++)
        if (out_v[i] != want[i]) return 20 + (int)i;
    return 0;
#endif
}

#elif ROLE == 2

static ic_vfy_ws ws;

static int role_main(void) {
    if (ic_program_check_ws(bad_prog, 2u, 14u, 0, &ws)
        != IC_ERR_VALIDATE) return 31;
    if (ic_program_check_ws(POLICY_MAVLINK, POLICY_MAVLINK_CNT, 14u, 0,
                            &ws) != IC_OK) return 32;
    ic_recv(0);
    MB_CNT = POLICY_MAVLINK_CNT;
    for (uint32_t i = 0; i < POLICY_MAVLINK_CNT; i++)
        MB_PROG[i] = POLICY_MAVLINK[i];
    ic_send(0);
    ic_recv(0);
    for (uint32_t i = 0; i < 8u; i++)
        if (MB_V[i * 2u] != want[i]) return 40 + (int)i;
    return 0;
}

#else

#include "../../modules/attacker.c"

static ic_unit_ctx ac;

static int role_main(void) {
    ac.own = (volatile uint32_t *)0x08000000u;   /* fw flash: no grant */
    vec_own(&ac);                                /* store fault kills us */
    return 1;
}

#endif

int unit_main(void) {
    return role_main();
}
