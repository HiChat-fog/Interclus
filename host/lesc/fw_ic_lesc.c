/* Lesc-hosted Interclus firmware (board). M-mode is Lesc's kernel; the
 * units are ordinary U-mode Lesc tasks. STAGE2 runs three tasks:
 * monitor, attacker, coordinator. */

#include <stdint.h>
#include "lpmp.h"
#include "lazymm/lazymm.h"
#include "lesc/lesc.h"
#include "sched/sched.h"
#include "sched/sched_abi.h"

void lpmp_puts(const char *s);
void lpmp_putdec(uint32_t v);
void lpmp_puthex(uint32_t v);
void lpmp_exit(int code);
extern uint32_t sched_task_img[];

uint32_t lpmp_t0_ticks;

/* The LPMP trap object references these. */
volatile uint32_t probe_result;
int probe(void) { return 0; }

void lpmp_m_resume(void) {
    lpmp_puts("stray resume\n");
    lpmp_exit(9);
}

#define IMG_A 0x08010000u
#define IMG_B 0x08018000u
#define IMG_C 0x0801C000u

/* Board window cold source: each page reads its own zeroed swap slot.
 * A 4 KiB .bss zero page would collide with .st_fixed at 0x20000200. */
static void win_zero(void) {
    volatile uint32_t *s = (volatile uint32_t *)LZM_SWAP;
    for (uint32_t i = 0; i < (LZM_PAGES * LZM_PAGE) / 4u; i++) s[i] = 0;
    for (uint32_t p = 0; p < LZM_PAGES; p++)
        lazymm_map(p, LZM_SWAP + p * LZM_PAGE);
}

int lpmp_boot(void) {
    lpmp_t0_ticks = *(volatile uint32_t *)0xE000F008u;
    lesc_init();
    lpmp_puts("boot-ic-lesc\n");
    lazymm_init();
    win_zero();
#ifdef STAGE2
    sched_expect_kill = 1;
    sched_expect_wake = 0;
    sched_expect_block = 0;
    sched_init(IMG_A + 0x40u, IMG_B + 0x40u, IMG_C + 0x40u, 0);
    sched_task_img[0] = 0;
    sched_task_img[1] = 0;
    sched_task_img[2] = 0;
#else
    sched_expect_kill = 0;
    sched_expect_wake = 0;
    sched_expect_block = 0;
    sched_init(IMG_A + 0x40u, 0, 0, 0);
    sched_task_img[0] = 0;
#endif
    sched_start();
    return 0;
}
