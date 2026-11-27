#!/usr/bin/env bash
# Lesc-hosted Interclus: board firmware + U-mode unit images.
# Lesc sources are read-only (vendored tree under lesc/).
set -e
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
LE="$REPO/lesc/lazypmp"
HS="$REPO/host/lesc"
B="$REPO/build/lesc"
mkdir -p "$B"

CC="clang --target=riscv32 -march=rv32imafc -mabi=ilp32 -mno-relax -msmall-data-limit=0 -ffreestanding"
KFLAGS="$CC -O3 -DLPMP_BOARD -DLPMP_PMP_N=3 -I$LE -I$LE/core"
UFLAGS="$CC -O2 -fno-jump-tables -ffixed-x9 -ffixed-x18 -ffixed-x19 -ffixed-x20 -ffixed-x21 -ffixed-x22 -ffixed-x23 -ffixed-x24 -ffixed-x25 -ffixed-x26 -ffixed-x27"

LLD="${LLD:-$HOME/.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld}"
LLDFLAGS="-flavor gnu"
case "$(basename "$LLD")" in ld.lld) LLDFLAGS= ;; esac
OC=riscv64-unknown-elf-objcopy

# ---- kernel objects (Lesc, read-only) ----
$KFLAGS -c "$LE/lpmp_bstart.S" -o "$B/lpmp_bstart.o"
$KFLAGS -DLPMP_VRT_MAX=16 -c "$LE/lpmp_trap.S" -o "$B/lpmp_btrap.o"
$KFLAGS -c "$LE/lpmp_board.c" -o "$B/lpmp_board.o"
$KFLAGS -c "$LE/core/vrt.c" -o "$B/lpmp_bvrt.o"
$KFLAGS -c "$LE/core/lazy.c" -o "$B/lpmp_blazy.o"
$KFLAGS -c "$LE/lazymm/lazymm.c" -o "$B/lazymm.o"
$KFLAGS -c "$LE/lazymm/lazymm_trap.S" -o "$B/lazymm_trap.o"
$KFLAGS -c "$LE/lesc/lesc.c" -o "$B/lesc.o"
$KFLAGS -c "$LE/sched/sched.c" -o "$B/sched.o"
$KFLAGS -c "$LE/sched/sched_trap.S" -o "$B/sched_trap.o"

# ---- firmware ----
FWFLAGS="$CC -O2 -DLPMP_BOARD -DLPMP_PMP_N=3 -I$LE -I$LE/core -I$LE/lazymm -I$LE/lesc -I$LE/sched"
if [ "${STAGE:-1}" = "2" ]; then FWFLAGS="$FWFLAGS -DSTAGE2"; fi
$FWFLAGS -c "$HS/fw_ic_lesc.c" -o "$B/fw_ic.o"
$LLD $LLDFLAGS -T "$LE/lpmp_board.ld" -nostdlib -o "$B/fw_ic.elf" \
    "$B/lpmp_bstart.o" "$B/lpmp_btrap.o" "$B/lpmp_board.o" "$B/lpmp_bvrt.o" \
    "$B/lpmp_blazy.o" "$B/lazymm.o" "$B/lazymm_trap.o" "$B/lesc.o" \
    "$B/sched_trap.o" "$B/sched.o" "$B/fw_ic.o"
$OC -O binary "$B/fw_ic.elf" "$B/fw_ic.bin"

# ---- unit images (raw XIP, data in the LazyMM window) ----
$UFLAGS -c "$HS/unit_entry.S" -o "$B/unit_entry.o"
$UFLAGS -I"$REPO/core" -c "$REPO/core/loader.c" -o "$B/loader_u.o"
$UFLAGS -I"$REPO/core" -c "$REPO/core/helpers.c" -o "$B/helpers_u.o"

unit() { # name role img dva
    udef=""
    if [ "${STAGE:-1}" = "2" ]; then udef="-DSTAGE2"; fi
    $UFLAGS -DROLE="$2" $udef -c "$HS/unit_main.c" -o "$B/unit_$1.o"
    extra=""
    if [ "$2" != "3" ]; then extra="$B/loader_u.o"; fi
    if [ "$2" = "2" ]; then extra="$extra $B/helpers_u.o"; fi
    $LLD $LLDFLAGS -T "$HS/unit.ld" --defsym=IMG="$3" --defsym=DVA="$4" \
        -nostdlib -o "$B/unit_$1.elf" "$B/unit_entry.o" "$B/unit_$1.o" $extra
    $OC -O binary "$B/unit_$1.elf" "$B/unit_$1.bin"
    sz=$($OC -I binary -O binary /dev/null /dev/null 2>/dev/null; stat -c%s "$B/unit_$1.bin")
    echo "unit $1: $sz bytes"
}

if [ "${STAGE:-1}" = "2" ]; then
    unit mon   1 0x08010000 0x40000000
    unit atk   3 0x08018000 0x40004000
    unit coord 2 0x0801C000 0x40002000
else
    unit mon   1 0x08010000 0x40000000
fi

echo "$B/fw_ic.bin"
