#!/usr/bin/env python3
"""Flash the Lesc-hosted Interclus firmware + unit images, reset, poll the
SRAM trace and assert the verdict. Usage: run_lesc.py [1|2]"""
import os
import subprocess
import sys
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
B = os.path.join(REPO, "build", "lesc")
STAGE = sys.argv[1] if len(sys.argv) > 1 else "1"

SLOTS = {"1": [(0x08010000, "unit_mon.bin")],
         "2": [(0x08010000, "unit_mon.bin"),
               (0x08018000, "unit_atk.bin"),
               (0x0801C000, "unit_coord.bin")]}[STAGE]


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True)


def blob():
    files = [(0x08000000, os.path.join(B, "fw_ic.bin"))] + \
            [(a, os.path.join(B, f)) for a, f in SLOTS]
    end = max(a + os.path.getsize(p) for a, p in files)
    buf = bytearray(b"\xff" * (end - 0x08000000))
    for a, p in files:
        buf[a - 0x08000000:a - 0x08000000 + os.path.getsize(p)] = \
            open(p, "rb").read()
    out = os.path.join(B, "blob.bin")
    open(out, "wb").write(bytes(buf))
    return out


def flash():
    for _ in range(2):
        r = sh("wlink", "flash", "-a", "0x08000000", blob())
        if r.returncode == 0:
            return True
        sh("wlink", "unprotect")
        sh("wlink", "erase")
        sh("wlink", "reset")
        time.sleep(1)
    return False


def trace():
    sh("wlink", "dump", "0x20000C00", "1024", "-o", os.path.join(B, "t.bin"))
    d = open(os.path.join(B, "t.bin"), "rb").read()
    p = d.split(b"boot-ic-lesc")
    if len(p) < 2:
        return ""
    return (b"boot-ic-lesc" + p[1]).split(b"\xe0")[0].decode("ascii", "replace")


def main():
    if not flash():
        print("flash failed")
        return 1
    sh("wlink", "write-mem", hex(0x20000C00), "0")
    sh("wlink", "reset")
    t0 = time.time()
    txt = ""
    while time.time() - t0 < 20.0:
        time.sleep(0.05)
        txt = trace()
        if "== SCHED" in txt:
            break
    print(txt)
    ok = "== SCHED PASS ==" in txt
    print("== LESC STAGE %s %s ==" % (STAGE, "PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
