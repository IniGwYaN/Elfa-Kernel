#!/usr/bin/env bash
set -e

# Jalankan dari $GITHUB_WORKSPACE/device_kernel/
AK="AnyKernel3/anykernel.sh"

# ---- 2) Paksa maple sebagai IO scheduler (userspace override saat boot) ----
python3 - <<'PY'
fn = "AnyKernel3/anykernel.sh"
s = open(fn).read()
anchor = "dump_boot;"
assert anchor in s, "dump_boot anchor not found"
rc_block = (
    "\n# --- Elfa: paksa maple IO scheduler ---\n"
    "on late_start\n"
    "    write /sys/block/mmcblk0/queue/scheduler maple\n"
    "    write /sys/block/sda/queue/scheduler maple\n"
    "    write /sys/block/sdb/queue/scheduler maple\n"
    "    write /sys/block/sdc/queue/scheduler maple\n"
    "    write /sys/block/sde/queue/scheduler maple\n"
    "on property:sys.boot_completed=1\n"
    "    write /sys/block/mmcblk0/queue/scheduler maple\n"
    "    write /sys/block/sda/queue/scheduler maple\n"
    "    write /sys/block/sdb/queue/scheduler maple\n"
    "    write /sys/block/sdc/queue/scheduler maple\n"
    "    write /sys/block/sde/queue/scheduler maple\n"
    "# --- akhir ---\n"
)
s = s.replace(anchor, anchor + rc_block, 1)
open(fn,"w").write(s)
PY

# ---- hapus cek versi di update-binary (fix 'Unsupported Android version') ----
python3 - <<'PY'
fn = "AnyKernel3/META-INF/com/google/android/update-binary"
import os,re
if os.path.exists(fn):
    s = open(fn).read()
    for line in ["do_versioncheck;", "do_levelcheck;", "do_vendorlevelcheck;"]:
        s = s.replace(line, "")
    open(fn,"w").write(s)
PY
