#!/usr/bin/env bash
# Chimera V4 (4.9 Non-GKI) + SukiSU-Nova @builtin-new/5091a299f (SUSFS inline-hook backend 3.4-5.4)
# Source ALREADY ships full SUSFS v2.2 + hooks with matching (static_key_true, const char __user **) ABI.
# NO susfs patch, NO extra hook rewrite needed beyond selinux transition.
set -e
KROOT=$(pwd)
echo "[+] SukiSU-Nova (5091a299f) driver drop-in"

# ---------- 1. SukiSU-Nova @ 5091a299f (ABI-matching commit) ----------
rm -rf /tmp/SukiSU drivers/kernelsu
git clone --filter=blob:none https://github.com/SukiSU-Nova/SukiSU-Nova /tmp/SukiSU 2>/dev/null
git -C /tmp/SukiSU checkout 5091a299f8b1dddf74338856af92c1b5028bf3a6 2>/dev/null
mkdir -p drivers/kernelsu
cp -a /tmp/SukiSU/kernel/. drivers/kernelsu/
rm -f drivers/kernelsu/setup.sh

# wiring (idempotent)
grep -q 'CONFIG_KSU) +=' drivers/Makefile || printf '\nobj-$(CONFIG_KSU) += kernelsu/\n' >> drivers/Makefile
grep -q 'drivers/kernelsu/Kconfig' drivers/Kconfig || sed -i '/endmenu/i\source "drivers/kernelsu/Kconfig"' drivers/Kconfig

# ---------- 2. selinux transition hook (missing in source, not part of susfs) ----------
python3 - <<'PY'
import re
p="security/selinux/hooks.c"
s=open(p).read()
if "is_ksu_transition" not in s:
    anchor="static int check_nnp_nosuid("
    ins=('#ifdef CONFIG_KSU\n'
         'extern bool is_ksu_transition(const struct task_security_struct *old_tsec,\n'
         '\t\t\t      const struct task_security_struct *new_tsec);\n'
         '#endif\n')
    s=s.replace(anchor, ins+anchor, 1)
    anchor2="\tif (new_tsec->sid == old_tsec->sid)\n\t\treturn 0; /* No change in credentials */\n"
    ins2=anchor2+"\n#ifdef CONFIG_KSU\n\tif (is_ksu_transition(old_tsec, new_tsec))\n\t\treturn 0;\n#endif\n"
    if anchor2 in s:
        s=s.replace(anchor2, ins2, 1)
    open(p,"w").write(s)
    print("selinux hooks patched")
else:
    print("selinux hook already present")
PY

# ---------- 3. Wifi fix only (not root-related); defconfig already has KSU/SUSFS ----------
CFG=arch/arm64/configs/chimera_defconfig
curl -sL -o /tmp/wifi_fix.py https://raw.githubusercontent.com/IniGwYaN/Elfa-Kernel/main/scripts/chimera_wifi_fix.py
python3 /tmp/wifi_fix.py "$CFG"
echo "[+] KSU/SUSFS defconfig lines:"
grep -nE "CONFIG_KSU" "$CFG" | head -25
echo "[+] done"
