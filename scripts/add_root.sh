#!/usr/bin/env bash
# Chimera V4 (4.9 Non-GKI) + KernelSU @43d8ce60 (shoey63, susfs v2.2.0 ABI-matching)
# Source ALREADY ships full SUSFS v2.2 + hooks matching this exact driver ABI.
# NO susfs patch applied (source has it), NO extra hook rewrite beyond selinux transition.
set -e
KROOT=$(pwd)
echo "[+] KernelSU (43d8ce60) driver drop-in"

# ---------- 1. KernelSU @ 43d8ce60 (ABI-matching commit) ----------
rm -rf /tmp/SukiSU drivers/kernelsu
git clone --filter=blob:none https://github.com/shoey63/KernelSU /tmp/SukiSU 2>/dev/null
git -C /tmp/SukiSU checkout 43d8ce603a2a61845aafa612efc2878ccbfe1618 2>/dev/null
mkdir -p drivers/kernelsu
cp -a /tmp/SukiSU/kernel/. drivers/kernelsu/
# top-level uapi/ (app_profile.h etc) lives outside kernel/ in this repo
cp -a /tmp/SukiSU/uapi drivers/kernelsu/
rm -f drivers/kernelsu/setup.sh

# wiring (idempotent)
grep -q 'CONFIG_KSU) +=' drivers/Makefile || printf '\nobj-$(CONFIG_KSU) += kernelsu/\n' >> drivers/Makefile
grep -q 'drivers/kernelsu/Kconfig' drivers/Kconfig || sed -i '/endmenu/i\source "drivers/kernelsu/Kconfig"' drivers/Kconfig

# ---------- 2. selinux transition hook (missing in source, not part of susfs) ----------
python3 - <<'PY'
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

# ---------- 3. Wifi fix + defconfig tweaks ----------
CFG=arch/arm64/configs/chimera_defconfig
curl -sL -o /tmp/wifi_fix.py https://raw.githubusercontent.com/IniGwYaN/Elfa-Kernel/main/scripts/chimera_wifi_fix.py
python3 /tmp/wifi_fix.py "$CFG"

# KernelSU Kconfig: KSU depends on KPROBES || SUSFS. SUSFS is not a real symbol,
# so KPROBES must be enabled or CONFIG_KSU gets dropped by kconfig sync.
grep -q "^CONFIG_KPROBES=y" "$CFG" || {
  sed -i "/^# CONFIG_KPROBES is not set/c\CONFIG_KPROBES=y" "$CFG"
  grep -q "^CONFIG_KPROBES=y" "$CFG" || echo "CONFIG_KPROBES=y" >> "$CFG"
}

echo "[+] KSU/SUSFS/KPROBES defconfig lines:"
grep -nE "CONFIG_KSU|CONFIG_KPROBES" "$CFG" | head -30
echo "[+] done"
