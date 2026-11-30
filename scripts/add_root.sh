#!/usr/bin/env bash
# Chimera V4 (4.9 Non-GKI) + SukiSU Nova (builtin) + SUSFS v2.3.0
set -e
KROOT=$(pwd)
echo "[+] SukiSU Nova + SUSFS integration on 4.9"

# ---------- 1. SukiSU-Nova builtin branch ----------
git clone --depth 1 -b builtin https://github.com/SukiSU-Nova/SukiSU-Nova /tmp/SukiSU 2>/dev/null || true
rm -rf drivers/kernelsu
mkdir -p drivers/kernelsu
cp -a /tmp/SukiSU/kernel/. drivers/kernelsu/
rm -f drivers/kernelsu/setup.sh
grep -q 'CONFIG_KSU) +=' drivers/Makefile || printf '\nobj-$(CONFIG_KSU) += kernelsu/\n' >> drivers/Makefile
grep -q 'drivers/kernelsu/Kconfig' drivers/Kconfig || sed -i '/endmenu/i\source "drivers/kernelsu/Kconfig"' drivers/Kconfig

# ---------- 2. SUSFS v2.3.0 for 4.9 (provides all manual hooks) ----------
curl -sL -o fs/susfs.c https://raw.githubusercontent.com/wxx9248/susfs4ksu/kernel-4.9-v2/kernel_patches/fs/susfs.c
curl -sL -o include/linux/susfs.h https://raw.githubusercontent.com/wxx9248/susfs4ksu/kernel-4.9-v2/kernel_patches/include/linux/susfs.h
curl -sL -o include/linux/susfs_def.h https://raw.githubusercontent.com/wxx9248/susfs4ksu/kernel-4.9-v2/kernel_patches/include/linux/susfs_def.h
curl -sL -o /tmp/susfs.patch https://raw.githubusercontent.com/wxx9248/susfs4ksu/kernel-4.9-v2/kernel_patches/50_add_susfs_in_kernel-4.9.patch
patch -p1 --forward -f < /tmp/susfs.patch || echo "susfs patch partial"

# ---------- 3. selinux hooks.c: is_ksu_transition (not covered by susfs patch) ----------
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
    # insert check after the sid-equality return
    anchor2="\tif (new_tsec->sid == old_tsec->sid)\n\t\treturn 0; /* No change in credentials */\n"
    ins2=anchor2+"\n#ifdef CONFIG_KSU\n\tif (is_ksu_transition(old_tsec, new_tsec))\n\t\treturn 0;\n#endif\n"
    if anchor2 in s:
        s=s.replace(anchor2, ins2, 1)
    open(p,"w").write(s)
    print("selinux hooks patched")
else:
    print("selinux hook already present")
PY

# ---------- 4. defconfig ----------
CFG=arch/arm64/configs/chimera_defconfig
curl -sL -o /tmp/wifi_fix.py https://raw.githubusercontent.com/IniGwYaN/Elfa-Kernel/main/scripts/chimera_wifi_fix.py
python3 /tmp/wifi_fix.py "$CFG"
cat >> "$CFG" <<'EOF'
CONFIG_KSU=y
CONFIG_KSU_FEATURE_ADBROOT=y
CONFIG_KSU_SUSFS=y
CONFIG_KSU_SUSFS_SUS_PATH=y
CONFIG_KSU_SUSFS_SUS_MOUNT=y
CONFIG_KSU_SUSFS_SUS_KSTAT=y
CONFIG_KSU_SUSFS_SPOOF_UNAME=y
CONFIG_KSU_SUSFS_ENABLE_LOG=y
CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y
CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG=y
CONFIG_KSU_SUSFS_OPEN_REDIRECT=y
CONFIG_KSU_SUSFS_SUS_MAP=y
CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER=y
EOF
echo "[+] defconfig KSU/SUSFS lines:"
grep -nE "CONFIG_KSU|SUSFS" "$CFG" | head -40
echo "[+] done"
