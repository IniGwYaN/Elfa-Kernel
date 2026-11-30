#!/usr/bin/env bash
# Chimera V4 (4.9 Non-GKI) + SukiSU Nova (builtin) + SUSFS v2.3.0
# Runs in GHA after source checkout. Adds root manager + SUSFS.
set -e
KROOT=$(pwd)
echo "[+] SukiSU Nova + SUSFS integration on 4.9"

# ---------- 1. SukiSU-Nova builtin branch ----------
echo "[+] Fetch SukiSU-Nova builtin"
git clone --depth 1 -b builtin https://github.com/SukiSU-Nova/SukiSU-Nova /tmp/SukiSU || true
rm -rf drivers/kernelsu
mkdir -p drivers/kernelsu
cp -a /tmp/SukiSU/kernel/. drivers/kernelsu/
rm -f drivers/kernelsu/setup.sh
# wire into drivers/Makefile + Kconfig
grep -q 'CONFIG_KSU) +=' drivers/Makefile || printf '\nobj-$(CONFIG_KSU) += kernelsu/\n' >> drivers/Makefile
grep -q 'drivers/kernelsu/Kconfig' drivers/Kconfig || sed -i '/endmenu/i\source "drivers/kernelsu/Kconfig"' drivers/Kconfig

# ---------- 2. manual hook patch (rksuorg 4.4_4.9) ----------
echo "[+] Apply manual hook patch"
curl -sL -o /tmp/hook.patch https://raw.githubusercontent.com/rksuorg/kernel_patches/master/manual_hook/kernel-4.4_4.9.patch
cd "$KROOT"
patch -p1 --forward -f < /tmp/hook.patch || echo "hook patch partial (some hunks may fail)"

# set_memory.h backport for KPM (<4.19) from reference repo
curl -sL -o include/linux/set_memory.h https://raw.githubusercontent.com/ciroprogamer/KERNELSU-YSL/SukiSUnoSUSFS/include/linux/set_memory.h

# ---------- 3. SUSFS v2.3.0 for 4.9 ----------
echo "[+] Fetch SUSFS 4.9 (v2.3.0)"
curl -sL -o fs/susfs.c https://raw.githubusercontent.com/wxx9248/susfs4ksu/kernel-4.9-v2/kernel_patches/fs/susfs.c
curl -sL -o include/linux/susfs.h https://raw.githubusercontent.com/wxx9248/susfs4ksu/kernel-4.9-v2/kernel_patches/include/linux/susfs.h
curl -sL -o include/linux/susfs_def.h https://raw.githubusercontent.com/wxx9248/susfs4ksu/kernel-4.9-v2/kernel_patches/include/linux/susfs_def.h
curl -sL -o /tmp/susfs.patch https://raw.githubusercontent.com/wxx9248/susfs4ksu/kernel-4.9-v2/kernel_patches/50_add_susfs_in_kernel-4.9.patch
cd "$KROOT"
patch -p1 --forward -f < /tmp/susfs.patch || echo "susfs patch partial"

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
echo "[+] defconfig root/SUSFS lines:"
grep -nE "CONFIG_KSU|SUSFS" "$CFG" | head -40
echo "[+] done"
