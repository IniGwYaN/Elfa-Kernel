# Elfa Kernel Changelog

## [V1] - 2027-01-02

Kernel 4.9.337 for POCO F1 (beryllium), source LineageOS 22.

### Scheduler & CPU
- BORE scheduler v7.0.0
- SCHED_HYDRA render thread optimizer
- WALT (Chimera), EAS CAF
- PELT + util_est backport from Linux 5.15
- schedutil default: WALT busy-time util, rate limit 0, iowait boost, 10ms down rate limit
- core_ctl, sched_tune, input boost (64ms, wake boost 300ms)
- HZ 300, RCU_BOOST disabled

### Memory & Performance
- MGLRU backport from Linux 5.15 (LRU_GEN)
- ZRAM default LZ4, ZSMALLOC, swap
- Android LMK enabled
- Boeffla wakelock blocker
- LZ4 v1.10.0 with fast decode loop

### Storage
- Maple I/O scheduler default

### Security & Root Hiding
- BakaSU (KernelSU fork) updated to fb554f32
- SUSFS v2.4.0
- Baseband-guard, NoMount
- KALLSYMS_ALL, IKCONFIG

### Display & AOD
- AOD backlight fallback `aod_bl` (400) on zero brightness during doze
- Video-mode bandwidth floor `aod_bw_floor`
- LP1 command sent before doze status
- Doze backlight level per panel (Tianma NT36672A: LPM 100, HBM 266)

### Thermal
- THERMAL_DUMMY: real temps reported, cooling requests dropped
- LMH-DCVS thresholds 100/110°C (dummy mode)
- thermal-hal-cfg trips 115°C

### GPU
- Adreno TZ governor
- Idle 124 MHz
- Profiles: 710 / 804 / 824 / 834 / 844 MHz

### Networking
- TCP BBRv3 default
- WireGuard

### Drivers
- UFS health info
- Fast charge, fsync
- Binder, BPF JIT

### Build & Config
- Full LTO (Clang/Proton), runner ubuntu-24.04 + container ubuntu:focal
- Variants: dynamic / nse / default
- Profiles: gpu710 / gpu804 / gpu824 / gpu834 / gpu844
