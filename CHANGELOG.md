# Elfa-Kernel Changelog

## [V1] - 2027-01-02

Kernel 4.9.337 for POCO F1 (beryllium), source LineageOS 22.

### Scheduler & CPU
- BORE scheduler v7.0.0 backport, default CPU governor schedutil
- SCHED_HYDRA render thread optimizer: auto-target game render threads, fork burst debounce, pattern parsing hoisted, redundant affinity sets skipped
- WALT kept on with stock schedutil; WALT busy-time util used by default
- EAS CAF (Qualcomm): find_best_target, compute_energy, sched_group_energy kept as base
- PELT + util_est backport from Linux 5.15 into the EAS path (util_est FASTUP, no ramp)
- schedutil: stock LineageOS 22.2 base, rate limit 0, iowait boost, 10ms down rate limit, hispeed floor tunables
- REFLEX cpufreq governor enabled alongside schedutil
- core_ctl, sched_tune, input boost (64ms, wake boost 300ms)
- HZ 300, RCU_BOOST disabled
- cpufreq: cpu-boost input floor fix, msm_performance min floor ignore
- sched: autogroup disabled, misfit handling kept

### Memory & Performance
- MGLRU (Chacy OS) backport, min_ttl 2s, age_node fix, swapfile hook (lru_gen_change_state) so zRAM works
- ZRAM default LZ4 (ZRAM_DEFAULT_COMP_ALGORITHM + CONFIG_CRYPTO_LZ4), ZSMALLOC, swap
- Android LMK enabled
- Boeffla wakelock blocker
- LZ4 v1.10.0 with fast decode loop
- readahead default 2048 KB

### Storage & Filesystem
- Maple I/O scheduler default
- EROFS (LZ4) backport for dynamic-partition ROMs
- UFS health info (sysfs group health/, lifetimeC, erase/total-write stats)
- fsync on/off toggle

### Security & Root Hiding
- BakaSU (KernelSU fork) updated to fb554f32
- SUSFS v2.4.0 (inline hooks, SUS_MOUNT/SUS_KSTAT/OPEN_REDIRECT spoofing)
- Baseband-guard, NoMount
- SELinux: RTM_GETNEIGH{TBL} backport from ANDROID
- KALLSYMS_ALL, IKCONFIG

### Display & AOD
- AOD backlight fallback `aod_bl` (400) on zero brightness during doze+unblank
- Video-mode bandwidth floor `aod_bw_floor` in sde_core_perf_crtc_check
- LP1 command sent before doze status
- Doze backlight level per panel (Tianma NT36672A: LPM 100, HBM 266)
- NT36672A touch driver fixes

### Thermal
- THERMAL_DUMMY: real temps reported, trip handling skipped, cooling writes dropped
- LMH-DCVS thresholds 100/110°C (dummy mode), 10C hysteresis
- thermal-hal-cfg trips 115°C
- 12 thermal zones in sdm845.dtsi trip-disabled via type disabled

### GPU
- Adreno TZ governor (Chimera V4 identical: governor_msm_adreno_tz, compute_work_load, kgsl_pwrscale_enable/target)
- Idle 124 MHz
- Profiles: 710 / 804 / 824 / 834 / 844 MHz (stepped OC tables)
- POPP/default_pwrlevel/submit gate removed

### Networking
- TCP BBRv3 default (TCP_CONG_ADVANCED on, FQ, ICSK 144)
- WireGuard
- BPF JIT

### Drivers & Hardware
- Charging: NGK Ultimate JEITA FCC/FV, thermal mitigation, fastchg 3A, JEITA warm 55°C
- USB fast charge mode driver
- Binder fixes
- Audio: tas2559 firmware dump noise
- DTS sdm845: coresight disabled, verbose boot output suppressed, CMA 32M → 128M, DSI phy idle mode, PM QoS rotator

### Build & Toolchain
- Full LTO (Clang/Proton), runner ubuntu-24.04 + container ubuntu:focal
- Variants: dynamic / nse / se (fstab patch files)
- Profiles: gpu710 / gpu804 / gpu824 / gpu834 / gpu844
- Source zip per release tag
