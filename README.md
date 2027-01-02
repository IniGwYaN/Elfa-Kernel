# Elfa Kernel

Custom kernel for **POCO F1 (beryllium)** based on **LineageOS 20 (Android 13)**, Linux **4.9.337**. Built entirely through GitHub Actions; flashable zips are released under the *Releases* tab.

## Features

- **CPU**: schedutil default (WALT util, rate limit 0, iowait boost), EAS + PELT + util_est, BORE, HYDRA, core_ctl, input boost
- **Memory**: MGLRU, ZRAM LZ4, Boeffla wakelock blocker
- **Storage**: EROFS, F2FS
- **Root / hiding**: BakaSU (KernelSU fork) + SUSFS, Baseband-guard, NoMount
- **Display / AOD**: doze backlight fallback (`aod_bl`), video bandwidth floor (`aod_bw_floor`), LP1 command before doze status
- **Thermal**: dummy thermal framework (real temps reported, cooling requests dropped), LMH-DCVS thresholds 100/110°C
- **GPU**: Adreno TZ governor, idle 124 MHz, profiles 710 / 804 / 824 / 834 / 844 MHz
- **Power**: HZ 300, workqueue power-efficient default

## Building

Run the `LTO build` workflow (Actions → Run workflow).

- `variant`: `dynamic` (HyperOS 3 dynamic), `nse`, `default`
- `mode`: `full` (build + pack) or `quick`
- `profile`: `gpu710`, `gpu804`, `gpu824`, `gpu834`, `gpu844`
- `sched`: `elfa`

Full LTO (Clang/Proton), single build path. Runner `ubuntu-24.04` + container `ubuntu:focal`.

## Installation

1. Back up your current boot partition.
2. Flash the zip in TWRP/OrangeFox.
3. Wipe cache/dalvik, then reboot.

## Compatibility

- POCO F1 (beryllium)
- Kernel 4.9.337
- LineageOS 20 / HyperOS 3 (dynamic variant)

## Related Projects

- [BakaSU](https://github.com/Baka-SU/BakaSU)
- [Baseband-guard](https://github.com/vc-teahouse/Baseband-guard)
- [NoMount](https://github.com/maxsteeel/nomount)
- [LineageOS](https://lineageos.org)

## License

GPLv2, following the upstream Linux kernel license; drivers retain their own licenses.
