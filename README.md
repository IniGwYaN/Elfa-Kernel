# Elfa Kernel

Kernel kustom untuk **POCO F1 (beryllium)** berbasis **LineageOS 20 (Android 13)**, Linux **4.9.337**. Dikompilasi penuh lewat GitHub Actions; hasil flashable dirilis pada tab *Releases*.

## Fitur

- **Root**: BakaSU (main terbaru) + SUSFS v2.4.0
- **GPU**: cap termal LMH dihapus — GPU langsung naik ke 338/425/487/600 MHz saat beban, tidak tertahan di 257 MHz
- **Performa**: I/O scheduler zen/maple/fiops/sio, tuning interactive cpufreq, zram+swap, westwood TCP
- **Submodule terpantau**: `BakaSU` dan `Baseband-guard` (memudahkan pembaruan upstream)

## Membangun

Jalankan workflow `build-kernel.yml` (Actions → Run workflow). Variasi `dynamic`, runner `ubuntu-24.04` + container `ubuntu:focal`.

## Instalasi

1. Cadangkan partisi boot saat ini.
2. Flash zip di TWRP/OrangeFox.
3. Wipe cache/dalvik, lalu reboot.

## Kompatibilitas

- POCO F1 (beryllium)
- LineageOS 20 / ROM berbasis Android 13
- Kernel 4.9.337

## Verifikasi GPU

```sh
cat /sys/class/kgsl/kgsl-3d0/gpuclk
```

Harus naik ke 338/425/487/600 MHz saat ada beban.

## Proyek Terkait

- [BakaSU](https://github.com/Baka-SU/BakaSU)
- [SUSFS](https://gitlab.com/simonpunk/susfs4ksu)
- [Baseband-guard](https://github.com/vc-teahouse/Baseband-guard)
- [LineageOS](https://lineageos.org)

## Lisensi

GPLv2 mengikuti lisensi kernel Linux upstream; driver mempertahankan lisensinya masing-masing.
