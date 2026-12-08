# Elfa Kernel

Custom kernel for **POCO F1 (beryllium)** based on **LineageOS 20 (Android 13)**, Linux **4.9.337**. Built entirely through GitHub Actions; flashable zips are released under the *Releases* tab.

## Building

Run the `build-kernel.yml` workflow (Actions → Run workflow). Variant: `dynamic`. Runner `ubuntu-24.04` + container `ubuntu:focal`.

## Installation

1. Back up your current boot partition.
2. Flash the zip in TWRP/OrangeFox.
3. Wipe cache/dalvik, then reboot.

## Compatibility

- POCO F1 (beryllium)
- LineageOS 20 / Android 13-based ROMs
- Kernel 4.9.337

## Verify GPU

```sh
cat /sys/class/kgsl/kgsl-3d0/gpuclk
```

Should ramp up to 338/425/487/600 MHz under load.

## Related Projects

- [BakaSU](https://github.com/Baka-SU/BakaSU)
- [SUSFS](https://gitlab.com/simonpunk/susfs4ksu)
- [Baseband-guard](https://github.com/vc-teahouse/Baseband-guard)
- [LineageOS](https://lineageos.org)

## License

GPLv2, following the upstream Linux kernel license; drivers retain their own licenses.
