# Elfa Kernel

Custom kernel for **POCO F1 (beryllium)** based on **LineageOS 20 (Android 13)**, Linux **4.9.337**. Built entirely through GitHub Actions; flashable zips are released under the *Releases* tab.

## Building

Run the `LTO build` workflow (Actions → Run workflow). Variant: `dynamic`. Full LTO (Clang/Proton), single build path. Runner `ubuntu-24.04` + container `ubuntu:focal`.

## Installation

1. Back up your current boot partition.
2. Flash the zip in TWRP/OrangeFox.
3. Wipe cache/dalvik, then reboot.

## Compatibility

- POCO F1 (beryllium)
- Kernel 4.9.337

## Related Projects

- [Baseband-guard](https://github.com/vc-teahouse/Baseband-guard)
- [LineageOS](https://lineageos.org)

## License

GPLv2, following the upstream Linux kernel license; drivers retain their own licenses.
