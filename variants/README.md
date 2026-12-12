# Variant Profiles

Setiap varian undervolt/overclock adalah folder di bawah `variants/`, dibuat sekali,
dipakai ulang untuk build mana pun (v1, v2, dst). Pilih lewat input `profile` pada workflow `build-kernel.yml`.

```
variants/
  <nama>/          # mis. uv-oc-v1
    config         # (opsional) baris CONFIG tambahan, di-merge ke beryllium.config
    setup.sh       # (opsional, executable) skrip penyesuai sumber kernel, dijalankan sebelum build
```

Cara pakai:
- Buat folder baru `variants/uv-oc-v2/`, isi `config` dan/atau `setup.sh`.
- Jalankan build dengan `profile: uv-oc-v2`.
- Setiap folder = snapshot konfigurasi permanen; mudah di-rollback / di-bandingkan.
