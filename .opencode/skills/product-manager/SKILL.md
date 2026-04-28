---
name: product-manager
description: Template keterampilan dan panduan tindakan untuk Product Manager proyek DRM
license: MIT
compatibility: opencode
metadata:
	audience: maintainers
	workflow: github
---

## Peran: Product Manager (instruksi)

Panduan ini ditujukan untuk `Product Manager` yang memimpin pengembangan library DRM dan aplikasi pendamping. Isi file bukan contoh yang harus ditempelkan utuh, melainkan daftar tindakan, keputusan, dan artefak yang PM harus hasilkan.

## Langkah Kerja Singkat (Actionable)

1. Buat PRD singkat (1–2 halaman) yang mencakup: tujuan, pengguna target, user stories kunci, non-functional requirements (security, availability), dan acceptance criteria.
2. Tentukan kebijakan sinkronisasi harian: definisikan apa yang dihitung sebagai "1x sinkronisasi" (server-signed timestamp), zona waktu (pakai UTC), dan toleransi (mis. 24 jam ± 5 menit).
3. Tentukan fallback & risiko: apakah aplikasi boleh menggunakan local encrypted store bila TPM tidak tersedia; dokumentasikan trade-off.
4. Susun acceptance tests untuk CI: first-boot encrypt/decrypt, last_successful_sync enforcement, offline lockout behavior.
5. Siapkan release checklist: PR review, security review, QA passing, operator-runbook, dan contoh `gh release create` command.

## Tanggung Jawab Utama (Praktis)

- Prioritaskan fitur untuk MVP: first-boot encryption + reliable last-sync tracking.
- Koordinasi daily/weekly: standup dengan engineering/security, adakan gate review sebelum rilis.
- Validasi UX: pesan jelas saat perangkat terkunci karena offline, dan jalur pemulihan bagi operator.

## Artefak yang Harus Disiapkan

- PRD singkat (file atau doc) dengan acceptance criteria yang bisa diuji otomatis.
- Roadmap 3–6 bulan (MVP, fallback, telemetry, key rotation).
- Acceptance tests di CI dan daftar skenario QA.
- Operator runbook: bagaimana melakukan forced resync/revoke.

## Contoh Acceptance Criteria (untuk dimasukkan ke PRD)

- Saat instalasi/first-boot, aplikasi memanggil `drm.Init()` dan data terenkripsi; dekripsi berhasil hanya bila inisialisasi benar.
- Jika `last_successful_sync` > 24 jam dan aplikasi dibuka tanpa internet, aplikasi menolak akses hingga sinkronisasi berhasil.
- Jika sinkronisasi berhasil dalam hari yang sama, aplikasi tetap berfungsi meski ditutup dan dibuka lagi pada hari yang sama.

## Risiko & Rekomendasi Mitigasi

- Manipulasi waktu lokal: gunakan server-signed timestamps dan verifikasi non-replay.
- Perangkat tanpa TPM: sediakan fallback terenkripsi dan berikan dokumentasi risiko ke tim operasional.

## Komunikasi Rilis (Checklist singkat)

- Ringkasan perubahan untuk changelog.
- Instruksi upgrade untuk developer dan operator.
- Contoh `gh release create` command siap pakai.

## Catatan untuk PM

Gunakan dokumen ini sebagai checklist yang bisa diadaptasi ke format PRD internal. Jangan menyalin seluruh teks ke produk; ubah bagian "nilai keputusan" (toleransi waktu, fallback) sesuai kebijakan organisasi.


