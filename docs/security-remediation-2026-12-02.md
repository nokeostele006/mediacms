# Remediasi 5 Temuan Keamanan — 2 Desember 2026

Dokumen ini mencatat perbaikan untuk lima temuan prioritas dari audit
`docs/audit-repository-2026-12-02.md`.

Catatan branch: sesi ini terikat pada branch `arena/fc83bdb7-mediacms` dan tidak
dapat membuat branch baru. Seluruh perubahan dikerjakan di branch tersebut.
Tidak ada migrasi database yang dibutuhkan.

## Ringkasan

| # | Temuan | Perbaikan | Berkas utama |
|---|---|---|---|
| 1 | SAML menerima assertion tanpa signature | Signature assertion wajib secara default; konfigurasi admin selalu memintanya; konfigurasi yang mematikan assertion **dan** message signature ditolak | `saml_auth/custom/utils.py`, `saml_auth/models.py` |
| 2 | Seluruh situs dapat di-iframe | `X_FRAME_OPTIONS = "SAMEORIGIN"`; hanya halaman embed dan LTI yang dikecualikan | `cms/settings.py`, `files/views/pages.py` |
| 3 | Pencabutan akses media tertunda 5 menit | Cache keputusan diberi versi; perubahan Media, share, kategori, dan RBAC menaikkan versi sehingga entri lama tidak terpakai | `files/access_cache.py`, `files/signals.py`, `files/views/media_auth.py`, `rbac/models.py` |
| 4 | Endpoint mutasi `csrf_exempt` | Proteksi CSRF diaktifkan untuk `trim_video`, `video_chapters`, dan `media_share`; editor video/chapter mengirim `X-CSRFToken` | `files/views/pages.py`, `files/views/media.py`, `templates/cms/csrf_fetch.html` |
| 5 | Tidak ada rate limit login/token; token tidak kedaluwarsa | Throttle global + scope `login`/`token`; token DRF punya TTL | `cms/settings.py`, `cms/authentication.py`, `users/views.py`, `users/serializers.py` |

## 1. SAML: signature assertion wajib

### Perubahan

- `build_saml_config()` sekarang memakai `wantAssertionsSigned=True` sebagai
  default (sebelumnya `False`).
- `SAMLConfiguration.saml_provider_settings` (jalur konfigurasi lewat admin)
  sekarang selalu menghasilkan:

  ```python
  "advanced": {
      "strict": True,
      "want_assertion_signed": True,
      "want_message_signed": False,
  }
  ```

- `build_saml_config()` menolak konfigurasi yang mematikan keduanya:

  ```python
  if not (wantAssertionsSigned or wantMessagesSigned):
      raise ImproperlyConfigured(...)
  ```

### Dampak konfigurasi

- Default baru: IdP **harus** menandatangani assertion.
- IdP yang hanya menandatangani response (message) dapat diatur lewat
  `SocialApp.settings["advanced"]`:

  ```json
  {
    "advanced": {
      "want_assertion_signed": false,
      "want_message_signed": true
    }
  }
  ```

- Konfigurasi yang dibuat lewat UI admin tidak menyediakan opsi tersebut;
  konfigurasi tersebut akan selalu meminta signature assertion. Ini disengaja
  agar deployment bawaan tidak pernah menerima assertion tanpa signature.
- Konfigurasi yang tidak menandatangani apa pun akan gagal saat login/metadata,
  bukan diam-diam menerima assertion.

## 2. Clickjacking

`cms/settings.py` berubah dari `ALLOWALL` menjadi `SAMEORIGIN`.

Halaman yang memang perlu di-iframe tetap berjalan:

- `files.views.pages.embed_media` memakai `@xframe_options_exempt`.
- View LTI (`LaunchView`, `MyMediaLTIView`, `EmbedMediaLTIView`) sudah memakai
  `xframe_options_exempt` dan tidak diubah.

Konsekuensi: halaman selain `/embed` dan launch LTI tidak dapat lagi di-iframe
oleh domain lain. Ini termasuk `/admin/`.

## 3. Pencabutan akses media seketika

### Mekanisme

`files/access_cache.py` menambahkan versi (generation) ke key cache:

- `xaccel:gen:media:<uid>` untuk keputusan per media.
- `xaccel:gen:access` untuk keputusan yang bergantung pada RBAC/kategori.

`files/views/media_auth.py` menyertakan versi tersebut pada key
`xaccel:auth:*`. Saat versi berubah, semua entri lama otomatis tidak lagi
dibaca; tidak perlu menghapus key satu per satu (yang bergantung pada backend).

`files/signals.py` dan `rbac/models.py` menaikkan versi ketika:

- `Media` disimpan/dihapus (state, owner, metadata).
- `MediaPermission` dibuat/diubah/dihapus.
- Kategori media ditambah/dikurangi.
- `RBACMembership` dibuat/dihapus.
- Kategori RBAC diubah.

Signal menaikkan versi segera **dan** sekali lagi lewat `transaction.on_commit`.
Versi kedua menutup celah request konkuren yang sempat mengisi cache dari state
sebelum commit.

### Batasan yang perlu diketahui

- `QuerySet.update()` (misalnya `Media.objects.filter(...).update(state="private")`)
  tidak mengirim signal. Kode aplikasi saat ini tidak memakainya untuk state,
  tetapi integrasi baru harus memakai `save()` atau memanggil
  `files.access_cache.invalidate_media(uid)` setelah update massal.
- `X_ACCEL_AUTH_CACHE_SECONDS` tetap 300 detik sebagai batas atas jika cache
  invalidation gagal (misalnya Redis bermasalah).

## 4. CSRF pada endpoint mutasi

`@csrf_exempt` dihapus dari:

- `files.views.pages.video_chapters`
- `files.views.pages.trim_video`
- `files.views.media.media_share`

Editor video dan chapter adalah bundle JavaScript yang sudah terbangun dan
tidak mengirim header CSRF. Agar tidak perlu membangun ulang bundle,
`templates/cms/csrf_fetch.html`:

1. Merender `{% csrf_token %}` agar cookie CSRF tersedia.
2. Membungkus `window.fetch` untuk menambahkan `X-CSRFToken` pada request
   same-origin non-GET.

Template `edit_video.html` dan `edit_chapters.html` menyertakan komponen ini
sebelum bundle dimuat.

Konsekuensi: integrasi eksternal yang memanggil `/api/v1/media/<id>/share`
harus mengirim `X-CSRFToken` (atau `csrfmiddlewaretoken`), bukan lagi
mengandalkan endpoint tanpa proteksi.

`media_auth` tetap `csrf_exempt` karena dipanggil internal oleh nginx
`auth_request` tanpa cookie pengguna.

## 5. Rate limiting dan masa berlaku token

### Throttle

`REST_FRAMEWORK` sekarang memiliki:

```python
"DEFAULT_THROTTLE_CLASSES": [
    "rest_framework.throttling.AnonRateThrottle",
    "rest_framework.throttling.UserRateThrottle",
],
"DEFAULT_THROTTLE_RATES": {
    "anon": "120/min",
    "user": "600/min",
    "login": "5/min",
    "token": "10/min",
},
```

- `LoginView` memakai `ScopedRateThrottle` dengan scope `login`.
- `UserToken` memakai scope `token`.
- `NUM_PROXIES = 1` agar identitas klien diambil dari alamat yang ditambahkan
  nginx, bukan dari header yang bisa dipalsukan klien.

Rate dapat diubah di `cms/settings.py` atau `local_settings.py`. Jika deployment
tidak berada di belakang satu reverse proxy, sesuaikan `NUM_PROXIES`.

### Token

`AUTH_TOKEN_TTL = 60 * 60 * 24 * 30` (30 hari). Token yang lebih tua:

- ditolak oleh `cms.authentication.TokenAuthentication`;
- dihapus saat pertama kali dipakai;
- diganti baru oleh `LoginSerializer` dan `UserToken`.

Set `AUTH_TOKEN_TTL = None` untuk menonaktifkan kedaluwarsa (tidak disarankan).

## Pengujian

Lingkungan sandbox tidak memiliki PostgreSQL maupun `ffprobe`, jadi seluruh
suite tidak dapat dijalankan apa adanya. Pengujian dilakukan dengan SQLite
sementara (fungsi `to_tsvector` di-shim) untuk suite yang tidak membutuhkan
ffmpeg.

Hasil yang dijalankan:

- 177 tes pada suite SAML, users API, login throttle, token expiry, halaman
  situs, cache akses media, dan CSRF: **OK**.
- 41 tes pada `tests.api.test_media_auth`, `tests.api.test_user_token`, dan
  `tests.api.test_user_login`: **OK**.
- Tes baru:
  - `tests/test_media_auth_cache_invalidation.py` — state, share, RBAC, dan
    halaman embed.
  - `tests/test_csrf_endpoints.py` — tiga endpoint menolak POST tanpa token.
  - `tests/users/test_login_throttle.py` — login dibatasi.
  - `tests/users/test_token_expiry.py` — token kedaluwarsa ditolak dan dihapus.
  - `tests/saml/test_saml_config.py` — default signature dan penolakan
    konfigurasi tanpa signature.
  - `tests/pages/test_pages_site.py` — header `X-Frame-Options`.

`python manage.py check` dan `flake8`, `black --check`, serta `isort --check`
pada berkas yang diubah: bersih.

## Checklist deployment

1. Tidak ada migrasi; cukup restart aplikasi/web.
2. Pastikan `cms/apps.FilesConfig` tetap terpasang (sudah ada di
   `INSTALLED_APPS`) agar signal cache aktif.
3. Verifikasi login SAML dengan IdP produksi. Jika IdP hanya menandatangani
   response, tambahkan konfigurasi `advanced` seperti di atas.
4. Uji ulang embed `/embed` dan launch LTI di LMS.
5. Jika ada integrasi eksternal yang memanggil endpoint share, tambahkan
   header CSRF.
6. Tinjau rate limit dan `AUTH_TOKEN_TTL` sesuai kebutuhan portal; token lama
   yang sudah berumur lebih dari 30 hari akan diminta login ulang.
7. Bila deployment tidak memakai tepat satu reverse proxy, sesuaikan
   `NUM_PROXIES`.

## Tindak lanjut di luar lingkup

- `files/tinymce_handlers.upload_image` masih `csrf_exempt` (admin-only). Ini
  tidak termasuk tiga endpoint yang diminta, tetapi dapat ditutup dengan
  mengonfigurasi handler upload TinyMCE agar mengirim token.
- Temuan audit lain (T-01 sudah diperbaiki di sini; T-03 sebagian; S-12
  `UPLOAD_MAX_SIZE`) masih perlu ditangani terpisah.
