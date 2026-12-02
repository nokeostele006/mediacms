# Audit Repositori MediaCMS

| Item | Nilai |
|---|---|
| Repositori | `nokeostele006/mediacms` (fork MediaCMS) |
| Branch / commit | `arena/fc83bdb7-mediacms` @ `833bdc1` (`chore(release): 9.7.0`) |
| Tanggal audit | 2 Desember 2026 |
| Versi aplikasi | 9.7.0 (`cms/version.py`) |
| Metode | Audit statis (manual + grep/AST ringan), pemeriksaan dependensi, telaah konfigurasi deployment/CI. **Tanpa perubahan kode.** |
| Cakupan | Backend Django (`cms/`, `files/`, `users/`, `actions/`, `rbac/`, `lti/`, `saml_auth/`, `identity_providers/`, `migrationservice/`, `uploader/`), frontend React (`frontend/`), Docker/nginx, CI/CD, dependensi, dokumentasi. |
| Batasan | Tidak dilakukan pentest dinamis, tidak menjalankan test suite (dependency Postgres/Redis/ffmpeg tidak tersedia di sandbox), tidak mengaudit isi runtime/DB produksi, dan tidak menguji IdP SAML/LMS nyata. Temuan bertanda "perlu verifikasi" harus dikonfirmasi di lingkungan staging. |

> **Status remediasi (2 Desember 2026):** lima temuan prioritas (SAML signature,
> clickjacking, invalidasi cache media, CSRF endpoint mutasi, rate limit/token)
> sudah diperbaiki di branch `arena/fc83bdb7-mediacms` (commit `1615b9e`).
> Rincian perubahan, dampak konfigurasi, dan hasil pengujian ada di
> [`docs/security-remediation-2026-12-02.md`](security-remediation-2026-12-02.md).

---

## 1. Ringkasan Eksekutif

MediaCMS adalah aplikasi yang **cukup matang dari sisi kontrol keamanan dasar**: `DEBUG=False` secara default, `SECRET_KEY` dibuat per-deployment dengan izin `600` dan penguncian atomik, perlindungan media via nginx `auth_request` yang ditulis hati-hati dan punya 39 test, sanitasi teks pengguna, object-level permission di DRF, serta enkripsi kredensial migrasi dengan Fernet. Tidak ditemukan SQL injection, RCE, atau kebocoran secret di Git.

Namun ada **satu temuan kritis yang bersifat kondisional** (hanya jika SAML diaktifkan) dan **beberapa temuan prioritas** yang perlu diperbaiki sebelum dipakai untuk portal publik/multi-tenant:

1. **SAML menerima assertion tanpa signature secara default** — kombinasi paling berbahaya di repo ini; dapat berujung account takeover bila `USE_SAML=True` dan admin tidak mencentang opsi signing.
2. **Seluruh situs dapat di-iframe** (`X_FRAME_OPTIONS = "ALLOWALL"`), termasuk `/admin/`.
3. **Keputusan otorisasi media di-cache 5 menit tanpa invalidasi** — media yang baru dijadikan privat / akses RBAC yang baru dicabut masih bisa diakses sampai TTL habis.
4. **Endpoint mutasi `csrf_exempt`** yang menjadi berbahaya saat LTI mengaktifkan `SameSite=None`.
5. **Tidak ada rate limiting** pada login API dan token API; token DRF tidak pernah kedaluwarsa.
6. **Throttling aksi anonim salah ambil IP** (selalu `127.0.0.1` di belakang nginx), sehingga kuota global antar semua pengunjung dan statistik view/like rusak.

### Rekap temuan

| Tingkat | Jumlah |
|---|---|
| Kritis | 1 |
| Tinggi | 4 |
| Sedang | 12 |
| Rendah | 10 |
| **Total** | **27** |

**Kesiapan produksi:** layak untuk deployment internal/komunitas dengan hardening wajib (lihat §10). Untuk deployment publik dengan SAML/LTI, perbaiki K-01, T-01–T-04 terlebih dahulu.

---

## 2. Temuan Kritis

### K-01 — SAML menerima assertion/pesan tanpa signature secara default

- **Severity:** Kritis (kondisional: hanya bila `USE_SAML=True` / `USE_IDENTITY_PROVIDERS=True`)
- **CWE:** CWE-347 (Improper Verification of Cryptographic Signature), CWE-290 (Authentication Bypass by Spoofing)
- **Lokasi:** `saml_auth/custom/utils.py:87-107`

**Bukti**

```python
security_config = {
    "authnRequestsSigned": avd.get("authn_request_signed", False),
    ...
    "wantAssertionsSigned": avd.get("want_assertion_signed", False),
    "wantMessagesSigned": avd.get("want_message_signed", False),
    ...
}
```

Ketiga opsi default `False`. Di python3-saml, pemeriksaan signature hanya dilakukan jika salah satu flag tersebut `True`:

```python
# python3-saml response.py (is_valid)
if security["wantAssertionsSigned"] and not has_signed_assertion: ...
if security["wantMessagesSigned"] and not has_signed_response: ...
```

**Yang membuat ini lebih serius:** jalur konfigurasi resmi (`SAMLConfiguration`, dibuat lewat admin) **tidak pernah menghasilkan kunci `advanced` sama sekali**. Properti `SAMLConfiguration.saml_provider_settings` (`saml_auth/models.py:62-83`) hanya membangun `sp`, `idp`, `attribute_mapping`, `email_verified`, dan `email_authentication`; admin `SAMLConfigurationAdmin` (`saml_auth/admin.py:53-72`) juga tidak punya field signing. Akibatnya `avd` selalu `{}` dan **semua opsi signature selalu `False`** untuk deployment yang memakai UI SAML bawaan — bukan sekadar default yang bisa dilupakan.

`strict=True` **tidak** memaksa signature; ia hanya memeriksa Destination/Audience/Issuer/NotBefore/NotOnOrAfter. `reject_idp_initiated_sso` default `True` memblokir IdP-initiated SSO, tetapi **tidak** memblokir SP-initiated forgery: penyerang memulai login SAML sendiri (mendapat `InResponseTo` yang valid), lalu mengirim response palsu berisi `NameID`/atribut milik korban dengan `InResponseTo` tersebut. Karena signature tidak diwajibkan, response diterima dan `complete_social_login()` membuat sesi untuk korban.

**Dampak**

- Login sebagai user mana pun, termasuk admin (tergantung atribut/role mapping).
- Bila `email_verified=True` (opsi per-provider) dan `SOCIALACCOUNT_AUTO_SIGNUP=True` (default allauth; juga diaktifkan pada `deic_setup_notes.md`), akun lokal yang sudah ada dapat diambil alih lewat pencocokan email.
- Memenuhi syarat "authentication bypass" → dampak maksimum pada CIA.

**Bukti pendukung**

- `saml_auth/custom/views.py:75` — `auth.process_response(request_id=None)`; validasi `InResponseTo` dilakukan manual via state, bukan signature.
- `saml_auth/custom/utils.py:109` — `"strict": avd.get("strict", True)`.
- Tidak ada validasi yang menolak konfigurasi "keduanya False" di `saml_auth` maupun `identity_providers`.

**Rekomendasi**

1. Ubah default menjadi wajib signature:

```python
security_config = {
    "authnRequestsSigned": avd.get("authn_request_signed", True),
    "wantAssertionsSigned": avd.get("want_assertion_signed", True),
    "wantMessagesSigned": avd.get("want_message_signed", True),
    ...
}
```

2. Tambahkan `advanced` (atau field `want_assertion_signed`/`want_message_signed`) ke `SAMLConfiguration` + migrasi + admin, dengan default `True`; atau untuk perbaikan cepat, ubah `.get(..., True)` di `build_saml_config` agar hardening tidak bergantung pada UI.
3. Tambahkan guard agar konfigurasi tidak bisa disimpan bila `want_assertion_signed` dan `want_message_signed` keduanya `False`; tampilkan sebagai error di admin, bukan warning.
4. Wajibkan `NameID` dan tolak response tanpa signed assertion di level `FinishACSView` sebagai pertahanan berlapis; pertimbangkan enkripsi `sp_private_key` di DB (saat ini plaintext, `saml_auth/models.py:18`).
5. Tambahkan test regresi: response tanpa signature dan response dengan signature invalid harus ditolak (saat ini `tests/saml` hanya menguji konfigurasi/atribut, bukan penolakan signature).
6. Dokumentasikan di `docs/saml_entraid_setup.md` dan `deic_setup_notes.md`.

---

## 3. Temuan Tinggi

### T-01 — Seluruh situs (termasuk admin) dapat di-iframe

- **Severity:** Tinggi
- **CWE:** CWE-1021 (Improper Restriction of Rendered UI Layers / Clickjacking)
- **Lokasi:** `cms/settings.py:264`

```python
X_FRAME_OPTIONS = "ALLOWALL"
```

`ALLOWALL` bukan nilai valid untuk header `X-Frame-Options`; browser mengabaikannya, sehingga tidak ada proteksi. Middleware clickjacking Django tetap aktif tetapi tidak berguna. Tidak ada `Content-Security-Policy: frame-ancestors` di nginx.

**Dampak**

- Halaman login, `/admin/`, halaman edit media, dan aksi lain dapat dibingkai dan di-UI-redress.
- Dikombinasikan dengan endpoint `csrf_exempt` (T-03) dan mode LTI (`SameSite=None`), penyerang dapat memancing admin melakukan aksi state-changing.
- Embed memang membutuhkan framing, tetapi embed sudah ditangani `@xframe_options_exempt` (`lti/views.py`, `files/views/pages.py`), sehingga `ALLOWALL` global tidak diperlukan.

**Rekomendasi**

```python
X_FRAME_OPTIONS = "DENY"          # default aman
# atau "SAMEORIGIN" bila ada kebutuhan internal
```

Tambahkan header di nginx/reverse proxy:

```
add_header Content-Security-Policy "frame-ancestors 'self' https://<lms-anda>" always;
```

Pastikan `/embed` dan endpoint LTI tetap memakai `@xframe_options_exempt`. Tambahkan test yang memeriksa header `X-Frame-Options: DENY` pada `/admin/` dan `/`.

---

### T-02 — Keputusan otorisasi media di-cache 5 menit tanpa invalidasi

- **Severity:** Tinggi
- **CWE:** CWE-613 (Insufficient Session Expiration) / CWE-672 (Operation on Resource after Expiry)
- **Lokasi:** `files/views/media_auth.py:137-154`, `cms/settings.py:210-214`

```python
X_ACCEL_AUTH_CACHE_SECONDS = 300
...
def _cached_decision(subject, user, decide):
    cache_key = f"xaccel:auth:{subject}:{user.id if user.is_authenticated else 'anon'}"
    cached = cache.get(cache_key)
    if cached is not None:
        return cached
    allowed = decide()
    cache.set(cache_key, allowed, _ttl())
```

Tidak ada satu pun pemanggilan `cache.delete`/invalidasi untuk kunci `xaccel:*` (dikonfirmasi dengan `grep -rn "xaccel"`). Perubahan state media dan pencabutan izin tidak menghapus cache.

**Dampak**

- Media `public`/`unlisted` yang diubah menjadi `private` (takedown, laporan, keputusan editor) tetap dapat di-stream oleh anonim hingga 300 detik.
- User yang dicabut dari grup RBAC atau dihapus dari `MediaPermission` tetap dapat mengakses file selama TTL.
- Sebaliknya, media yang baru dipublikasikan bisa gagal diputar hingga 5 menit (masalah availability).
- Karena caching juga menyimpan hasil **deny** untuk user, perubahan izin positif juga tertunda.

**Catatan:** `view_pdf` tidak terkena karena selalu query DB, dan ada test `test_pdf_checks_current_visibility_after_public_access_is_cached`. Namun jalur video/HLS/audio/gambar melalui nginx `auth_request` terkena.

**Rekomendasi**

1. Invalidasi eksplisit saat `Media.save()`/`delete()`, `MediaPermission` berubah, dan `RBACMembership`/kategori berubah. Contoh:

```python
# files/models/media.py
from django.core.cache import cache
from django.db.models.signals import post_save, post_delete

def _bust_media_auth_cache(uid):
    cache.delete_many([
        f"xaccel:state:{uid.hex}",
        f"xaccel:auth:{uid.hex}:anon",
        # untuk user: gunakan versi generasi, bukan enumerasi
    ])
```

Karena kunci per-user sulit dienumerasi, lebih baik **sertakan generation counter** di kunci:

```python
def _cache_key(subject, user):
    gen = cache.get_or_set("xaccel:gen", 1, None)
    return f"xaccel:auth:{gen}:{subject}:{user.id if user.is_authenticated else 'anon'}"
```

dan `cache.incr("xaccel:gen")` setiap ada perubahan state/izin (sinyal `post_save`, `post_delete`, `m2m_changed`). Catatan: perubahan massal via `QuerySet.update()` melewati sinyal — audit kode yang memakai `.update()` untuk `Media` (mis. `files/views/media.py` bulk actions) dan bust cache secara eksplisit di sana.

2. Turunkan TTL untuk keputusan `deny` atau untuk media privat (mis. 15–30 detik).
3. Tambahkan test: `auth_request` 204 → ubah state ke `private` → `auth_request` harus 403 segera.
4. Hapus/implementasikan `X_ACCEL_PROTECTED_PATHS` yang saat ini tidak dipakai (dead config).

---

### T-03 — Endpoint mutasi `csrf_exempt` (berbahaya saat LTI `SameSite=None`)

- **Severity:** Tinggi (kondisional pada mode LTI; sedang pada mode normal)
- **CWE:** CWE-352 (Cross-Site Request Forgery)
- **Lokasi:**
  - `files/views/pages.py:312` — `video_chapters` (POST, mengubah chapter video)
  - `files/views/pages.py:551` — `trim_video` (POST, membuat `VideoTrimRequest` + task ffmpeg)
  - `files/views/media.py:1252` — `media_share` (POST, membuat `MediaPermission`)
  - `files/tinymce_handlers.py:7` — upload gambar TinyMCE (superuser)

```python
@csrf_exempt
@login_required
def trim_video(request, friendly_token):
    ...
    video_trim_task.delay(video_trim_request.id)
```

Saat `USE_LTI=True`, `cms/settings.py:695-698` menetapkan `SESSION_COOKIE_SAMESITE='None'` dan `CSRF_COOKIE_SAMESITE='None'`, sehingga cookie sesi ikut pada cross-site POST. Proteksi yang tersisa hanyalah `login_required`/kepemilikan — tidak ada token CSRF.

**Dampak**

- Penyerang dapat memicu trim/transcode berulang pada media korban → konsumsi CPU/disk (biaya), serta mengubah chapter.
- `media_share` membuat `MediaPermission` (owner) yang dapat mengubah daftar "shared".
- Upload TinyMCE hanya untuk superuser, tetapi tetap merupakan permukaan serangan bila admin membuka halaman berbahaya.

**Rekomendasi**

- Hapus `@csrf_exempt`; frontend sudah mengirim cookie sesi, cukup kirim header `X-CSRFToken` (Django menerima header ini secara default). Untuk fetch/XHR, ambil token dari cookie `csrftoken`.
- Bila benar-benar perlu pengecualian (mis. integrasi LTI), gunakan token bertanda tangan per-sesi di body/header dan validasi eksplisit, bukan menonaktifkan CSRF.
- Alternatif minimal: pertahankan `SameSite=Lax` dan hanya aktifkan `None` untuk endpoint yang benar-benar di-iframe, dengan `CSRF_TRUSTED_ORIGINS` yang ketat.
- Tambahkan test CSRF negatif (POST tanpa token harus 403).

---

### T-04 — Tidak ada rate limiting pada login API dan token API

- **Severity:** Tinggi
- **CWE:** CWE-307 (Improper Restriction of Excessive Authentication Attempts), CWE-613
- **Lokasi:** `cms/settings.py:161-173` (`REST_FRAMEWORK` tanpa `DEFAULT_THROTTLE_CLASSES`/`RATES`), `users/serializers.py:101-138`, `users/views.py:463-505`

`REST_FRAMEWORK` hanya mengatur authentication, pagination, dan parser. Tidak ada throttle class. `LoginView` (`AllowAny`) memanggil `authenticate()` langsung di serializer, sehingga **melewati rate limit allauth** (`ACCOUNT_RATE_LIMITS`) yang hanya berlaku pada form login web. `UserToken` membuat token permanen tanpa kedaluwarsa/rotasi, dan tidak ada endpoint logout yang menghapus token.

**Dampak**

- Credential stuffing/brute force tak terbatas terhadap `/api/v1/login`.
- Token yang bocor berlaku selamanya; tidak ada cara mencabut selain menghapus baris DB manual.
- Login API juga menjadi oracle enumerasi (pesan "User not found" seragam, tetapi timing dan volume tetap).

**Rekomendasi**

```python
REST_FRAMEWORK = {
    ...
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
        "rest_framework.throttling.ScopedRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "anon": "60/min",
        "user": "600/min",
        "login": "5/min",
    },
}
```

- Terapkan `throttle_scope = "login"` pada `LoginView` dan throttle per-IP+username.
- Gunakan `django-axes` atau mekanisme lockout bertingkat.
- Tambahkan masa berlaku token (mis. 30 hari) dengan custom `TokenAuthentication` yang memeriksa `created`, plus endpoint logout yang menghapus token.
- Jalankan di belakang reverse proxy dengan pengambilan IP yang benar (lihat S-03).

---

## 4. Temuan Sedang

### S-01 — `ALLOWED_HOSTS` menerima semua host

- **Lokasi:** `cms/settings.py:51` — `ALLOWED_HOSTS = ["*", ...]`
- **Dampak:** Host header poisoning pada URL absolut (email reset password, link aktivasi, `build_absolute_uri` di serializer), cache poisoning bila cache halaman ditambahkan, dan melemahkan validasi redirect. Django `ALLOWED_HOSTS=["*"]` membuat perlindungan host header tidak efektif.
- **Rekomendasi:** Ambil dari environment, default `["localhost", "127.0.0.1"]`; tambahkan `FRONTEND_HOST` secara eksplisit (sudah dilakukan di akhir settings). Tolak `*` di produksi, atau setidaknya dokumentasikan sebagai anti-pattern.

### S-02 — Cookie aman/HSTS/SSL redirect tidak aktif secara default

- **Lokasi:** `cms/settings.py:659-660` (dikomentari), `deploy/docker/local_settings.py`
- **Dampak:** `SESSION_COOKIE_SECURE`/`CSRF_COOKIE_SECURE` tidak diset, `SECURE_SSL_REDIRECT` tidak aktif, tidak ada `SECURE_HSTS_SECONDS`. Bila ada downgrade ke HTTP atau konfigurasi proxy salah, cookie sesi dapat dikirim plaintext. `deic_setup_notes.md` memang menyuruh mengaktifkan, tetapi default image tidak aman.
- **Rekomendasi:** Set default aman saat `not DEBUG`:

```python
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
CSRF_TRUSTED_ORIGINS = os.getenv("CSRF_TRUSTED_ORIGINS", "").split(",")
```

Sediakan jalan keluar untuk deployment HTTP-only (mis. `ALLOW_INSECURE_HTTP=True`) agar tidak memecahkan dev.

### S-03 — Throttling aksi anonim memakai `REMOTE_ADDR` yang selalu `127.0.0.1`

- **Lokasi:** `files/methods.py:55-61`, `files/methods.py:68-108`, `deploy/docker/nginx_http_only.conf:105-115`
- **Bukti:** nginx melakukan `proxy_pass http://127.0.0.1:9000` dan hanya mengirim `X-Real-IP`/`X-Forwarded-For`; Django membaca `request.META["REMOTE_ADDR"]` tanpa middleware proxy. Gunicorn tidak dijalankan dengan `--forwarded-allow-ips`.
- **Dampak:**
  - `remote_ip_addr` = hash(`127.0.0.1`) untuk **semua** pengunjung. Blok "per IP" di `pre_save_action` menjadi kuota global: satu aksi anonim memblokir aksi anonim lain selama `TIME_TO_ACTION_ANONYMOUS` (10 menit).
  - View/like/dislike/report anonim tidak tercatat konsisten; statistik dan threshold `REPORTED_TIMES_THRESHOLD` tidak mencerminkan realitas.
  - `MASK_IPS_FOR_ACTIONS` menjadi tidak bermakna.
  - Ini juga membuat rate-limit per-IP (jika ditambahkan nanti) mudah salah.
- **Rekomendasi:** Gunakan IP klien yang terpercaya, misalnya middleware yang hanya membaca `X-Real-IP`/`X-Forwarded-For` bila `REMOTE_ADDR` ada di daftar proxy tepercaya; atau konfigurasi gunicorn `--forwarded-allow-ips` dan `USE_X_FORWARDED_HOST`. Jangan langsung mempercayai header dari klien.

### S-04 — Debug toolbar di dependensi produksi dan `INTERNAL_IPS` berupa string

- **Lokasi:** `requirements.txt:22`, `cms/settings.py:312,333`, `cms/urls.py:20`, `cms/settings.py:59`
- **Bukti:** `debug_toolbar` selalu ada di `INSTALLED_APPS`/`MIDDLEWARE`, dan `re_path(r"^__debug__/", include(debug_toolbar.urls))` selalu terdaftar. `INTERNAL_IPS = "127.0.0.1"` adalah string, bukan list; `remote_addr in "127.0.0.1"` adalah substring check, sehingga IP seperti `27.0.0.1` juga lolos.
- **Dampak:** Saat `DEBUG=True` (didukung via env `DEBUG` di `local_settings.py`), debug toolbar dapat terekspos ke IP tak terduga dan membocorkan SQL, settings, header, dan data sensitif. Di produksi toolbar inert, tetapi menambah attack surface dan ukuran image.
- **Rekomendasi:** Pindahkan `django-debug-toolbar` ke `requirements-dev.txt`; tambahkan app/middleware/URL hanya bila `DEBUG`; ubah `INTERNAL_IPS = ["127.0.0.1"]`.

### S-05 — Kebijakan password lemah

- **Lokasi:** `cms/settings.py:359-376`
- **Bukti:** `min_length=7`; hanya `UserAttributeSimilarityValidator`, `MinimumLengthValidator`, dan `CommonPasswordValidator`; tidak ada `NumericPasswordValidator`.
- **Dampak:** Password 7 karakter numerik diterima (`1234567`) selama tidak ada di daftar common (justru sering ada, tetapi variasi lain lolos). Rentan terhadap brute force bila rate limiting juga absen (T-04).
- **Rekomendasi:** Naikkan minimum ke 12 (atau 10 + `NumericPasswordValidator`), tambahkan `pwned`/breach check bila diizinkan, dan selaraskan dengan kebijakan SSO.

### S-06 — Private key self-signed ikut ter-commit dan dipakai compose HTTPS

- **Lokasi:** `deploy/docker/reverse_proxy/certs/localhost.key`, `docker-compose/docker-compose-https-proxy.yaml:10,44`
- **Bukti:** File `-----BEGIN RSA PRIVATE KEY-----` (sertifikat `CN=localhost`, berlaku 2021–2031) ada di Git. Compose HTTPS me-mount direktori `certs/` dan memakai `VIRTUAL_HOST: localhost`.
- **Dampak:** Siapa pun yang memakai compose tersebut mendapat TLS dengan private key yang publik → MITM/decrypt bila dipakai di jaringan nyata. Meski hanya untuk localhost, ini kebiasaan berbahaya dan sering terpakai ulang.
- **Rekomendasi:** Hapus key dari repo (`git rm --cached`, rotasi), generate saat startup untuk dev, dan gunakan secret management/Let's Encrypt untuk produksi. Tambahkan `*.key`, `*.pem` ke `.gitignore` dan secret scanner di CI.

### S-07 — Kredensial default dan postur compose produksi

- **Lokasi:** `docker-compose.yaml:66-71`, `docker-compose-dev.yaml:59`, `docker-compose/docker-compose-https-proxy.yaml:10,79`
- **Bukti:** `POSTGRES_PASSWORD: mediacms`, user `mediacms`; Redis tanpa password; `image: mediacms/mediacms:latest` (mutable tag); port 80 dipublikasikan; `docker.sock` di-mount ke container `nginx-proxy`; dev compose memakai `ADMIN_PASSWORD: 'admin'`.
- **Dampak:** DB/Redis dapat diakses oleh container lain di network yang sama; `latest` membuat deployment tidak reproducible dan bisa menarik image rusak; akses `docker.sock` setara root pada host.
- **Rekomendasi:** Wajibkan env `POSTGRES_PASSWORD`/`REDIS_PASSWORD` (tanpa default), pin digest image, gunakan socket-proxy (mis. `tecnativa/docker-socket-proxy`) alih-alih socket langsung, dan jangan pernah memakai password admin default.

### S-08 — `STATIC_ROOT` menunjuk ke direktori source; 63 MB aset statis di Git

- **Lokasi:** `cms/settings.py:194`, `.gitignore`, `Makefile:14`
- **Bukti:** `STATIC_ROOT = BASE_DIR + "/static/"` — direktori yang sama dengan aset sumber yang di-track. `collectstatic --noinput` di `prestart.sh:28` menulis ke sana. `git ls-files` menunjukkan 361 file / 63 MB di `static/`, termasuk bundle `_commons.js` (668 KB), source map 3,6 MB, dan video sampel 15 MB (total repo 110 MB tracked, 156 MB working tree). `docs/developers_docs.md` menginstruksikan `cp -r frontend/dist/static/* static/` secara manual.
- **Dampak:** `collectstatic --clear` berpotensi menghapus aset yang di-track; isi `static/` mudah divergen dari kode frontend; clone/CI lambat; risiko menyajikan bundle usang yang tidak cocok dengan source.
- **Rekomendasi:** Pisahkan `STATIC_ROOT = BASE_DIR/"static_collected"` (dev_settings sudah begitu), sajikan lewat nginx, dan bangun aset di CI/image. Hapus artefak build dari Git (`git rm -r --cached static/js static/video_editor ...`), simpan hanya vendor yang memang perlu, dan tambahkan langkah build yang deterministik.

### S-09 — Frontend tidak punya lockfile; CI memakai `npm install`

- **Lokasi:** `.gitignore` (`frontend/package-lock.json`), `.github/workflows/frontend-build-and-test.yml`, `docker-compose-dev.yaml:36`
- **Bukti:** `frontend/package-lock.json` di-ignore dan tidak ada; CI menjalankan `npm install`; image dev juga `npm install`. `npm audit` pada repo tidak menghasilkan data karena tidak ada lockfile.
- **Dampak:** Build tidak reproducible, versi dependency dapat berubah antar build, sulit mengaudit CVE JS, dan risiko dependency confusion/typosquatting lebih tinggi tanpa integritas lock.
- **Rekomendasi:** Commit `frontend/package-lock.json`, gunakan `npm ci` di CI dan Docker, jalankan `npm audit --omit=dev --audit-level=high` (plus `npm audit signatures`), dan aktifkan Dependabot untuk npm.

### S-10 — Supply chain build/CI lemah

- **Lokasi:** `Dockerfile:12,32,73`, `.github/workflows/*.yml`
- **Bukti:**
  - Bento4 diunduh via `wget` tanpa checksum (`Dockerfile:12`).
  - `apt-get -y upgrade` tanpa pin (`Dockerfile:32`).
  - ffmpeg/ffprobe diambil dari image lama `mediacms/mediacms:7.2.0` (pinned digest, tetapi biner lama).
  - Actions memakai tag major yang tidak di-pin SHA dan beberapa versi lama: `actions/checkout@v1` (`python.yml`), `@v3` (`docker-build-push.yml`, `pre-commit.yml`), `docker/login-action@v2.2.0`, `docker/metadata-action@v4`, `webfactory/ssh-agent@v0.8.0`.
  - `semantic-release` memakai deploy key yang **melewati branch protection** (`semantic-release.yaml:23-31`).
- **Dampak:** Risiko supply chain (artifact substitution, compromised action), build tidak reproducible, dan kunci deploy ber-privilege tinggi.
- **Rekomendasi:** Pin semua actions ke commit SHA, tambahkan checksum/signature verification untuk Bento4, gunakan base image digest, hindari `apt-get upgrade`, dan batasi deploy key ke repo/environment terpisah dengan audit log. Aktifkan Dependabot + CodeQL + secret scanning + `pip-audit`.

### S-11 — Header keamanan, CORS, dan TLS di nginx

- **Lokasi:** `deploy/docker/nginx_http_only.conf:78-108`, `deploy/docker/nginx.conf:23`
- **Bukti:** `Access-Control-Allow-Origin: *` ditambahkan di hampir semua location (termasuk `/`), tanpa `Vary: Origin`; tidak ada HSTS/CSP/Referrer-Policy/Permissions-Policy; `ssl_protocols TLSv1 TLSv1.1 TLSv1.2` (TLS 1.0/1.1 sudah deprecated).
- **Dampak:** CORS terlalu terbuka (tanpa credential, jadi belum langsung eksploitatif, tetapi memperluas permukaan); tidak ada pertahanan berlapis terhadap XSS/clickjacking; TLS lama tidak boleh dipakai.
- **Rekomendasi:** Batasi CORS ke endpoint media dan origin yang dikenal; tambahkan header keamanan di reverse proxy; `ssl_protocols TLSv1.2 TLSv1.3;`. Untuk embed lintas origin, gunakan allowlist, bukan `*`.

### S-12 — Batas ukuran upload tidak ditegakkan di jalur upload utama

- **Lokasi:** `cms/settings.py:93`, `files/forms.py:419-424`, `uploader/forms.py`, `uploader/fineuploader.py`
- **Bukti:** `UPLOAD_MAX_SIZE` hanya divalidasi di `ReplaceMediaForm.clean_new_media_file`. `FineUploaderUploadForm`/`FineUploaderUploadSuccessForm` tidak punya validator ukuran, dan `ChunkedFineUploader` menjumlahkan chunk tanpa membandingkan `qqtotalfilesize` dengan `UPLOAD_MAX_SIZE`. `MediaSerializer` juga tidak punya `validate_media_file`. Sementara nginx mengizinkan body hingga 5.800 MB per request.
- **Dampak:** Setiap user yang boleh upload (default `CAN_ADD_MEDIA="all"` dan registrasi terbuka) dapat mengisi disk dengan file multi-GB; `qqtotalfilesize` mudah dipalsukan. Ini juga memperbesar biaya transcode/ffmpeg dan bisa memenuhi `media_files/`.
- **Rekomendasi:** Tambahkan validator ukuran di serializer (`validate_media_file`) dan pada form/chunked uploader (jumlahkan ukuran chunk, tolak bila melebihi `UPLOAD_MAX_SIZE`), plus kuota per-user (`NUMBER_OF_MEDIA_USER_CAN_UPLOAD` sudah ada untuk jumlah, bukan byte). Turunkan `client_max_body_size`/`qqchunksize` ke nilai wajar dan bersihkan chunk yatim secara berkala.

---

## 5. Temuan Rendah

| ID | Temuan | Lokasi | Rekomendasi singkat |
|---|---|---|---|
| R-01 | `view_media` mencatat aksi `watch` **sebelum** memeriksa `can_view`; akses ke media privat yang ditolak tetap menghasilkan `MediaAction` dan task Celery | `files/views/pages.py:788-793` | Pindahkan `save_user_action.delay` setelah `can_view`; jangan catat bila tidak berhak |
| R-02 | `clean_friendly_token` tidak melakukan apa pun: `token.replace(char, "")` hasilnya dibuang | `files/helpers.py:205-210` | `token = token.replace(...)`; tambahkan test karakter invalid |
| R-03 | Filter durasi tidak sesuai label: `'0-20'` memfilter 0–1200 detik, `'20-40'` 1200–2400, dst. | `files/views/media.py:242-250` | Perbaiki ambang atau label; tambahkan test API |
| R-04 | 24× `except BaseException` dan 162× handler exception luas; menelan `KeyboardInterrupt`/`SystemExit` dan menyembunyikan bug sebagai respons 400 generik | `files/views/media.py:850,1024`, `files/methods.py`, dll. | Ganti dengan exception spesifik; log dengan `logger.exception`; biarkan 500 untuk bug |
| R-05 | Dependensi runtime yang seharusnya dev/tidak terpakai: `django-debug-toolbar`, `pre-commit`, `sentry-sdk` (tidak pernah diinisialisasi) | `requirements.txt:22,23,27` | Pindahkan ke `requirements-dev.txt`; hapus atau wiring Sentry dengan `sentry_sdk.init()` |
| R-06 | Container berjalan sebagai root (supervisord), dan image `full` menjalankan `chmod go+rwx /root/` | `Dockerfile:102-103` | Jalankan supervisord sebagai non-root, atau minimal hapus `chmod`; gunakan `USER www-data` untuk proses aplikasi |
| R-07 | Sanitasi teks mengandalkan `strip_tags` di model + `dangerouslySetInnerHTML` di frontend (komentar, deskripsi). Saat ini aman, tetapi rapuh terhadap perubahan | `files/models/comment.py:34`, `frontend/src/static/js/components/comments/Comments.jsx:310` | Render sebagai teks + `white-space: pre-wrap`, atau sanitasi dengan `bleach`/DOMPurify di kedua sisi |
| R-08 | Dokumentasi/konfigurasi tersebar: `deic_setup_notes.md` (spesifik deployment) di root, `LTI_README.md` hanya 1 baris, versi frontend `0.9.2` vs backend `9.7.0` | root, `frontend/package.json` | Pindahkan catatan ke `docs/deploy/`, lengkapi atau hapus stub, samakan versi |
| R-09 | 45 MB video sampel dan source map 3,6 MB di Git | `static/video_editor/videos/`, `static/chapters_editor/videos/`, `frontend-tools/video-js/public/videos/`, `static/*.map` | Gunakan Git LFS/artifact storage; hapus dari histori bila perlu |
| R-10 | Placeholder/kredensial hardcoded: `EMAIL_HOST_PASSWORD="xyz"`, DB password `mediacms` di settings; `X_ACCEL_PROTECTED_PATHS` didefinisikan tetapi tidak dipakai | `cms/settings.py:69,420,213` | Ambil dari env; hapus konfigurasi mati |

---

## 6. Kualitas Kode & Arsitektur

### 6.1 Struktur dan ukuran

| Area | Observasi |
|---|---|
| Backend | ±30.600 LOC aplikasi + ±25.000 LOC test; 36 migrasi; Django 5.2 LTS |
| Frontend | ±36.500 LOC source + ±15.000 LOC test; React 19, webpack 5, TypeScript sebagian |
| Modul terbesar | `migrationservice/tasks.py` 1.959 baris; `migrationservice/providers/kaltura.py` 1.534; `files/views/media.py` 1.275; `files/tasks.py` 1.203; `files/models/media.py` 1.154; `files/views/pages.py` 832; `lti/views.py` 788 |
| Test | ±2.557 fungsi test backend, ±894 blok test frontend — cakupan kuantitatif baik |

**Risiko:** modul ribuan baris menyulitkan review keamanan dan meningkatkan kemungkinan divergensi aturan otorisasi. Contoh: pengecekan `is_mediacms_editor(...)` dan `has_*_access_to_media(...)` diduplikasi di puluhan tempat (views, serializer, permission class, template context), sehingga satu perubahan aturan bisa terlewat di satu jalur.

**Rekomendasi:** ekstrak service layer/`MediaAccess` policy object, satukan aturan visibilitas di satu modul, dan pecah `media.py`/`tasks.py` per domain. Tambahkan mypy/pyright bertahap pada modul kritikal (`media_auth`, `permissions`, `lti`, `saml_auth`).

### 6.2 Konsistensi tooling

- `pyproject.toml`: Black `line-length=200`, `target-version=['py36','py37','py38']` — sementara runtime Python 3.13 dan flake8 `max-line-length=119` dengan `ignore=E501`.
- Pre-commit memakai flake8 6.1.0, isort 5.12.0, black 24.10.0 (tertinggal dari versi terpasang).
- Tidak ada konfigurasi mypy/pyright, bandit, atau semgrep.
- `pytest.ini` menandai `slow` tetapi tidak ada kebijakan marker/coverage threshold.

**Rekomendasi:** selaraskan line length (119), target Python 3.13, tambahkan `bandit`/`semgrep` di pre-commit, dan coverage gate (mis. 70% untuk modul `files/views`, `cms`).

### 6.3 Pola error handling

- 24 `except BaseException` (antara lain `files/views/media.py:850`, `:1024`) menangkap `SystemExit`/`KeyboardInterrupt`, dan mengubah error pemrograman menjadi "media file does not exist".
- 162 handler `except` luas di kode non-test.
- Banyak endpoint mengembalikan 400 untuk kasus "tidak ditemukan" dan 401 untuk "privat", yang membocorkan keberadaan resource dan menyulitkan monitoring.

**Rekomendasi:** gunakan exception spesifik (`Media.DoesNotExist`, `PermissionDenied`), kembalikan 404 untuk resource privat, dan tambahkan logging terstruktur.

---

## 7. Dependensi & Supply Chain

### 7.1 Python

Tidak ditemukan advisory GitHub Advisory Database yang memengaruhi versi persis yang di-pin per 2 Desember 2026 (diperiksa via `api.github.com/advisories?ecosystem=pip&affects=<pkg>` dengan pencocokan rentang versi). Beberapa paket tertinggal dari rilis terbaru, tetapi tidak selalu berarti rentan:

| Paket | Pin | Terbaru | Catatan |
|---|---|---|---|
| Django | 5.2.18 | 6.1.3 | 5.2 adalah LTS (didukung s/d 2028) — pin disengaja, patched |
| djangorestframework | 3.18.3 | 3.18.3 | terbaru |
| django-allauth | 65.19.7 | 65.23.0 | di atas versi patch open-redirect (65.14.1) |
| python3-saml | 1.16.0 | 1.16.0 | terbaru; masalah ada di konfigurasi aplikasi (K-01) |
| PyLTI1p3 | 2.0.0 | 2.0.0 | terbaru |
| Pillow | 13.0.0 | 13.0.0 | menutup CVE heap overflow ≤12.3.0 |
| requests | 2.33.0 | 2.34.2 | menutup advisory <2.33.0 |
| gunicorn | 23.0.0 | 27.0.1 | menutup request smuggling <22.0.0; tertinggal fitur |
| celery | 5.4.0 | 5.7.0 | tertinggal 3 minor |
| django-redis | 5.4.0 | 7.0.0 | tertinggal 2 major |
| django-filter | 24.3 | 26.2 | tertinggal 2 major |
| django-mptt | 0.16.0 | 0.22.0 | tertinggal |
| django-imagekit | 5.0.0 | 6.1.1 | tertinggal 1 major |
| drf-yasg | 1.21.8 | 1.21.18 | proyek kurang aktif; pertimbangkan `drf-spectacular` |
| django-debug-toolbar | 5.0.1 | 8.0.0 | seharusnya hanya dev (S-04) |
| yt-dlp | 2026.8.19 | 2026.11.23 | cepat berubah; perbarui rutin |

**Rekomendasi:** tambahkan `pip-audit` ke CI, Dependabot untuk pip, dan jadwal upgrade kuartalan. Prioritaskan paket yang menangani input tidak tepercaya (Pillow, yt-dlp, python3-saml, lxml/xmlsec).

### 7.2 JavaScript

- Tidak ada `frontend/package-lock.json` → audit deterministik tidak mungkin dilakukan.
- `package.json` memakai caret ranges (`^`) untuk semua dependency, termasuk React 19, axios, webpack, jest.
- Library vendor lama: `static/lib/file-uploader/5.13.0/fine-uploader.js` (Fine Uploader 5.13, EOL) dan bundle `static/js/*.js` yang di-commit.
- `npm audit signatures` sudah dipakai di workflow release (positif), tetapi tidak di CI PR.

**Rekomendasi:** commit lockfile, `npm ci`, tambahkan `npm audit` + Dependabot, dan ganti Fine Uploader bila memungkinkan.

### 7.3 Container

- Base image dipin (`python:3.13.16-slim-trixie`), bagus.
- Bento4 tidak diverifikasi checksum; `apt-get upgrade` tanpa pin.
- Image memuat seluruh repo; `.dockerignore` mengecualikan `.git` — baik. Namun `static/` 63 MB ikut masuk.
- Image `full` menambahkan Whisper dan `chmod go+rwx /root/`.

---

## 8. CI/CD & Testing

### 8.1 Yang sudah baik

- CI memisahkan pre-commit, test backend (Postgres + Redis via compose), test/build frontend, dan rilis Docker.
- Test backend dijalankan dengan `pytest -n auto --cov`.
- Frontend diuji (Jest) dan di-build pada setiap PR.
- `semantic-release` + `npm audit signatures` pada rilis.
- Test keamanan media auth cukup serius (39 test, termasuk traversal, encoded slash, query string, HLS, subtitle, PDF).

### 8.2 Gap

1. **Tidak ada SAST/DAST** — tidak ada CodeQL, Semgrep, Bandit, atau `pip-audit` di CI.
2. **Tidak ada secret scanning** — padahal ada private key di repo (S-06) dan file `.env`.
3. **Tidak ada Dependabot/Renovate** — update dependency manual.
4. **Actions tidak di-pin SHA**, beberapa versi lama (S-10).
5. **Tidak ada coverage threshold**; penurunan cakupan tidak menggagalkan CI.
6. **Test regresi keamanan belum ada** untuk: invalidasi cache otorisasi (T-02), penolakan assertion SAML tanpa signature (K-01), CSRF pada endpoint `csrf_exempt` (T-03), rate limit login (T-04), dan throttle anonim di belakang proxy (S-03).
7. **Test Selenium** (`tests/test_selenium_smoke.py`) membutuhkan browser; pastikan benar-benar jalan di CI atau tandai skip secara eksplisit.

### 8.3 Rekomendasi pipeline

```yaml
# contoh tambahan job
- name: Python security scan
  run: |
    pip install pip-audit bandit
    pip-audit -r requirements.txt
    bandit -r cms files users lti saml_auth -ll

- name: JS audit
  working-directory: frontend
  run: |
    npm ci
    npm audit --omit=dev --audit-level=high

- name: Secret scan
  uses: gitleaks/gitleaks-action@<sha>
```

Tambahkan `permissions: contents: read` sebagai default workflow, dan pisahkan workflow rilis (yang butuh tulis) dari PR.

---

## 9. Deployment & Operasional

| Area | Kondisi | Rekomendasi |
|---|---|---|
| Reverse proxy | nginx internal + proxy eksternal; `auth_request` untuk media | Dokumentasikan topologi dan header yang dipercaya; tambahkan HSTS/CSP di edge |
| TLS | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2` di config internal | TLS 1.2/1.3 saja; pastikan edge memaksa HTTPS |
| Secret | `SECRET_KEY` dibuat otomatis, `chmod 600`, lock atomik | Baik; tambahkan dukungan rotasi dan backup |
| DB/Redis | Password default, Redis tanpa auth | Wajib env; batasi network; aktifkan auth Redis |
| Backup | Panduan manual ada di `docs/docker-upgrade-checklist.md`, tetapi belum ada skrip/otomasi | Tambahkan job terjadwal + uji restore untuk `media_files/` dan Postgres |
| Observability | Hanya log error ke file; Sentry dipasang tetapi tidak diinisialisasi | Inisialisasi Sentry (DSN via env) atau hapus dependency; tambahkan healthcheck/metric |
| Kapasitas | Upload hingga 5,8 GB (`client_max_body_size`), `UPLOAD_MAX_SIZE` ±4 GB | Pastikan kuota disk & pembersihan chunk; rate limit upload |
| Moderasi | Default `PORTAL_WORKFLOW="public"`, `MEDIA_IS_REVIEWED=True`, registrasi terbuka | Untuk portal publik, pertimbangkan `private`/review/email verification |

---

## 10. Prioritas Perbaikan

### P0 — sebelum go-live (≤ 2 minggu)

1. **K-01** wajibkan signature SAML + guard konfigurasi + test regresi.
2. **T-01** ubah `X_FRAME_OPTIONS` menjadi `DENY`/`SAMEORIGIN` dan tambahkan `frame-ancestors`.
3. **T-02** invalidasi cache otorisasi (generation key) + test pencabutan akses.
4. **T-03** hapus `csrf_exempt` pada endpoint mutasi atau ganti dengan token eksplisit.
5. **T-04** throttle login/token + masa berlaku token + endpoint logout.
6. **S-02/S-06/S-07** aktifkan cookie aman/HSTS, hapus private key, wajibkan kredensial via env.

### P1 — 30–90 hari

7. **S-01, S-03, S-04, S-05** perbaiki `ALLOWED_HOSTS`, penanganan IP proxy, debug toolbar, kebijakan password.
8. **S-09, S-10** lockfile + `npm ci`, pin actions SHA, checksum Bento4, Dependabot/CodeQL/pip-audit.
9. **S-08** pisahkan `STATIC_ROOT`, hentikan commit artefak build.
10. **S-12** tegakkan `UPLOAD_MAX_SIZE` di serializer + chunked uploader, tambahkan kuota per-user.
11. **R-01/R-02/R-03** perbaiki bug logika dan tambahkan test.
12. **S-11** header keamanan + CORS allowlist + TLS 1.2/1.3.

### P2 — 90+ hari

13. Pecah modul besar, ekstrak policy otorisasi, tambahkan type checking.
14. Ganti `drf-yasg` (kurang aktif) dan Fine Uploader.
15. Rapikan dokumentasi, versi frontend/backend, dan artefak besar di Git.
16. Tambahkan observability (Sentry/metrics/healthcheck) dan prosedur backup/restore.

---

## 11. Kontrol Positif yang Sudah Ada

- `DEBUG=False` secara default; `SECRET_KEY` tidak hardcoded, dibuat per-deployment, `chmod 600`, dengan lock atomik (`deploy/docker/entrypoint.sh`).
- Perbedaan `local_settings.py` untuk produksi dan `dev_settings.py` untuk development.
- Perlindungan media via nginx `auth_request` dengan parsing path yang sadar traversal/encoded slash dan 39 test.
- Penyajian file upload dengan allowlist MIME + `X-Content-Type-Options: nosniff`, sehingga HTML/SVG yang diunggah tidak dirender inline.
- `strip_tags` pada komentar, judul, deskripsi, dan nama user.
- Object-level permission (`IsMediaContributorOrEditor`, `IsUserOrManager`, `IsUserOrEditor`) dan pengecekan state privat di endpoint media.
- Enkripsi kredensial migrasi (Fernet dengan kunci turunan `SECRET_KEY`).
- `reject_idp_initiated_sso` default `True`; `strict=True`; `rejectDeprecatedAlgorithm=True` pada SAML.
- Validasi JWT LTI melalui PyLTI1p3 (`MessageLaunch.get_launch_data()`), bukan hanya decode.
- Tidak ada raw SQL, `eval`, `exec`, `pickle.loads`, atau `os.system` pada kode aplikasi.
- Dependency Python utama berada pada versi yang tidak memiliki advisory yang cocok dengan pin saat audit.
- Test suite besar (±2.557 backend, ±894 frontend) dan CI yang menjalankan test + build.
- `SECURITY.md` dengan proses disclosure dan `npm audit signatures` pada rilis.

---

## 12. Lampiran: Metode & Perintah

Audit dilakukan dengan:

```bash
# struktur & ukuran
git ls-files | wc -l
find . -name "*.py" -not -path "./.git/*" | xargs wc -l
git ls-files -z | xargs -0 du -ch | tail -1

# sintaks
python3 -m compileall -q -x 'node_modules|\.git' .

# pola berisiko
grep -rn --include=*.py -E "csrf_exempt|mark_safe|raw\(|os\.system|subprocess|eval\(|exec\(|pickle\.loads|DEBUG *= *True|SECRET_KEY *=" .
grep -rn "except BaseException" --include=*.py .
grep -rnE "xaccel|cache.delete" --include=*.py files users

# dependensi Python: advisory & versi terbaru
curl -s "https://api.github.com/advisories?ecosystem=pip&affects=Django&per_page=100"
curl -s "https://pypi.org/pypi/Django/json"

# frontend
cd frontend && npm audit --package-lock-only   # tidak ada lockfile → tidak informatif
```

Pemeriksaan yang **tidak** dilakukan:

- Uji penetrasi dinamis (SQLi/XSS/SSRF/IDOR eksploitasi).
- Menjalankan `pytest`/`jest` penuh (butuh Postgres, Redis, ffmpeg, browser).
- Audit biner image Docker dan scanning CVE level OS.
- Pengujian integrasi SAML/LTI dengan IdP/LMS nyata.
- Review histori Git penuh (clone bersifat shallow: satu commit).

---

*Laporan ini bersifat defensif dan intended for maintainers. Temuan SAML dan cache otorisasi sebaiknya diverifikasi di staging sebelum dipublikasikan sebagai advisory.*
