# Sistem Kos - Secure Containerized Application

Aplikasi manajemen kos (kamar, penghuni, pembayaran) berbasis **Python/Flask + SQLite**, dikemas dengan **Docker**, dan dilengkapi kontrol keamanan dasar: authentication, RBAC, least privilege, secret management, dan container hardening.

## Struktur
```
sistem-kos/
├── app.py                 # aplikasi Flask (route, auth, RBAC, database)
├── requirements.txt
├── Dockerfile
├── docker-compose.yml     # opsi menjalankan dengan hardening tambahan
├── .dockerignore
├── .env.example           # template secret (salin menjadi .env)
├── test_security.py       # pengujian keamanan otomatis
├── templates/  static/
```

## Fitur
| Fitur | Admin | User |
|---|---|---|
| Dashboard (denah kamar, ringkasan) | ✔ | ✔ |
| Lihat kamar / penghuni / pembayaran | ✔ | ✔ |
| Tambah, ubah, hapus kamar & penghuni | ✔ | ✘ |
| Catat & hapus pembayaran | ✔ | ✘ |
| Panel `/admin` (akun + audit log) | ✔ | ✘ (403) |

## Cara menjalankan

### 1. Siapkan secret
```bash
cp .env.example .env          # Windows: copy .env.example .env
```
Edit `.env`, isi `SECRET_KEY`, `ADMIN_PASSWORD`, `USER_PASSWORD`. Contoh membuat SECRET_KEY:
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

### 2. Jalankan dengan Docker
```bash
docker build -t sistem-kos .
docker run -d --name sistem-kos -p 5000:5000 --env-file .env -v kos-data:/data sistem-kos
```
Buka http://localhost:5000. Login dengan username/password yang Anda isi di `.env` (default username: `admin` dan `penghuni`).

Versi lebih ketat (read-only filesystem, drop capabilities, port hanya localhost):
```bash
docker compose up -d --build
```

### 3. Jalankan tanpa Docker (opsional, untuk development)
```bash
python -m venv venv && venv\Scripts\activate      # Linux/Mac: source venv/bin/activate
pip install -r requirements.txt
# set variabel dari .env (PowerShell):  Get-Content .env | % { if ($_ -match '^([^#=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2]) } }
python app.py
```

> Akun dibuat dari `.env` hanya saat database pertama kali dibuat. Jika mengganti password di `.env`, hapus volume dulu: `docker rm -f sistem-kos && docker volume rm kos-data`.

## Bukti untuk screenshot (Bagian L tugas)
```bash
docker build -t sistem-kos .              # proses build
docker images                             # hasil docker images
docker ps                                 # hasil docker ps
docker exec sistem-kos whoami             # -> app (bukan root)
docker exec sistem-kos id                 # uid/gid non-root
docker inspect -f "{{.Config.User}}" sistem-kos         # -> app
docker inspect -f "{{.Config.Env}}" sistem-kos          # tidak ada SECRET_KEY/password (Test 4)
docker exec sistem-kos ls -l /data        # DB milik user app
docker history sistem-kos                 # secret tidak ada di layer image
docker scout quickstart                   # / docker scout cves sistem-kos (vulnerability scan, jika tersedia)
```
> Catatan: `docker inspect ... .Config.Env` pada container yang dijalankan dengan `--env-file` akan menampilkan nilai env runtime. Untuk membuktikan **image** bersih, gunakan `docker image inspect sistem-kos` (tidak ada secret).

## Pengujian keamanan
Otomatis (menjalankan Test 1-5 + tambahan CSRF, SQL injection, lockout, hash password):
```bash
python -m unittest -v test_security
```
Manual (untuk screenshot):
| Test | Langkah | Hasil yang diharapkan |
|---|---|---|
| 1 Login | Login `admin` + password benar | Masuk dashboard |
| 2 Password salah | Login `admin` + password salah | "Username atau password salah" (HTTP 401) |
| 3 Akses admin | Login `penghuni`, buka `/admin` | **403 ACCESS DENIED**; tombol tambah/hapus tidak muncul |
| 4 Secret | `grep -rniE "password\s*=\s*[\"']" app.py Dockerfile` | Tidak ada hasil; secret hanya di `.env` (di-ignore git & docker) |
| 5 Container | `docker exec sistem-kos whoami` | `app`, bukan `root` |
| 6 Lockout | Salah password 5x untuk satu username | Login diblokir 5 menit (HTTP 429), tercatat di audit log |

## Security Audit Matrix
| No | Asset | Threat | Vulnerability | Risk | Security Control | Status |
|---|---|---|---|---|---|---|
| 1 | Akun pengguna | Credential theft / brute force | Password lemah, tidak ada batas percobaan | High | Password di-hash (PBKDF2 via werkzeug), lockout 5x gagal/5 menit, session 30 menit | Fixed |
| 2 | Data kos (kamar, penghuni, pembayaran) | Unauthorized access / modifikasi | Semua user punya akses sama (excessive privilege) | High | Login wajib + RBAC admin/user, dicek di server tiap route | Fixed |
| 3 | Source code & image | Secret leakage | Password/SECRET_KEY di-hard-code | High | Environment variable, `.env` di `.gitignore` & `.dockerignore`, aplikasi gagal start jika secret kosong | Fixed |
| 4 | Container | Privilege escalation | Container berjalan sebagai root | Medium | `USER app` (non-root), `cap_drop: ALL`, `no-new-privileges`, filesystem read-only (compose) | Fixed |
| 5 | Database SQLite | Unauthorized access langsung / SQL injection | DB bisa diakses langsung, query dari input | High | Query ter-parameter, DB di volume `/data` milik user `app` (chmod 600), tidak ada port DB terbuka | Fixed |
| 6 | Sesi / form | CSRF, clickjacking, XSS | Form tanpa token, header keamanan tidak ada | Medium | Token CSRF di semua POST, cookie HttpOnly+SameSite, CSP, X-Frame-Options, auto-escape Jinja | Fixed |
| 7 | Aktivitas pengguna | Penyangkalan / serangan tak terdeteksi | Tidak ada pencatatan | Medium | Audit log (login, akses ditolak, perubahan data) di `/admin` | Fixed |

## Zero Trust (ringkas)
- **Authentication**: tiap request ke halaman data wajib membawa session valid; tidak ada halaman data yang terbuka.
- **Authorization + least privilege**: role `user` hanya bisa membaca; operasi tulis hanya untuk `admin`, dicek di server (bukan hanya menyembunyikan tombol).
- **Verification**: input divalidasi (tipe, rentang, format), token CSRF diverifikasi di setiap POST, session kedaluwarsa 30 menit.
- **Monitoring/logging**: login berhasil/gagal, akses ditolak, dan perubahan data masuk ke audit log.
- **Container**: user non-root, tanpa capability, secret hanya saat runtime, database tidak diekspos ke jaringan.

## Keterbatasan
Hanya untuk keperluan praktikum: tidak ada HTTPS (set `COOKIE_SECURE=1` jika dipasang di belakang HTTPS), tidak ada MFA, dan lockout berbasis username (bisa dipakai untuk mengunci akun orang lain). Ubah/reset password lewat UI belum tersedia.
