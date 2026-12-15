"""Pengujian keamanan otomatis. Jalankan:  python -m unittest -v test_security
Password uji dibuat acak saat runtime sehingga tidak ada credential di source code."""
import os
import re
import secrets
import tempfile
import unittest

ADMIN_PW, USER_PW = secrets.token_urlsafe(12), secrets.token_urlsafe(12)
os.environ.update(SECRET_KEY=secrets.token_hex(16), ADMIN_PASSWORD=ADMIN_PW,
                  USER_PASSWORD=USER_PW, DB_PATH=os.path.join(tempfile.mkdtemp(), "uji.db"))
import app as kos  # noqa: E402

ROOT = os.path.dirname(os.path.abspath(__file__))


def login(client, username, password):
    html = client.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)
    return client.post("/login", data={"username": username, "password": password, "csrf": token})


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.c = kos.app.test_client()

    def test_1_login_berhasil(self):
        r = login(self.c, "admin", ADMIN_PW)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.c.get("/").status_code, 200)

    def test_2_password_salah_ditolak(self):
        self.assertEqual(login(self.c, "admin", "salah").status_code, 401)
        self.assertEqual(self.c.get("/").status_code, 302)  # tetap belum login

    def test_3_user_biasa_tidak_bisa_akses_admin(self):
        login(self.c, "penghuni", USER_PW)
        self.assertEqual(self.c.get("/").status_code, 200)       # boleh lihat
        self.assertEqual(self.c.get("/admin").status_code, 403)  # ACCESS DENIED
        self.assertEqual(self.c.get("/kamar/tambah").status_code, 403)
        token = re.search(r'name="csrf" value="([0-9a-f]+)"', self.c.get("/").get_data(as_text=True)).group(1)
        self.assertEqual(self.c.post("/kamar/1/hapus", data={"csrf": token}).status_code, 403)

    def test_3b_admin_boleh_akses_admin(self):
        login(self.c, "admin", ADMIN_PW)
        self.assertEqual(self.c.get("/admin").status_code, 200)

    def test_4_tidak_ada_secret_di_source_code(self):
        pola = re.compile(r"(password|passwd|secret_key|secret)\s*=\s*[\"'][^\"']+[\"']", re.I)
        for nama in ["app.py", "Dockerfile", "docker-compose.yml", "test_security.py"]:
            teks = open(os.path.join(ROOT, nama), encoding="utf-8").read()
            self.assertIsNone(pola.search(teks), f"credential hard-code di {nama}")
        self.assertNotIn(ADMIN_PW, open(os.path.join(ROOT, "app.py")).read())

    def test_5_csrf_wajib(self):
        login(self.c, "admin", ADMIN_PW)
        self.assertEqual(self.c.post("/kamar/1/hapus", data={}).status_code, 400)

    def test_6_sql_injection_gagal(self):
        self.assertEqual(login(self.c, "' OR '1'='1' --", "x").status_code, 401)

    def test_7_login_diblokir_setelah_gagal_berulang(self):
        for _ in range(kos.MAX_FAILED):
            login(self.c, "korban", "salah")
        self.assertEqual(login(self.c, "korban", "salah").status_code, 429)

    def test_8_password_tersimpan_sebagai_hash(self):
        import sqlite3
        rows = sqlite3.connect(os.environ["DB_PATH"]).execute("SELECT password_hash FROM users").fetchall()
        for (h,) in rows:
            self.assertNotIn(ADMIN_PW, h)
            self.assertNotIn(USER_PW, h)


if __name__ == "__main__":
    unittest.main()
