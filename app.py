"""Sistem Kos - Flask + SQLite.

Kontrol keamanan yang diterapkan:
- Authentication  : login dengan password ter-hash (werkzeug), session 30 menit
- Authorization   : RBAC 2 role (admin = kelola data, user = hanya lihat)
- Secret          : SECRET_KEY & password awal dibaca dari environment variable
- Hardening       : CSRF token, query ter-parameter (anti SQL injection),
                    security header, pembatasan percobaan login, audit log
"""
import os
import re
import secrets
import sqlite3
from datetime import date, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash


def need_env(name):
    """Ambil secret dari environment variable. Tidak ada nilai default."""
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Environment variable {name} belum diisi (lihat .env.example)")
    return value


app = Flask(__name__)
app.config.update(
    SECRET_KEY=need_env("SECRET_KEY"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)
DB_PATH = os.environ.get("DB_PATH", "kos.db")
APP_NAME = os.environ.get("APP_NAME", "Kos Melati")
MAX_FAILED, LOCK_MINUTES = 5, 5
TIPE_KAMAR = ["Standar", "AC", "Premium"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','user')));
CREATE TABLE IF NOT EXISTS kamar(
  id INTEGER PRIMARY KEY, nomor TEXT UNIQUE NOT NULL, tipe TEXT NOT NULL,
  harga INTEGER NOT NULL CHECK(harga > 0), fasilitas TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS penghuni(
  id INTEGER PRIMARY KEY, nama TEXT NOT NULL, no_hp TEXT NOT NULL,
  kamar_id INTEGER UNIQUE REFERENCES kamar(id), tgl_masuk TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pembayaran(
  id INTEGER PRIMARY KEY,
  penghuni_id INTEGER NOT NULL REFERENCES penghuni(id) ON DELETE CASCADE,
  bulan TEXT NOT NULL, jumlah INTEGER NOT NULL CHECK(jumlah > 0), tgl_bayar TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL DEFAULT (datetime('now','localtime')),
  username TEXT, action TEXT NOT NULL, detail TEXT, ip TEXT);
"""


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    new_file = not os.path.exists(DB_PATH)
    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA)
    akun = [(os.environ.get("ADMIN_USERNAME", "admin"), need_env("ADMIN_PASSWORD"), "admin"),
            (os.environ.get("USER_USERNAME", "penghuni"), need_env("USER_PASSWORD"), "user")]
    for username, password, role in akun:
        db.execute("INSERT OR IGNORE INTO users(username, password_hash, role) VALUES(?,?,?)",
                   (username, generate_password_hash(password), role))
    if db.execute("SELECT COUNT(*) FROM kamar").fetchone()[0] == 0:  # data contoh
        for n, t, h, f in [("101", "Standar", 800000, "Kasur, lemari, kipas"),
                           ("102", "Standar", 800000, "Kasur, lemari, kipas"),
                           ("103", "AC", 1100000, "Kasur, lemari, AC, kamar mandi dalam"),
                           ("201", "AC", 1100000, "Kasur, lemari, AC, kamar mandi dalam"),
                           ("202", "Premium", 1500000, "AC, water heater, meja kerja, balkon"),
                           ("203", "Standar", 850000, "Kasur, lemari, kipas")]:
            db.execute("INSERT INTO kamar(nomor,tipe,harga,fasilitas) VALUES(?,?,?,?)", (n, t, h, f))
        for nama, hp, kid in [("Rina Maharani", "081234567801", 1),
                              ("Dimas Pratama", "081234567802", 2),
                              ("Salsabila Nur", "081234567803", 4)]:
            db.execute("INSERT INTO penghuni(nama,no_hp,kamar_id,tgl_masuk) VALUES(?,?,?,?)",
                       (nama, hp, kid, date.today().replace(day=1).isoformat()))
        bulan = date.today().strftime("%Y-%m")
        for pid, jml in [(1, 800000), (3, 1100000)]:
            db.execute("INSERT INTO pembayaran(penghuni_id,bulan,jumlah,tgl_bayar) VALUES(?,?,?,?)",
                       (pid, bulan, jml, date.today().isoformat()))
    db.commit()
    db.close()
    if new_file:
        os.chmod(DB_PATH, 0o600)  # hanya pemilik file yang bisa baca/tulis


def audit(action, detail="", username=None):
    db = get_db()
    db.execute("INSERT INTO audit_log(username, action, detail, ip) VALUES(?,?,?,?)",
               (username or session.get("user"), action, detail, request.remote_addr))
    db.commit()


# ---------------------------------------------------------------- keamanan
def role_required(role=None):
    """Autentikasi (harus login) + otorisasi (role harus cocok, jika diminta)."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if "user" not in session:
                return redirect(url_for("login"))
            if role and session.get("role") != role:
                audit("ACCESS_DENIED", request.path)
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = session.get("csrf", "")
        if not token or not secrets.compare_digest(token, request.form.get("csrf", "")):
            abort(400)


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'")
    return resp


@app.context_processor
def inject():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return dict(csrf_token=session["csrf"], current_user=session.get("user"),
                role=session.get("role"), app_name=APP_NAME)


@app.template_filter("rp")
def rupiah(v):
    return "Rp " + f"{int(v):,}".replace(",", ".")


def error_page(code, title, msg):
    return render_template("error.html", code=code, title=title, msg=msg), code


@app.errorhandler(400)
def e400(_):
    return error_page(400, "Permintaan ditolak", "Token keamanan tidak valid atau data tidak lengkap.")


@app.errorhandler(403)
def e403(_):
    return error_page(403, "ACCESS DENIED", "Role Anda tidak memiliki hak akses ke halaman ini.")


@app.errorhandler(404)
def e404(_):
    return error_page(404, "Halaman tidak ditemukan", "Alamat yang Anda buka tidak ada.")


# ---------------------------------------------------------------- login
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:50]
        password = request.form.get("password", "")
        db = get_db()
        gagal = db.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='LOGIN_FAILED' AND username=? "
            "AND ts > datetime('now','localtime',?)",
            (username, f"-{LOCK_MINUTES} minutes")).fetchone()[0]
        if gagal >= MAX_FAILED:
            audit("LOGIN_BLOCKED", username=username)
            flash(f"Terlalu banyak percobaan gagal. Coba lagi dalam {LOCK_MINUTES} menit.", "error")
            return render_template("login.html"), 429
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session.permanent = True
            session.update(user=user["username"], role=user["role"], csrf=secrets.token_hex(16))
            audit("LOGIN_OK")
            return redirect(url_for("dashboard"))
        audit("LOGIN_FAILED", username=username)
        flash("Username atau password salah.", "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.post("/logout")
def logout():
    if "user" in session:
        audit("LOGOUT")
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- dashboard
@app.route("/")
@role_required()
def dashboard():
    db = get_db()
    rooms = db.execute("SELECT k.*, p.nama FROM kamar k LEFT JOIN penghuni p "
                       "ON p.kamar_id = k.id ORDER BY k.nomor").fetchall()
    bulan = date.today().strftime("%Y-%m")
    stats = {
        "kamar": len(rooms),
        "terisi": sum(1 for r in rooms if r["nama"]),
        "pemasukan": db.execute("SELECT COALESCE(SUM(jumlah),0) FROM pembayaran WHERE bulan=?",
                                (bulan,)).fetchone()[0],
    }
    recent = db.execute("SELECT pb.*, p.nama FROM pembayaran pb JOIN penghuni p ON p.id = pb.penghuni_id "
                        "ORDER BY pb.id DESC LIMIT 5").fetchall()
    return render_template("dashboard.html", rooms=rooms, stats=stats, recent=recent, bulan=bulan)


# ---------------------------------------------------------------- kamar
def validate_kamar(f):
    d = {"nomor": f.get("nomor", "").strip()[:10], "tipe": f.get("tipe", ""),
         "harga": f.get("harga", "").strip(), "fasilitas": f.get("fasilitas", "").strip()[:200]}
    err = []
    if not d["nomor"]:
        err.append("Nomor kamar wajib diisi.")
    if d["tipe"] not in TIPE_KAMAR:
        err.append("Tipe kamar tidak valid.")
    if not d["harga"].isdigit() or int(d["harga"]) <= 0:
        err.append("Harga harus berupa angka lebih dari 0.")
    return d, err


@app.route("/kamar")
@role_required()
def kamar_list():
    rows = get_db().execute("SELECT k.*, p.nama FROM kamar k LEFT JOIN penghuni p "
                            "ON p.kamar_id = k.id ORDER BY k.nomor").fetchall()
    return render_template("kamar.html", rows=rows)


@app.route("/kamar/tambah", methods=["GET", "POST"], defaults={"kid": None})
@app.route("/kamar/<int:kid>/edit", methods=["GET", "POST"])
@role_required("admin")
def kamar_form(kid):
    db = get_db()
    data, errors = {}, []
    if kid:
        row = db.execute("SELECT * FROM kamar WHERE id=?", (kid,)).fetchone()
        if row is None:
            abort(404)
        data = dict(row)
    if request.method == "POST":
        data, errors = validate_kamar(request.form)
        if not errors:
            vals = (data["nomor"], data["tipe"], int(data["harga"]), data["fasilitas"])
            try:
                if kid:
                    db.execute("UPDATE kamar SET nomor=?, tipe=?, harga=?, fasilitas=? WHERE id=?",
                               vals + (kid,))
                    audit("KAMAR_UPDATE", data["nomor"])
                else:
                    db.execute("INSERT INTO kamar(nomor,tipe,harga,fasilitas) VALUES(?,?,?,?)", vals)
                    audit("KAMAR_CREATE", data["nomor"])
                db.commit()
                flash("Data kamar tersimpan.", "ok")
                return redirect(url_for("kamar_list"))
            except sqlite3.IntegrityError:
                errors.append("Nomor kamar sudah dipakai.")
    fields = [dict(name="nomor", label="Nomor kamar", type="text", required=True),
              dict(name="tipe", label="Tipe", type="select", options=[(t, t) for t in TIPE_KAMAR]),
              dict(name="harga", label="Harga per bulan (Rp)", type="number", required=True),
              dict(name="fasilitas", label="Fasilitas", type="text")]
    return render_template("form.html", title="Ubah kamar" if kid else "Tambah kamar",
                           fields=fields, data=data, errors=errors, back=url_for("kamar_list"))


@app.post("/kamar/<int:kid>/hapus")
@role_required("admin")
def kamar_hapus(kid):
    db = get_db()
    try:
        db.execute("DELETE FROM kamar WHERE id=?", (kid,))
        audit("KAMAR_DELETE", str(kid))
        db.commit()
        flash("Kamar dihapus.", "ok")
    except sqlite3.IntegrityError:
        flash("Kamar masih dihuni. Pindahkan atau hapus penghuninya dulu.", "error")
    return redirect(url_for("kamar_list"))


# ---------------------------------------------------------------- penghuni
def validate_penghuni(f, valid_kamar):
    d = {"nama": f.get("nama", "").strip()[:80], "no_hp": f.get("no_hp", "").strip(),
         "kamar_id": f.get("kamar_id", ""), "tgl_masuk": f.get("tgl_masuk", "")}
    err = []
    if not d["nama"]:
        err.append("Nama wajib diisi.")
    if not re.fullmatch(r"\+?\d{8,15}", d["no_hp"]):
        err.append("No. HP harus 8-15 digit angka.")
    if not d["kamar_id"].isdigit() or int(d["kamar_id"]) not in valid_kamar:
        err.append("Pilih kamar yang masih kosong.")
    try:
        date.fromisoformat(d["tgl_masuk"])
    except ValueError:
        err.append("Tanggal masuk tidak valid.")
    return d, err


@app.route("/penghuni")
@role_required()
def penghuni_list():
    rows = get_db().execute("SELECT p.*, k.nomor FROM penghuni p LEFT JOIN kamar k "
                            "ON k.id = p.kamar_id ORDER BY p.nama").fetchall()
    return render_template("penghuni.html", rows=rows)


@app.route("/penghuni/tambah", methods=["GET", "POST"], defaults={"pid": None})
@app.route("/penghuni/<int:pid>/edit", methods=["GET", "POST"])
@role_required("admin")
def penghuni_form(pid):
    db = get_db()
    data, errors = {"tgl_masuk": date.today().isoformat()}, []
    if pid:
        row = db.execute("SELECT * FROM penghuni WHERE id=?", (pid,)).fetchone()
        if row is None:
            abort(404)
        data = dict(row)
    kosong = db.execute("SELECT id, nomor FROM kamar WHERE id NOT IN (SELECT kamar_id FROM penghuni "
                        "WHERE kamar_id IS NOT NULL AND id != ?) ORDER BY nomor", (pid or 0,)).fetchall()
    if request.method == "POST":
        data, errors = validate_penghuni(request.form, {k["id"] for k in kosong})
        if not errors:
            vals = (data["nama"], data["no_hp"], int(data["kamar_id"]), data["tgl_masuk"])
            if pid:
                db.execute("UPDATE penghuni SET nama=?, no_hp=?, kamar_id=?, tgl_masuk=? WHERE id=?",
                           vals + (pid,))
                audit("PENGHUNI_UPDATE", data["nama"])
            else:
                db.execute("INSERT INTO penghuni(nama,no_hp,kamar_id,tgl_masuk) VALUES(?,?,?,?)", vals)
                audit("PENGHUNI_CREATE", data["nama"])
            db.commit()
            flash("Data penghuni tersimpan.", "ok")
            return redirect(url_for("penghuni_list"))
    elif not kosong:
        errors.append("Tidak ada kamar kosong. Tambahkan kamar atau kosongkan kamar lebih dulu.")
    fields = [dict(name="nama", label="Nama lengkap", type="text", required=True),
              dict(name="no_hp", label="No. HP", type="tel", required=True),
              dict(name="kamar_id", label="Kamar", type="select",
                   options=[(k["id"], k["nomor"]) for k in kosong]),
              dict(name="tgl_masuk", label="Tanggal masuk", type="date", required=True)]
    return render_template("form.html", title="Ubah penghuni" if pid else "Tambah penghuni",
                           fields=fields, data=data, errors=errors, back=url_for("penghuni_list"))


@app.post("/penghuni/<int:pid>/hapus")
@role_required("admin")
def penghuni_hapus(pid):
    db = get_db()
    db.execute("DELETE FROM penghuni WHERE id=?", (pid,))
    audit("PENGHUNI_DELETE", str(pid))
    db.commit()
    flash("Penghuni dihapus (beserta riwayat pembayarannya).", "ok")
    return redirect(url_for("penghuni_list"))


# ---------------------------------------------------------------- pembayaran
@app.route("/pembayaran")
@role_required()
def pembayaran_list():
    rows = get_db().execute("SELECT pb.*, p.nama, k.nomor FROM pembayaran pb "
                            "JOIN penghuni p ON p.id = pb.penghuni_id "
                            "LEFT JOIN kamar k ON k.id = p.kamar_id ORDER BY pb.id DESC").fetchall()
    return render_template("pembayaran.html", rows=rows)


@app.route("/pembayaran/tambah", methods=["GET", "POST"])
@role_required("admin")
def pembayaran_tambah():
    db = get_db()
    opsi = db.execute("SELECT p.id, p.nama, k.nomor FROM penghuni p LEFT JOIN kamar k "
                      "ON k.id = p.kamar_id ORDER BY p.nama").fetchall()
    data, errors = {"bulan": date.today().strftime("%Y-%m")}, []
    if request.method == "POST":
        f = request.form
        data = {"penghuni_id": f.get("penghuni_id", ""), "bulan": f.get("bulan", ""),
                "jumlah": f.get("jumlah", "").strip()}
        if not data["penghuni_id"].isdigit() or int(data["penghuni_id"]) not in {o["id"] for o in opsi}:
            errors.append("Pilih penghuni yang valid.")
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", data["bulan"]):
            errors.append("Bulan tagihan tidak valid.")
        if not data["jumlah"].isdigit() or int(data["jumlah"]) <= 0:
            errors.append("Jumlah harus berupa angka lebih dari 0.")
        if not errors:
            db.execute("INSERT INTO pembayaran(penghuni_id,bulan,jumlah,tgl_bayar) VALUES(?,?,?,?)",
                       (int(data["penghuni_id"]), data["bulan"], int(data["jumlah"]),
                        date.today().isoformat()))
            audit("BAYAR_CREATE", f"penghuni={data['penghuni_id']} bulan={data['bulan']}")
            db.commit()
            flash("Pembayaran dicatat.", "ok")
            return redirect(url_for("pembayaran_list"))
    fields = [dict(name="penghuni_id", label="Penghuni", type="select",
                   options=[(o["id"], f"{o['nama']} (kamar {o['nomor'] or '-'})") for o in opsi]),
              dict(name="bulan", label="Bulan tagihan", type="month", required=True),
              dict(name="jumlah", label="Jumlah dibayar (Rp)", type="number", required=True)]
    return render_template("form.html", title="Catat pembayaran", fields=fields, data=data,
                           errors=errors, back=url_for("pembayaran_list"))


@app.post("/pembayaran/<int:bid>/hapus")
@role_required("admin")
def pembayaran_hapus(bid):
    db = get_db()
    db.execute("DELETE FROM pembayaran WHERE id=?", (bid,))
    audit("BAYAR_DELETE", str(bid))
    db.commit()
    flash("Catatan pembayaran dihapus.", "ok")
    return redirect(url_for("pembayaran_list"))


# ---------------------------------------------------------------- admin
@app.route("/admin")
@role_required("admin")
def admin():
    db = get_db()
    users = db.execute("SELECT username, role FROM users ORDER BY role, username").fetchall()
    logs = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50").fetchall()
    return render_template("admin.html", users=users, logs=logs)


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)  # hanya untuk pengembangan lokal
