# Image dasar relatif minimal (slim) dengan versi Python yang dipin
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DB_PATH=/data/kos.db

WORKDIR /app

# Install dependency lebih dulu agar layer ter-cache
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Buat user non-root dan folder data untuk database SQLite
RUN groupadd --system app \
 && useradd --system --gid app --home-dir /app --shell /usr/sbin/nologin app \
 && mkdir /data && chown app:app /data

# Salin hanya file aplikasi (secret TIDAK ikut ke image: lihat .dockerignore)
COPY --chown=app:app app.py .
COPY --chown=app:app templates ./templates
COPY --chown=app:app static ./static

USER app
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:5000/login')" || exit 1

# --preload: database di-inisialisasi sekali sebelum worker dibuat
CMD ["gunicorn", "--preload", "-w", "2", "-b", "0.0.0.0:5000", "app:app"]
