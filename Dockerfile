# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# pyzbar 需要 libzbar0，opencv 需要 libgl1 / libglib2.0-0
RUN apt-get update && apt-get install -y --no-install-recommends \
        libzbar0 \
        libgl1 \
        libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY ZTapp.py ZeroT_QR_Detect.py modelhere.py ZTpage.html ./
COPY static/ ./static/
COPY models/ ./models/

RUN useradd --uid 10001 --create-home appuser \
    && chown -R appuser:appuser /srv/app
USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"]

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--timeout", "120", "ZTapp:app"]
