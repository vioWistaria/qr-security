# syntax=docker/dockerfile:1
# 基础镜像走 DaoCloud 国内加速（官方地址为 python:3.12-slim）
FROM docker.m.daocloud.io/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DEFAULT_TIMEOUT=100

# 先替换为阿里云 apt 源，再安装系统依赖
# （pyzbar 需要 libzbar0；OpenCV 已用 headless 版，不再需要 libgl1）
RUN sed -i 's@http://deb.debian.org@http://mirrors.cloud.tencent.com@g; s@http://security.debian.org@http://mirrors.cloud.tencent.com@g' \
        /etc/apt/sources.list.d/debian.sources 2>/dev/null; \
    sed -i 's@http://deb.debian.org@http://mirrors.cloud.tencent.com@g; s@http://security.debian.org@http://mirrors.cloud.tencent.com@g' \
        /etc/apt/sources.list 2>/dev/null; \
    apt-get update -o Acquire::http::Timeout=30 \
    && apt-get install -y --no-install-recommends \
        libzbar0 \
        libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/app

COPY requirements.txt .
# pip 走阿里云 PyPI 镜像
RUN pip install -i https://mirrors.cloud.tencent.com/pypi/simple/ --timeout 100 -r requirements.txt

COPY ZTapp.py ZeroT_QR_Detect.py modelhere.py ZTpage.html ./
COPY static/ ./static/
COPY models/ ./models/

RUN useradd --uid 10001 --create-home appuser \
    && chown -R appuser:appuser /srv/app
USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"]

# 单 worker + 4 线程：模型只加载一次，内存占用小，同时保持并发能力
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "1", "--threads", "4", "--timeout", "120", "ZTapp:app"]
