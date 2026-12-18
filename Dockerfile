FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    BNK_DATA_DIR=/data

# tcpdump: scapy compiles BPF capture filters with it. libcap2-bin: setcap.
RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump libcap2-bin \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app ./app
COPY agent ./agent
COPY ml ./ml
COPY data ./data
COPY static ./static
COPY tests ./tests

# Train at build time, so the image always matches the code; then run the tests.
RUN python ml/train.py \
 && BNK_DATA_DIR=/tmp/test-data python -m pytest -q -p no:cacheprovider tests \
 && rm -rf /tmp/test-data

# Run as an unprivileged user that may only open raw sockets (for capture).
RUN useradd --system --uid 10001 bnk \
 && mkdir -p /data && chown -R bnk /data \
 && setcap cap_net_raw,cap_net_admin+eip "$(readlink -f "$(which python)")"
USER bnk

EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000", "--proxy-headers"]
