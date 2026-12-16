# Base image for the fast tier. Network is disabled at run time (see DockerExecutor).
# Build:  docker build -t ctfagent-base:latest docker/
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential gdb binutils file xxd bsdextrautils \
      python3 python3-pip python3-venv \
      libimage-exiftool-perl steghide binwalk openssl netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*
RUN pip3 install --break-system-packages --no-cache-dir pycryptodome sympy gmpy2 pwntools
WORKDIR /work
