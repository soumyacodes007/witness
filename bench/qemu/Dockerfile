# QEMU for the rv32 bench (no host packages needed).
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends qemu-system-misc && rm -rf /var/lib/apt/lists/*
