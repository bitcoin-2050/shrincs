# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# What ../reproduce.sh runs in: a Debian fixed by its digest, with the packages it had on one day, so that
# everyone gets the same compilers. It has a compiler for the other kind of processor too, and QEMU, which
# imitates it. Once the image is built, nothing more is downloaded.

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

# The archive of Debian, as it was on that day.
ARG DEBIAN_DAY=20261220T000000Z
RUN for suite in "debian trixie" "debian trixie-updates" "debian-security trixie-security"; do \
        echo "deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg]" \
            "http://snapshot.debian.org/archive/${suite% *}/$DEBIAN_DAY ${suite#* } main"; \
    done > /etc/apt/sources.list \
    && rm /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install --yes --no-install-recommends \
        ca-certificates clang clang-format cmake curl g++ gcc gcc-12 libclang-rt-19-dev llvm make musl-tools pkg-config \
        python3 qemu-user \
    && case $(uname -m) in \
        aarch64) other="gcc-x86-64-linux-gnu libc6-dev-amd64-cross" ;; \
        x86_64) other="gcc-aarch64-linux-gnu libc6-dev-arm64-cross" ;; \
    esac \
    && apt-get install --yes --no-install-recommends $other \
    && rm -rf /var/lib/apt/lists/*

COPY reproduce/fetch.sh /fetch.sh
RUN /fetch.sh /reference

COPY . /library
WORKDIR /library
RUN mkdir /results /work
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python3", "reproduce/checks.py", "--results", "/results", "--work", "/work", "--reference", "/reference", \
    "--known-compilers"]
