# Multi-stage hardened container build for TAUHAULITY (with native Rust silicon shield).
# All base images are pinned by immutable multi-arch SHA-256 digests.

FROM rust:slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS rust-builder

WORKDIR /src/rust_silicon_shield
COPY rust_silicon_shield/Cargo.toml rust_silicon_shield/Cargo.lock ./
COPY rust_silicon_shield/src ./src
RUN cargo build --release --locked

FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7 AS wheel-builder

WORKDIR /src
COPY pyproject.toml README.md ./
COPY rust_silicon_shield/Cargo.toml ./rust_silicon_shield/Cargo.toml
COPY tauhaulity ./tauhaulity
COPY scripts ./scripts
COPY --from=rust-builder /src/rust_silicon_shield/target/release/libtauhaulity_silicon_shield.so /build/libtauhaulity_silicon_shield.so

RUN set -eu; \
    PLATFORM_TAG="$(python -c "import os, platform, re; label, ver = os.confstr('CS_GNU_LIBC_VERSION').split(); assert label == 'glibc' and re.fullmatch(r'[0-9]+\.[0-9]+', ver); print('manylinux_' + ver.replace('.', '_') + '_' + platform.machine())")"; \
    python scripts/build_release.py \
      --output /build/dist \
      --native-lib /build/libtauhaulity_silicon_shield.so \
      --platform-tag "${PLATFORM_TAG}" \
      --skip-zipapp

FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7

LABEL org.opencontainers.image.title="TAUHAULITY" \
      org.opencontainers.image.description="Zero-dependency 12-pillar project security shield with native Rust silicon core" \
      org.opencontainers.image.source="https://github.com/xTanTHaix/TAUHAULITY" \
      org.opencontainers.image.url="https://github.com/xTanTHaix/TAUHAULITY" \
      org.opencontainers.image.documentation="https://github.com/xTanTHaix/TAUHAULITY#readme" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY --from=wheel-builder /build/dist /tmp/dist
RUN set -eu; \
    groupadd --gid 10001 tauhaulity; \
    useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin tauhaulity; \
    python -m pip install --no-cache-dir --no-deps --no-index /tmp/dist/tauhaulity-*.whl; \
    rm -rf /tmp/dist; \
    mkdir -p /work; \
    chown 10001:10001 /work

WORKDIR /work
USER 10001:10001

HEALTHCHECK --interval=60s --timeout=10s --start-period=5s --retries=3 \
  CMD ["python", "-m", "tauhaulity", "--version"]

ENTRYPOINT ["tauhaulity"]
CMD ["--help"]
