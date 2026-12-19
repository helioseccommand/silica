# rust:1.96.0-slim-bookworm pinned by immutable digest (matches infra/microvm-launcher/Dockerfile).
FROM rust:1.96.0-slim-bookworm@sha256:4732ca96fd086cb9be682050c3f0176288eebaac2b80aa2bcefccfaf198e1950 AS builder
ARG TARGETARCH
WORKDIR /work
COPY silica ./silica
WORKDIR /work/silica
ENV CARGO_TARGET_DIR=/work/target
RUN case "${TARGETARCH:-amd64}" in \
        amd64) target="x86_64-unknown-linux-musl" ;; \
        arm64) target="aarch64-unknown-linux-musl" ;; \
        *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && rustup target add "${target}" \
    && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --target "${target}" \
    && cp "/work/target/${target}/release/silica" /work/silica-bin

FROM scratch
LABEL org.opencontainers.image.title="silica" \
      org.opencontainers.image.description="Fail-closed Docker socket wall and microVM launcher broker for Heliosphere." \
      org.opencontainers.image.vendor="Heliosphere Security"
COPY --from=builder /work/silica-bin /silica
COPY silica/LICENSE silica/THIRD_PARTY_NOTICES.md /licenses/
USER 65532:65532
EXPOSE 8770
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=15s \
    CMD ["/silica", "healthcheck"]
ENTRYPOINT ["/silica"]
