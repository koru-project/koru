# koru container images, two variants from one file:
#
#   docker build --target full -t koru:0.1.0 .        proxy + admin API and web interface
#   docker build --target lite -t koru:0.1.0-lite .   proxy only
#
# Both run as an unprivileged user on a distroless base (no shell, no
# package manager). Inside the container koru listens on unprivileged ports;
# publish them as 80/443 on the host. Configuration is read from
# /etc/koru/koru.toml, state (admin database, ACME certificates) lives in
# /var/lib/koru.

ARG RUST_IMAGE=rust:1.99-slim-trixie
ARG NODE_IMAGE=node:22-trixie-slim
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot

# ---------------------------------------------------------------- web interface
FROM ${NODE_IMAGE} AS ui
WORKDIR /src/ui
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
COPY ui/package.json ui/pnpm-lock.yaml ./
RUN corepack enable && pnpm install --frozen-lockfile
COPY ui/ ./
RUN pnpm test && pnpm build

# ---------------------------------------------------------------- Rust sources
FROM ${RUST_IMAGE} AS source
# zlib-ng (through Pingora) builds with cmake and a C++ compiler.
RUN apt-get update && apt-get install -y --no-install-recommends cmake g++ make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY crates crates
# Writable state directory, owned by the runtime user (65532 in distroless).
RUN mkdir -p /out/var/lib/koru /out/etc/koru && chown -R 65532:65532 /out/var/lib/koru

FROM source AS build-full
COPY --from=ui /src/ui/dist ui/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target,id=koru-target-full \
    cargo build --release --locked -p koru-cli && cp target/release/koru /out/koru

FROM source AS build-lite
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target,id=koru-target-lite \
    cargo build --release --locked -p koru-cli --no-default-features && cp target/release/koru /out/koru

# ---------------------------------------------------------------- runtime images
FROM ${RUNTIME_IMAGE} AS lite
COPY --from=build-lite /out/koru /usr/local/bin/koru
COPY --from=build-lite /out/var/lib/koru /var/lib/koru
COPY koru.example.toml /usr/share/koru/koru.example.toml
COPY LICENSE NOTICE TRADEMARK.md /usr/share/doc/koru/
USER 65532:65532
EXPOSE 8080 8443
ENTRYPOINT ["/usr/local/bin/koru"]
CMD ["run", "-c", "/etc/koru/koru.toml"]

FROM ${RUNTIME_IMAGE} AS full
COPY --from=build-full /out/koru /usr/local/bin/koru
COPY --from=build-full /out/var/lib/koru /var/lib/koru
COPY koru.example.toml /usr/share/koru/koru.example.toml
COPY LICENSE NOTICE TRADEMARK.md /usr/share/doc/koru/
USER 65532:65532
EXPOSE 8080 8443 9443
ENTRYPOINT ["/usr/local/bin/koru"]
CMD ["run", "-c", "/etc/koru/koru.toml"]
