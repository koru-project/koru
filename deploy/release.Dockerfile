# The published images, made from the binaries scripts/release-build.sh
# left in dist/ (no compiling here, so every platform builds in seconds):
#
#   docker buildx build -f deploy/release.Dockerfile --target full \
#     --platform linux/amd64,linux/arm64 .
#
# The same layout as the Dockerfile at the top of the repository, which
# builds from source: distroless, unprivileged, /etc/koru/koru.toml and
# /var/lib/koru.

ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot

# The writable state directory, owned by the runtime user (65532).
FROM --platform=$BUILDPLATFORM debian:trixie-slim AS dirs
RUN mkdir -p /out/var/lib/koru && chown -R 65532:65532 /out/var/lib/koru

FROM ${RUNTIME_IMAGE} AS base
COPY --from=dirs /out/var/lib/koru /var/lib/koru
COPY koru.example.toml /usr/share/koru/koru.example.toml
COPY LICENSE NOTICE TRADEMARK.md /usr/share/doc/koru/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/koru"]
CMD ["run", "-c", "/etc/koru/koru.toml"]

FROM base AS lite
ARG TARGETARCH
COPY --chmod=755 dist/${TARGETARCH}/lite/koru /usr/local/bin/koru
EXPOSE 8080 8443

FROM base AS full
ARG TARGETARCH
COPY --chmod=755 dist/${TARGETARCH}/full/koru /usr/local/bin/koru
EXPOSE 8080 8443 9443
