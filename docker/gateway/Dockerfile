# The gateway's container image, ghcr.io/huangyingting/wafi, built by
# .github/workflows/release.yml from the release packages
# (scripts/release/image.sh): nothing is compiled here, the static binaries
# of each architecture go on distroless (CA certificates, time zones, the
# nonroot user; no shell). Configuration is mounted at /etc/wafi; state and
# logs go to /var/lib/wafi and /var/log/wafi.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown
COPY ${TARGETARCH}/bin/wafi-gateway ${TARGETARCH}/bin/wafi-edge /usr/local/bin/
COPY ${TARGETARCH}/coreruleset /usr/share/wafi/coreruleset
COPY ${TARGETARCH}/gateway.example.toml ${TARGETARCH}/security.example.toml ${TARGETARCH}/LICENSE ${TARGETARCH}/NOTICE ${TARGETARCH}/THIRD-PARTY-LICENSES /usr/share/doc/wafi/
# Owned by nonroot, so that a named volume mounted there is writable.
COPY --chown=65532:65532 empty /var/lib/wafi
COPY --chown=65532:65532 empty /var/log/wafi
LABEL org.opencontainers.image.title="WaFi Gateway" \
      org.opencontainers.image.source="https://github.com/huangyingting/wafi" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
USER nonroot
ENTRYPOINT ["/usr/local/bin/wafi-gateway"]
CMD ["serve", "--config", "/etc/wafi/gateway.toml"]
