# The image the release binaries are built in: scripts/release/package-gateway.sh
# runs its build in a container of this FROM line's image (nothing else
# here is used). Pinned by digest so that a release build does not change
# under it; Dependabot (.github/dependabot.yml, docker) proposes the new
# digest when the rust:1-alpine tag moves.
FROM rust:1-alpine@sha256:8d4d01b8a90fa378730b35ca7a07c6dae02c95a3b4ca5e4905807206f26ae997
