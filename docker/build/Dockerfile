# The image the machines run their jobs in (docs/development/machines.md,
# "The job image"): Ubuntu 24.04 with every tool of
# scripts/dev/install-tools.sh, the same list GitHub CI installs, for
# linux/amd64 and linux/arm64. No test data and no model: a job fetches
# those (scripts/test/testdata/fetch.sh) into storage the machine keeps.
# Built, smoke-tested and pinned by .github/workflows/images.yml; built by
# hand from the repository's root with
#
#   docker build -f docker/build/Dockerfile -t wafi-build .
#
# The stages run side by side; the last copies their results, so no
# download, Cargo registry or apt list stays in the image. The base is
# pinned by digest; Dependabot (.github/dependabot.yml, docker) proposes the
# new digest when ubuntu:24.04 moves.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS base
COPY scripts/dev/install-tools.sh /usr/local/bin/install-tools.sh
# Azure's Ubuntu mirror (amd64; GitHub's runners and the machines are in
# Azure): archive.ubuntu.com is often several times slower from there.
RUN sed -i 's|http://archive.ubuntu.com/|http://azure.archive.ubuntu.com/|; s|http://security.ubuntu.com/|http://azure.archive.ubuntu.com/|' \
    /etc/apt/sources.list.d/ubuntu.sources
RUN install-tools.sh base build clang valgrind redis pcre2 fuzzy modsec \
  && rm -rf /var/lib/apt/lists/* /var/cache/apt/*

# Rust stable and nightly with the cargo tools, in /opt/rust (read-only to
# the jobs: each user's Cargo registry is in its own ~/.cargo).
FROM base AS rust
ENV RUSTUP_HOME=/opt/rust/rustup CARGO_HOME=/opt/rust/cargo
RUN install-tools.sh rust nightly nextest fuzz deny llvm-cov \
  && rm -rf /opt/rust/cargo/registry /opt/rust/cargo/git /opt/rust/rustup/downloads /opt/rust/rustup/tmp

# Node.js, Go, the Docker CLI and the evaluation's tools (built with Go).
FROM base AS other
RUN install-tools.sh node go docker eval

FROM base
# Chrome (x86-64; its libraries come from apt, so it is installed here).
RUN install-tools.sh chrome && rm -rf /var/lib/apt/lists/* /var/cache/apt/*
COPY --from=other /opt/node /opt/node
COPY --from=other /usr/local/go /usr/local/go
COPY --from=other /opt/wafi-eval-tools /opt/wafi-eval-tools
COPY --from=other /usr/local/bin/ /usr/local/bin/
COPY --from=rust /opt/rust /opt/rust
ENV RUSTUP_HOME=/opt/rust/rustup \
    PATH=/opt/rust/cargo/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# The job user, as on the machines (uid 1500, passwordless sudo: the gate's
# XDP and Redis steps need it), and the jobs' fixed paths.
RUN useradd -m -s /bin/bash -u 1500 wafi \
  && echo 'wafi ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/90-wafi && chmod 0440 /etc/sudoers.d/90-wafi \
  && install -d -o wafi -g wafi /work /work/src /work/target
USER wafi
WORKDIR /work/src
