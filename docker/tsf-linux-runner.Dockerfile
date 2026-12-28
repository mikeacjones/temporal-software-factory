# Temporal Software Factory — OrbStack Linux Runner base image (ADR-0005)
# Build locally on Apple Silicon Mac Studio:
#   docker build -t tsf-linux-runner:spike -f docker/tsf-linux-runner.Dockerfile .
FROM ubuntu:24.04

ARG ARCH=aarch64
ARG ZIG_VERSION=0.17.1
ARG BLOOD_VERSION=0.0.25
ARG RUST_CHANNEL=1.95
ARG CODEX_VERSION=0.178.0

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        build-essential \
        ca-certificates \
        clang \
        cmake \
        curl \
        file \
        git \
        iproute2 \
        iputils-ping \
        jq \
        musl-tools \
        netcat-openbsd \
        openssh-client \
        perl \
        pkg-config \
        python3 \
        sudo \
        tar \
        unzip \
        util-linux \
        xz-utils \
        zstd \
    && rm -rf /var/lib/apt/lists/*

# Install pinned Zig toolchain globally in /opt + /usr/local/bin/zig,
# and pinned statically-linked Codex CLI into /opt/codex + /usr/local/bin/codex (never colliding with /home/runner/.codex, #93).
RUN curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-${ARCH}-linux-${ZIG_VERSION}.tar.xz" \
        | tar -xJ -C /opt \
    && ln -s "/opt/zig-${ARCH}-linux-${ZIG_VERSION}/zig" /usr/local/bin/zig \
    && curl -fsSL https://chatgpt.com/codex/install.sh \
        | CODEX_NON_INTERACTIVE=true CODEX_RELEASE="${CODEX_VERSION}" CODEX_HOME=/opt/codex CODEX_INSTALL_DIR=/usr/local/bin sh \
    && chmod -R a+rX /opt/codex \
    && zig version \
    && codex --version

# Install pinned Blood toolchain globally in /opt/blood/v${BLOOD_VERSION} + /usr/local/bin/blood
# (keeping `blood` and `std-store/` co-located in the same directory).
RUN case "${ARCH}" in \
      aarch64) BLOOD_HOST="linux-arm64" ;; \
      x86_64)  BLOOD_HOST="linux-x86_64" ;; \
      *) echo "unsupported ARCH=${ARCH}" >&2; exit 1 ;; \
    esac \
    && tmp="$(mktemp -d)" \
    && curl -fsSL "https://github.com/anomalyco/blood/releases/download/v${BLOOD_VERSION}/blood-${BLOOD_VERSION}-${BLOOD_HOST}.tar.gz" -o "${tmp}/blood.tar.gz" \
    && curl -fsSL "https://github.com/anomalyco/blood/releases/download/v${BLOOD_VERSION}/SHA256SUMS.txt" -o "${tmp}/SHA256SUMS.txt" \
    && (cd "${tmp}" && grep "  blood-${BLOOD_VERSION}-${BLOOD_HOST}.tar.gz\$" SHA256SUMS.txt | sed "s/blood-${BLOOD_VERSION}-${BLOOD_HOST}.tar.gz/blood.tar.gz/" | sha256sum -c -) \
    && mkdir -p "/opt/blood/v${BLOOD_VERSION}" \
    && tar -xzf "${tmp}/blood.tar.gz" -C "/opt/blood/v${BLOOD_VERSION}" \
    && ln -sfn "/opt/blood/v${BLOOD_VERSION}/blood" /usr/local/bin/blood \
    && chmod -R a+rX /opt/blood \
    && rm -rf "${tmp}" \
    && blood --version

# Rename Ubuntu 24.04's default UID 1000 `ubuntu` user to `runner` with NOPASSWD sudo (ADR-0005),
# and pre-create workspace, context, and named cache volume mountpoints owned by `runner:runner`
# so Docker initializes fresh `tsf-cache-*` volumes with UID 1000 write permissions.
RUN usermod -l runner -d /home/runner -m ubuntu \
    && groupmod -n runner ubuntu \
    && echo "runner ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/runner \
    && chmod 0440 /etc/sudoers.d/runner \
    && mkdir -p \
        /workspace \
        /run/context \
        /home/runner/.cargo/registry \
        /home/runner/.cargo/git \
        /home/runner/.cache/sccache \
        /home/runner/.cache/zig \
        /home/runner/.cache/blood/v1/pkgs \
        /home/runner/.blood \
        /home/runner/.cache/uv \
        /home/runner/go/pkg/mod \
        /home/runner/.local/share/pnpm/store \
        /home/runner/.npm \
        /home/runner/.bundle/cache \
    && chown -R runner:runner /workspace /run/context /home/runner

USER runner
WORKDIR /home/runner

ENV PATH=/home/runner/.local/bin:/home/runner/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Install Rust toolchain (with musl target for sdk-core cross-checks) and subscription CLIs (`claude` + `agy`).
RUN curl -fsSL https://sh.rustup.rs \
        | sh -s -- -y --profile minimal --default-toolchain "${RUST_CHANNEL}" -t "${ARCH}-unknown-linux-musl" \
    && mkdir -p /home/runner/.cargo/registry /home/runner/.cargo/git \
    && curl -fsSL https://claude.ai/install.sh | bash \
    && curl -fsSL https://antigravity.google/cli/install.sh | bash \
    && zig version \
    && blood --version \
    && rustc --version \
    && cargo --version \
    && claude --version \
    && agy --version \
    && codex --version \
    && rm -rf /home/runner/.codex
