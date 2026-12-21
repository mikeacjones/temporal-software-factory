# Temporal Software Factory — OrbStack Linux Web Runner image (`studio-linux-web`, Spec §3.1, ADR-0021)
# Capabilities: ["linux", "arm64", "rust", "zig", "python3", "node22", "playwright-chromium"]
# Build locally on Apple Silicon Mac Studio:
#   docker buildx build --load -t tsf-linux-web-runner:local -f docker/tsf-linux-web-runner.Dockerfile .
FROM ubuntu:24.04

ARG ARCH=aarch64
ARG ZIG_VERSION=0.17.1
ARG RUST_CHANNEL=1.95
ARG CODEX_VERSION=0.178.0
ARG NODE_VERSION=22.24.0
ARG NODE_ARCH=arm64
ARG NODE_SHA256=2c80687029b236cb3db838be270e061391b6cee0bf32ac9aa303a3f15c405152
ARG PLAYWRIGHT_VERSION=1.66.0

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
    && rustc --version \
    && cargo --version \
    && claude --version \
    && agy --version \
    && codex --version \
    && rm -rf /home/runner/.codex

# Add Node.js 22 (pinned), npm, and Playwright Chromium + OS shared libs in world-readable
# /opt/ms-playwright so the non-root `runner` user can run headless Chromium offline.
USER root

ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    NODE_PATH=/usr/local/lib/node_modules

RUN curl -fsSLO "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" \
    && echo "${NODE_SHA256}  node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" | sha256sum -c - \
    && tar -xJf "node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" -C /usr/local --strip-components=1 --no-same-owner \
    && rm -f "node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" \
    && mkdir -p /opt/ms-playwright \
    && npm install -g "playwright@${PLAYWRIGHT_VERSION}" \
    && playwright install --with-deps chromium \
    && chmod -R a+rX /opt/ms-playwright /usr/local/lib/node_modules \
    && rm -rf /root/.npm /root/.cache /tmp/* /var/lib/apt/lists/*

USER runner
WORKDIR /home/runner

# Include rustfmt + clippy for Rust web/API CI check groups (`cargo fmt`, `cargo clippy`).
RUN rustup component add rustfmt clippy \
    && node --version \
    && npm --version \
    && playwright --version \
    && cargo fmt --version \
    && cargo clippy --version \
    && python3 --version
