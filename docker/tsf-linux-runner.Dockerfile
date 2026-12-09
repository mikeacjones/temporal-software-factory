# Temporal Software Factory — OrbStack Linux Runner base image (ADR-0005)
# Build locally on Apple Silicon Mac Studio:
#   docker build -t tsf-linux-runner:spike -f docker/tsf-linux-runner.Dockerfile .
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        git \
        jq \
        openssh-client \
        sudo \
        tar \
        util-linux \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Rename Ubuntu 24.04's default UID 1000 `ubuntu` user to `runner` with NOPASSWD sudo (ADR-0005).
RUN usermod -l runner -d /home/runner -m ubuntu \
    && groupmod -n runner ubuntu \
    && echo "runner ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/runner \
    && chmod 0440 /etc/sudoers.d/runner \
    && mkdir -p /workspace /run/context \
    && chown -R runner:runner /workspace /run/context

USER runner
WORKDIR /home/runner
