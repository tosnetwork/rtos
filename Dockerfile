# syntax=docker/dockerfile:1
FROM rust:slim AS builder

RUN apt-get update && apt-get install -y \
    pkg-config \
    make \
    clang \
    libssl-dev \
    libzstd-dev \
    libgoogle-perftools-dev \
    python3

COPY . /rtos
WORKDIR /rtos

ARG GIT_BRANCH
ARG GIT_COMMIT
ARG GIT_COMMIT_DATE
ARG RUSTFLAGS=""

ENV GIT_BRANCH=${GIT_BRANCH}
ENV GIT_COMMIT=${GIT_COMMIT}
ENV GIT_COMMIT_DATE=${GIT_COMMIT_DATE}
ENV RUSTFLAGS=${RUSTFLAGS}

RUN cargo build --release --locked --bin rtos --bin console --bin secrets-vault-cli

# License texts and notices of this repository and of every crate compiled
# into the binaries, with the dependency inventory. The check refuses a build
# whose Cargo.lock or crate sources differ from DEPENDENCY_INVENTORY.json.
RUN python3 ci/release_inventory.py --stage /rtos-doc --image rtos

FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3t64 \
    libzstd1 \
    libgoogle-perftools4t64 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /rtos/target/release/rtos /usr/local/bin/
COPY --from=builder /rtos/target/release/console /usr/local/bin/
COPY --from=builder /rtos/target/release/secrets-vault-cli /usr/local/bin/
COPY --from=builder /rtos-doc /usr/share/doc/rtos

# The shared libraries the binaries load come from the base image packages;
# record them and require each package's copyright file.
RUN --mount=type=bind,source=ci/runtime_package_notices.sh,target=/run/runtime_package_notices.sh \
    sh /run/runtime_package_notices.sh /usr/share/doc/rtos \
    /usr/local/bin/rtos /usr/local/bin/console /usr/local/bin/secrets-vault-cli

WORKDIR /rtos
