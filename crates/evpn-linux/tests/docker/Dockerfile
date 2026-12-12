# Privileged-test harness for the Gate 8b BUM-suppression spike +
# Linux netlink round-trip. Provides a kernel-aware Linux userland
# (iproute2, iputils-ping with broadcast) plus the Rust toolchain so
# the gated `EVPN_LINUX_NETNS=1` tests can run inside a single
# `docker run --cap-add=NET_ADMIN ... cargo test` invocation.
#
# Build:
#   docker build -f crates/evpn-linux/tests/docker/Dockerfile \
#     -t rustbgpd-netns-tests .
#
# Run (preferred — uses the helper at the same path):
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh
#
# Run (manual):
#   docker run --rm \
#     --cap-add=NET_ADMIN \
#     --cap-add=SYS_ADMIN \
#     --security-opt apparmor=unconfined \
#     -e EVPN_LINUX_NETNS=1 \
#     -v "$(pwd)":/work -w /work \
#     -v cargo-cache:/usr/local/cargo/registry \
#     -v target-cache:/work/target \
#     rustbgpd-netns-tests \
#     cargo test -p rustbgpd-evpn-linux --test netns_bum_filter \
#       -- --test-threads=1 --nocapture
#
# Why both NET_ADMIN and SYS_ADMIN: `ip netns add` needs SYS_ADMIN
# (it calls unshare(CLONE_NEWNET)); `bridge link set` needs NET_ADMIN.
# `--cap-add` keeps the surface tighter than `--privileged`.

# Trixie (Debian 13) rather than bookworm: it ships iproute2 >= 6.3, which
# the ADR-0094 EVPN split-horizon tests need for the tc-flower `l2_miss` key
# (bookworm's iproute2 6.1 rejects it). Same pinned Rust 1.95 toolchain, so the
# only userland change is the newer iproute2 — exactly what the netns/tc tests
# require, with no cross-release apt-pinning.
FROM rust:1.95-trixie@sha256:f49565f188ee00bc2a18dd418183f2c5f23ef7d6e691890517ed341a598f67c3

# Toolchain bits that the privileged tests shell out to:
#   - iproute2 (>= 6.3): `ip netns`, `ip link`, `bridge link`, `bridge fdb`,
#     and `tc filter ... flower l2_miss` (ADR-0094)
#   - iputils-ping: broadcast pings (`ping -b`)
#   - procps: `sysctl` (used by the spike to enable broadcast pings)
RUN timeout -k 10 300 apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 update && timeout -k 10 300 apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 install -y --no-install-recommends \
        iproute2 \
        iputils-ping \
        procps \
    && rm -rf /var/lib/apt/lists/*

# Same protobuf-compiler the workspace's main Dockerfile installs, so
# tonic-build doesn't try to fetch one at test-compile time.
RUN timeout -k 10 300 apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 update && timeout -k 10 300 apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 install -y --no-install-recommends \
        protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work

# No COPY — the runner bind-mounts the repo at /work so test runs
# don't need a rebuild on every code change. Cargo's incremental
# compile + the volume-mounted target/ + registry caches give a
# warm-start of seconds instead of minutes.

CMD ["bash"]
