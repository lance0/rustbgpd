# Deploying rustbgpd

> **Document class: CURRENT.**

Install, operate, and upgrade rustbgpd.

[Check a config](#config-validation-workflow), [reload a running daemon](#operational-checks),
[undo a config change](../reference/operations.md#the-transactional-quartet-check-compare-commit-confirmed-rollback),
or [upgrade and roll back a package](#package-upgrade-and-rollback).

For deeper references:

- [`CONFIGURATION.md`](../reference/configuration.md) — every config field, with examples.
- [`reload-matrix.md`](../reference/reload-matrix.md) — which fields hot-apply vs. need a restart.
- [`OPERATIONS.md`](../reference/operations.md) — debugging, log filtering, failure modes.
- [`SECURITY.md`](../reference/security.md) — firewalling, gRPC mTLS, authorization tiers.

## Status & expectations

rustbgpd is **public alpha overall**. The exception is the narrow,
machine-pinned [v1 route-server / route-reflector / controller contract](../reference/v1-stable-contract.md),
which covers only its listed config fields, native gRPC signatures, CLI/JSON
contracts, and control-plane roles. Unlisted TOML and API surfaces can still
change between minor versions. See [`CHANGELOG.md`](../../CHANGELOG.md) for
migration notes and run `rustbgpd --check <new config>` against the new binary
before swapping it in. FlowSpec controllers should also follow the
[controller upgrade and rollback procedure](../reference/v1-stable-contract.md#controller-upgrade-and-rollback)
to verify server outcomes and view acknowledgements, then reconcile desired
rules after restart.

The supported daemon targets are Linux x86_64 and aarch64. Published glibc
binaries use a glibc 2.31 baseline, and static musl tarballs are published for
both architectures. See the canonical
[platform support contract](../../SUPPORT.md#platform-support) for CI and
non-Linux boundaries.

Suitable for: lab pilots, data-center fabric pilots, IX route-server
pilots, automation-heavy control-plane work where the API surface
evolution is acceptable. Not yet suitable for fully unattended
production deployments where the operator can't react to a CHANGELOG
note.

## Install

### Verified installer

The installer ships as the `install.sh` release asset from v0.70.0 onward
(earlier releases do not include it) and is also available in a source
checkout as [`packaging/install.sh`](../../packaging/install.sh). It resolves
`latest` once, then downloads
the selected artifact and its matching per-architecture checksum manifest from
that same tag. It refuses unknown architectures, non-glibc hosts, glibc below
2.31, missing checksum rows, duplicate checksum rows, and checksum mismatches
before installing.

On Debian/Ubuntu it installs the verified native `.deb`; on RHEL, Rocky, and
AlmaLinux 9+ it installs the verified native `.rpm`. The package keeps the
existing non-replacing configuration behavior. The installer never enables or
starts a service; edit the configuration and choose that step yourself.

For a reproducible install from this checkout, inspect and run the installer
with an explicit release tag (`vMAJOR.MINOR.PATCH`):

```sh
less packaging/install.sh
sh packaging/install.sh --tag v0.90.4
```

Without a source checkout, fetch the published asset:

```sh
curl -fsSL https://github.com/lance0/rustbgpd/releases/latest/download/install.sh | sh
```

Other GNU/Linux distributions must use an explicit prefix or download-only
mode. `--prefix` extracts the verified tarball's existing layout directly into
an empty directory; it does not create users, write configuration, or install
systemd units. `--download-only` writes the verified selected artifact and its
manifest without installing either.

```sh
sh packaging/install.sh --tag v0.90.4 --prefix /opt/rustbgpd-0.90.4
/opt/rustbgpd-0.90.4/rbgp doctor

sh packaging/install.sh --tag v0.90.4 --download-only ./rustbgpd-v0.90.4
```

#### Release candidates

A release candidate has a tag such as `vX.Y.Z-rc.N` and is meant for testing.
Nothing selects one by itself: `releases/latest`, the `:latest` and `:X.Y`
images, and the installer without `--tag` stay on stable releases. Name the
candidate explicitly. Use its own installer because versions before 0.90.4
refuse candidate tags:

```sh
TAG=vX.Y.Z-rc.N
curl -fsSLO "https://github.com/lance0/rustbgpd/releases/download/${TAG}/install.sh"
sh install.sh --tag "$TAG"

docker pull "ghcr.io/lance0/rustbgpd:${TAG#v}"
```

The `.deb` and `.rpm` packages carry the version as `X.Y.Z~rc.N`, so a later
`X.Y.Z` package installs as a normal upgrade. The filenames, `rustbgpd --version`
and `rbgp health` use `X.Y.Z-rc.N` instead.

### Pre-built binary tarball

Tagged releases publish four version-less tarballs under
[GitHub Releases](https://github.com/lance0/rustbgpd/releases):
`rustbgpd-linux-amd64.tar.gz` and `rustbgpd-linux-arm64.tar.gz` (glibc 2.31
baseline), plus `rustbgpd-linux-amd64-musl.tar.gz` and
`rustbgpd-linux-arm64-musl.tar.gz` (static-PIE musl builds with no shared
library dependencies). Each
ships `rustbgpd` (the daemon), `rbgp` (the CLI),
`rs-config-render` (the route-server config renderer), and
`birdwatcher-adapter` (the Alice-LG shim), plus man pages
and shell completions under `share/`:

```
rustbgpd, rbgp, rs-config-render        binaries
birdwatcher-adapter                     Alice-LG birdwatcher shim
LICENSE-MIT, LICENSE-APACHE, LICENSES.md licenses
rustbgpd.schema.json                    config JSON Schema
share/man/man1/rbgp.1                   CLI man page
share/man/man8/rustbgpd.8               daemon man page
share/completions/rbgp.{bash,zsh,fish}  shell completions
share/ribsnap/*.py                      BIRD, FRR and GoBGP snapshot adapters
share/proto/rustbgpd.proto              gRPC protocol schema for grpcurl examples
share/examples/route-server/config.toml route-server starter config
share/examples/route-server/hygiene.rpol route-server import hygiene policy
share/examples/route-reflector/config.toml route-reflector starter config
share/systemd/rustbgpd.service          hardened systemd unit
share/systemd/rustbgpd@.service         opt-in per-handle systemd unit
share/systemd/rustbgpd-dataplane.conf   opt-in CAP_NET_ADMIN drop-in
share/systemd/rustbgpd-unnumbered.conf  opt-in CAP_NET_RAW drop-in
share/systemd/rustbgpd-container.service host-network container unit
share/openrc/rustbgpd                   OpenRC service script
share/monitoring/rustbgpd-overview.json Grafana overview dashboard
share/monitoring/rustbgpd-evpn.json     Alpha EVPN Grafana dashboard
share/monitoring/rustbgpd-alerts.yml    Prometheus alert rules
share/monitoring/rustbgpd-alerts_test.yml promtool rule tests
```

The Debian 11 release build sets the supported glibc baseline at 2.31.
For the tarball, use a distribution that meets this minimum
(Debian 11+, Ubuntu 22.04+, RHEL/Rocky/Alma 9+).
The `.deb` and `.rpm` declare this minimum so package managers can flag
older systems before you try to start the daemon.

The filename is the same on every release; `releases/latest/download/`
always resolves to the current tag, so this snippet never needs a
version bump.

<!-- release-install-contract:tarball:start -->
```sh
# Pick the right arch (add -musl for Alpine or static binaries).
SUFFIX=linux-amd64    # or linux-arm64, linux-amd64-musl, linux-arm64-musl
TARBALL=rustbgpd-${SUFFIX}.tar.gz

curl -fL -o "$TARBALL" \
  "https://github.com/lance0/rustbgpd/releases/latest/download/${TARBALL}"
curl -fLO \
  "https://github.com/lance0/rustbgpd/releases/latest/download/checksums-${SUFFIX}.txt"
awk -v file="$TARBALL" '$2 == file || $2 == "./" file { print }' \
  "checksums-${SUFFIX}.txt" | sha256sum -c -
tar -xzf "$TARBALL"
sudo install -m 0755 rustbgpd rbgp rs-config-render birdwatcher-adapter /usr/local/bin/
sudo install -D -m 0644 share/man/man1/rbgp.1 /usr/local/share/man/man1/rbgp.1
sudo install -D -m 0644 share/man/man8/rustbgpd.8 /usr/local/share/man/man8/rustbgpd.8
sudo install -D -m 0644 share/completions/rbgp.bash \
  /usr/share/bash-completion/completions/rbgp

sudo useradd --system --home-dir /var/lib/rustbgpd \
  --shell /usr/sbin/nologin rustbgpd 2>/dev/null || true
sudo install -m 0644 share/systemd/rustbgpd.service \
  share/systemd/rustbgpd@.service /etc/systemd/system/
sudo install -d -o rustbgpd -g rustbgpd -m 0755 /etc/rustbgpd
rustbgpd --init-config edge | \
  sudo tee /etc/rustbgpd/config.toml >/dev/null
sudo chmod 0640 /etc/rustbgpd/config.toml
sudo chgrp rustbgpd /etc/rustbgpd/config.toml

# Kernel-dataplane hosts only; control-plane-only hosts omit this drop-in.
sudo install -d /etc/systemd/system/rustbgpd.service.d
sudo install -m 0644 share/systemd/rustbgpd-dataplane.conf \
  /etc/systemd/system/rustbgpd.service.d/rustbgpd-dataplane.conf
```
<!-- release-install-contract:tarball:end -->

The man pages and completions are also generated on demand by the
binaries themselves (`rbgp man`, `rustbgpd --man`,
`rbgp completions bash|zsh|fish`), so an installed binary can always
regenerate them. All three shells complete flags at every command level,
including three-level commands such as `rbgp policy chain set-import` and
`rbgp rib vpn received`. All three shells offer `--json-lines`,
`--pager`, and `--json-version` only on command paths where those flags apply.

To pin to a specific tag for reproducibility, swap `latest` for the
version, e.g. `releases/download/v0.90.4/${TARBALL}`. SHA-256
checksums are published alongside each tarball as
`checksums-${SUFFIX}.txt`.

Verify:

```sh
rustbgpd --version
rbgp --version
rs-config-render --version
```

Then edit `/etc/rustbgpd/config.toml` and start the systemd unit (see
[systemd](#systemd) below):

```sh
sudo $EDITOR /etc/rustbgpd/config.toml   # set ASN, router_id, neighbors
sudo systemctl daemon-reload
sudo systemctl enable --now rustbgpd
```

`rs-config-render` matters only if you run an IXP route server — it turns
`arouteserver template-context` output into rustbgpd configuration
([`tools/rs-config-render/`](../../tools/rs-config-render/README.md)). It is
in the archive either way, so install it now rather than discovering it is
missing from a cron refresh later.

For an IXP Manager candidate, run the per-handle
[`rustbgpd@.service`](#systemd) instance (its `ExecStart` reads
`/var/lib/rustbgpd/<handle>/activation/current/config.toml`), then let the
renderer publish and settle an immutable generation under that handle:

```console
sudo -u rustbgpd /usr/local/bin/rs-config-render activate \
  --router-handle rs1-ipv4 \
  --candidate /var/lib/rustbgpd/ixp-manager/candidate \
  --runtime-state-dir /var/lib/rustbgpd/rs1-ipv4 \
  --state-dir /var/lib/rustbgpd/rs1-ipv4/activation \
  --host-state-dir /var/lib/rustbgpd/ixp-manager-host \
  --check-with /usr/local/bin/rustbgpd --rbgp /usr/local/bin/rbgp \
  --rbgp-addr unix:///var/lib/rustbgpd/rs1-ipv4/grpc.sock \
  --activation-command /usr/bin/sudo \
  --activation-arg=-n --activation-arg /usr/bin/systemctl \
  --activation-arg reload-or-restart --activation-arg rustbgpd@rs1-ipv4
```

Render and activate as the `rustbgpd` service identity; it must own the private
candidate, the per-handle runtime and activation directories, and the shared
host-state directory. The runtime directory basename must equal the handle, the
activation directory must be exactly `<runtime>/activation`, and `--rbgp-addr`
must be that runtime's `grpc.sock`. Authorize that account in sudoers for only
the literal `/usr/bin/systemctl reload-or-restart rustbgpd@rs1-ipv4`. Pre-create
the absolute runtime, activation, and host-state directories as non-symlink
mode-0700 directories owned by `rustbgpd`; do not let another process publish or
reload during the call. Add `--initial` only when
both no current generation and no reachable daemon exist. Normalized comparison
TOML is limited to 4,194,299 bytes (4 MiB minus five encoded-request bytes).

The activation executable must be synchronous. Exit 7 means the candidate was
not applied: the executable could not start, or the daemon rejected its reload
without runtime effect. The prior link is then restored without another
activation and the prior runtime is verified unchanged. The helper accepts a
rejection only when `rbgp metrics`, read before the executable and again after
the prior link is restored, shows the same daemon process recorded exactly one
SIGHUP outcome, `rejected_no_effect`, the same
`bgp_sighup_signals_coalesced_total` count, and no runtime-config settlement
is in progress. Otherwise, once the executable starts, a nonzero exit, timeout, or
unsettled result leaves `current` on the candidate and returns exit 5; a
rejection that cannot be re-proven after the prior link is restored also returns
exit 5, with `current` on the previous generation. Leave
retained state untouched and inspect the current private receipt if present;
recovery or receipt durability is unproven, and the receipt may be absent or
stale when its final write or directory sync failed. `rs-config-render status`
reads that state without changing it and the `rs-config-render recover` verbs
(`keep-current`, `rollback`, `release-lock`, `clear`; dry run unless `--apply`)
resolve it; the operator procedure for exit 5 is the
[activation manual-recovery runbook](../cookbook/activation-manual-recovery.md).

To drive the same path directly from IXP Manager v7.4 or v7.5, create a separate
mode-0700 candidate directory outside the activation state directory (with no
`..` components) for the run and store the API key in an absolute mode-0600
regular file owned by `rustbgpd`:

```console
sudo -u rustbgpd /usr/local/bin/rs-config-render ixp-manager-lifecycle run \
  --ixp-origin https://ixp.example.net --router-handle rs1-ipv4 \
  --api-key-file /var/lib/rustbgpd/ixp-manager/api-key \
  --candidate-dir /var/lib/rustbgpd/ixp-manager/candidate-1 \
  --runtime-state-dir /var/lib/rustbgpd/rs1-ipv4 \
  --state-dir /var/lib/rustbgpd/rs1-ipv4/activation \
  --host-state-dir /var/lib/rustbgpd/ixp-manager-host \
  --max-prefix-restart-seconds 300 \
  --check-with /usr/local/bin/rustbgpd --rbgp /usr/local/bin/rbgp \
  --rbgp-addr unix:///var/lib/rustbgpd/rs1-ipv4/grpc.sock \
  --activation-command /usr/bin/sudo \
  --activation-arg=-n --activation-arg /usr/bin/systemctl \
  --activation-arg reload-or-restart --activation-arg rustbgpd@rs1-ipv4
```

The helper uses the exact v7.4/v7.5 lock, Foil configuration, updated, and release
endpoints. HTTPS platform roots are required; redirects, proxies, URL
credentials, and path-prefixed origins are disabled. Requests send the API key
only in the credential header. A synced private journal precedes each remote
effect. Exit 6 means one callback is pending and may be retried with
`ixp-manager-lifecycle resume`; exit 5 means acquisition or activation remains
uncertain and no callback is attempted automatically — see the
[activation manual-recovery runbook](../cookbook/activation-manual-recovery.md).
Delivery is at-least-once.

#### Bound retained activation generations

Every distinct activation leaves an immutable generation under
`<state-dir>/generations/`; activation and lifecycle commands never remove
one. Run `rs-config-render prune --keep N` separately. It reports a dry-run
plan unless `--apply` is present.

| Retention reason | Protected generation |
|---|---|
| `current` | The current symlink target |
| `receipt` | The last activation receipt's candidate |
| `predecessor` | The last activation receipt's previous generation |
| `journal` | A generation named by a pending lifecycle journal |
| `keep-N` | The N most recently published generations; `--keep 0` keeps only referenced generations |

Pruning refuses with exit 2 while a host fence or competing host command
exists, or when retained receipt or journal state cannot be read safely. The
host lock remains held through removal, so recovery state cannot appear between
planning and deletion. The [tool README's pruning
section](../../tools/rs-config-render/README.md#pruning-retained-generations) is
authoritative for the complete command, stable output, and cron-safe pattern.

#### rs-config-render exit codes

Every `rs-config-render` subcommand shares one exit-code table, mirrored from
the [tool README](../../tools/rs-config-render/README.md#exit-codes):

| Exit | Meaning |
|---|---|
| 0 | **success** — rendered, candidate validated, activated or no-op, or `updated` delivered |
| 1 | **invalid input** — the context or IXP Manager document is unreadable, unparseable, or carries an unknown field, or a site-local file is unreadable (also the generic failure when the final stdout line cannot be written) |
| 2 | **refused** — an unsupported knob, an invalid option combination, an unmet precondition (including an unavailable strict checker), no upstream lock acquired, or a definite pre-activation refusal released; nothing is published or activated and no generation, receipt, or journal is left behind (the lifecycle folds a strict-check rejection into this code and leaves that candidate, receipt-less, in its candidate directory for inspection) |
| 3 | **aborted** — a generated set is empty or under the plausibility floor (arouteserver mode) |
| 4 | **shape drift** — the context's top-level structure drifted from the pinned fingerprint; pass `--allow-shape-drift` to proceed (arouteserver mode) |
| 5 | **manual recovery** — a human is needed: the activation effect is uncertain (`current` stays on the candidate, or on the previous generation when a no-effect rejection could not be re-proven after restoring it) or a `recover --apply` step did not complete (`current` is wherever that step left it — on the rollback target after a rollback that did not settle); retained state and any upstream lock are kept and no callback is issued; inspect with `status` before acting |
| 6 | **callback pending** — one durable `updated` or release callback is undelivered; run `ixp-manager-lifecycle resume` |
| 7 | **rolled back** — the candidate was not applied: the activation command never started, or the daemon rejected its reload without runtime effect; the prior generation is restored and proven and the lock is released; retrying is safe |
| 8 | **output unusable** — the candidate directory is not an absent or empty private directory (IXP Manager mode), could not be created or written (arouteserver mode), or a `prune --apply` removal failed |
| 9 | **strict check failed** — `rustbgpd --check --strict` ran and rejected the rendered IXP Manager candidate (the only path to this code); its files stay in the candidate directory without a receipt |

### Alpine Linux and small routers

Use the static musl release archives on Alpine Linux, BusyBox-based images,
and small Linux routers without a glibc 2.31+ userland:

- `rustbgpd-linux-amd64-musl.tar.gz` with `checksums-linux-amd64-musl.txt` (x86_64)
- `rustbgpd-linux-arm64-musl.tar.gz` with `checksums-linux-arm64-musl.txt` (aarch64)

Each static archive carries the same binaries (`rustbgpd`, `rbgp`,
`rs-config-render`, `birdwatcher-adapter`), schemas, man pages, completions,
and monitoring files as the glibc tarballs. The binaries are static-PIE musl
builds with `jemalloc` enabled and no shared library dependencies (`PT_INTERP`
and `DT_NEEDED` are absent). `packaging/install.sh` targets glibc 2.31+ hosts
only; on Alpine or other musl hosts, fetch and verify the musl archive
directly:

```sh
SUFFIX=linux-amd64-musl    # or linux-arm64-musl
TARBALL="rustbgpd-${SUFFIX}.tar.gz"
BASE="https://github.com/lance0/rustbgpd/releases/latest/download"

wget -qO "$TARBALL" "${BASE}/${TARBALL}"
wget -qO "checksums-${SUFFIX}.txt" "${BASE}/checksums-${SUFFIX}.txt"
awk -v file="$TARBALL" '$2 == file || $2 == "./" file { print }' \
  "checksums-${SUFFIX}.txt" | sha256sum -c -
tar -xzf "$TARBALL"
install -m 0755 rustbgpd rbgp rs-config-render birdwatcher-adapter /usr/local/bin/
```

#### Packages needed

- **None** for control-plane-only operation (route server, route reflector, or
  BGP speaker without local route inspection tools). `rustbgpd` and `rbgp`
  are statically linked and talk to Linux netlink directly when kernel FIB or
  EVPN dataplane features are enabled.
- `iproute2` (optional) — for operator inspection (`ip route`, `bridge fdb`,
  `ss`) and external network setup scripts; `rustbgpd` does not invoke `ip`
  or `bridge`.
- `ca-certificates` (optional) — when using system trust roots for TLS/mTLS.
- `openrc` and `libcap` (optional) — when supervising `rustbgpd` with OpenRC
  or granting Linux capabilities without running as root.

#### Permissions and OpenRC service

Create an unprivileged `rustbgpd` account with private runtime state (`0700`,
required by the runtime-state owner guard) and restricted configuration
permissions:

```sh
addgroup -S rustbgpd
adduser -S -D -H -h /var/lib/rustbgpd -s /sbin/nologin -G rustbgpd rustbgpd
install -d -o rustbgpd -g rustbgpd -m 0700 /var/lib/rustbgpd
install -d -o rustbgpd -g rustbgpd -m 0750 /etc/rustbgpd
rustbgpd --init-config edge > /etc/rustbgpd/config.toml
chown root:rustbgpd /etc/rustbgpd/config.toml
chmod 0640 /etc/rustbgpd/config.toml
```

If runtime config persistence is enabled, give `rustbgpd` write access to
`/etc/rustbgpd` (the daemon replaces the config file atomically inside its
parent directory).

Linux capabilities follow the same least-privilege split as systemd:

- **Control-plane only:** `CAP_NET_BIND_SERVICE` (bind TCP port 179 as
  non-root).
- **Kernel dataplane** (`[[fib_tables]]`, `install_blackhole_discard`, EVPN
  VTEP/IRB, SRv6 VPN edge): add `CAP_NET_ADMIN`.
- **Interface-only (unnumbered) neighbors:** add `CAP_NET_RAW`.

An OpenRC service script is shipped in every release archive at
`share/openrc/rustbgpd` (source:
[`examples/openrc/rustbgpd`](../../examples/openrc/rustbgpd)). It runs
`rustbgpd` under `supervise-daemon` as `rustbgpd:rustbgpd` with
`capabilities="^cap_net_bind_service"` and `no_new_privs="yes"` by default
(override `RUSTBGPD_CAPABILITIES`, `RUSTBGPD_CONFIG`, `RUSTBGPD_STATE_DIR`,
or `rc_ulimit` in `/etc/conf.d/rustbgpd`), validates the configuration in
`checkconfig` and before `start` and `reload` (so a broken file leaves a
running daemon untouched), bounds crash respawns, and runs
`--release-core-isolation` on stop. These commands run with the daemon's user
and capabilities:

```sh
install -m 0755 share/openrc/rustbgpd /etc/init.d/rustbgpd
# Edit /etc/rustbgpd/config.toml, then validate and start:
rc-service rustbgpd checkconfig
rc-update add rustbgpd default
rc-service rustbgpd start
rbgp doctor
```

The daemon's log goes to syslog with the tag `rustbgpd` (`/var/log/messages`
with the BusyBox `syslogd` of Alpine, which keeps two files of 200 KB unless
`SYSLOGD_OPTS` in `/etc/conf.d/syslog` says otherwise). Syslog must run. To
write to a file instead, create a directory that the service user can write
to, set `output_log` and `error_log` in `/etc/conf.d/rustbgpd`, and rotate the
files yourself.

After five crashes within ten minutes `supervise-daemon` gives up, and
`rc-status` shows the service as stopped. OpenRC runs no stop hook then. If
`[evpn_core_isolation]` is enabled, links toward the hosts can still be held
down. Start the service again, or release them with:

```sh
rc-service rustbgpd release
```

#### What was tested

Static-PIE `musl + jemalloc` binaries (`rustbgpd` and `rbgp`) were exercised
on Alpine 3.21 across five interoperability scenarios (68/68 assertions):
dual-stack IPv4/IPv6 MP-BGP with FRR and gRPC, GoBGP with gRPC route
injection, TCP MD5 + GTSM + IPv6 dynamic neighbors with FRR, Linux
`rtnetlink` kernel FIB installation and drain with FRR, and gRPC tier
authorization over `aws-lc-rs` mTLS. Both `x86_64-unknown-linux-musl` and
`aarch64-unknown-linux-musl` builds and touched-crate musl unit tests were
verified; broader scale, soak, and endurance evidence remains on the Linux
glibc hosts documented in [size a host](size-a-host.md) and
[operational proof](../operational-proof.md).

#### Size and memory on musl and small hosts

Release `rustbgpd` binaries (`opt-level = 3`, fat LTO, `strip = "symbols"`,
`jemalloc`) are **62.1 MB** (`x86_64-unknown-linux-musl`, static-PIE) vs
**61.8 MB** (`x86_64-unknown-linux-gnu`), with `rbgp` around 21 MB. An
Alpine 3.21 (`12.9 MB`) daemon-only container image is roughly 75 MB,
compared with 246 MB for the Debian runtime image carrying `rustbgpd`,
`rbgp`, and `birdwatcher-adapter`.

The table below compares full-table ingest (**1,000,000 IPv4 `/24` + 230,000
IPv6 `/48`**, one neighbor, 15,375 origin ASes, median [min–max] of five
alternating rounds). **These runs were measured on a shared host** without
quiet isolation, so treat them as a relative comparison rather than an
absolute timing guarantee:

| Build (`--release`) | Binary size | Convergence wall (s) | Total CPU (s) | Peak RSS `VmHWM` (MiB) | Steady RSS (MiB) | `jemalloc_alloc` (MiB) |
|---|---:|---:|---:|---:|---:|---:|
| `glibc + jemalloc` (shipped glibc) | 61.8 MB | 3.26 [2.94–3.99] | 3.38 [3.04–4.16] | 695.3 [689.2–764.6] | 660.6 [659.1–729.5] | 618.2 [617.1–618.6] |
| `musl + jemalloc` (shipped musl) | 62.1 MB | 3.39 [3.10–3.95] | 3.46 [3.20–4.03] | 721.3 [690.6–759.8] | 691.3 [656.5–725.4] | 618.1 [617.5–618.5] |
| `musl + mallocng` (no `jemalloc`) | 61.0 MB | 4.60 [3.88–4.92] | 4.81 [4.04–5.12] | 679.1 [676.0–680.3] | 644.8 [643.9–645.2] | n/a |
| `glibc + ptmalloc2` (no `jemalloc`) | 60.9 MB | 3.16 [2.92–3.87] | 3.27 [3.01–3.90] | 695.6 [690.5–780.2] | 662.4 [661.6–751.4] | n/a |

`jemalloc` stays enabled on the published musl archives: live heap matches
glibc (`618.1` vs `618.2 MiB`), user CPU matches (`2.88s`), and dropping
`jemalloc` for musl's `mallocng` saves ~16–46 MiB steady RSS at the cost of
+41% convergence wall time and 2.8× system CPU. For full-VM RAM sizing on
small routers that also install full tables in the Linux FIB (2–3 GiB
examples), see
[small routers with full Internet feeds](size-a-host.md#small-routers-with-full-internet-feeds).

### Debian / RPM packages

Tagged releases also publish native packages built with
[nfpm](https://nfpm.goreleaser.com/) from the same binaries as the
tarballs ([`packaging/nfpm.yaml`](../../packaging/nfpm.yaml)):

- `rustbgpd_X.Y.Z_{amd64,arm64}.deb` — Debian 11+, Ubuntu 22.04+
- `rustbgpd-X.Y.Z-1.{x86_64,aarch64}.rpm` — RHEL/Rocky/Alma 9+

```sh
# Debian / Ubuntu
curl -fLO https://github.com/lance0/rustbgpd/releases/latest/download/rustbgpd_X.Y.Z_amd64.deb
sudo apt-get install -y ./rustbgpd_X.Y.Z_amd64.deb

# RHEL / Rocky / Alma
sudo dnf install -y \
  https://github.com/lance0/rustbgpd/releases/download/vX.Y.Z/rustbgpd-X.Y.Z-1.x86_64.rpm
```

<!-- release-install-contract:native-package:start -->
The package installs the four binaries (`rustbgpd`, `rbgp`,
`rs-config-render`, and `birdwatcher-adapter`) to `/usr/bin`, the hardened
systemd singleton and opt-in per-handle template units (see
[systemd](#systemd) below — `ExecStart` pointed at `/usr/bin`), man pages and
shell completions, and creates
the `rustbgpd` system user (imperatively at install time, plus a
declarative `sysusers.d` file). A starter config lands at
`/etc/rustbgpd/config.toml` (mode `0640 root:rustbgpd`; a locally
modified file is kept on upgrade, while an unmodified file follows a newer
package's example) — the [minimal profile](../../examples/minimal/config.toml)
with its state paths set to `/var/lib/rustbgpd`. Version-matched monitoring
payloads land under `/usr/share/doc/rustbgpd/monitoring/`. The gRPC protocol
schema lands at `/usr/share/rustbgpd/proto/rustbgpd.proto`; the BIRD, FRR and
GoBGP snapshot adapters for `rbgp diff advertised` land under
`/usr/share/rustbgpd/ribsnap/` and need Python 3; the route-server
and route-reflector starter files land under
`/usr/share/rustbgpd/examples/route-server/` and
`/usr/share/rustbgpd/examples/route-reflector/`. Then:
<!-- release-install-contract:native-package:end -->

```sh
sudo $EDITOR /etc/rustbgpd/config.toml   # set ASN, router_id, neighbors
# If the daemon programs kernel routes, install the dataplane drop-in below first.
sudo systemctl enable --now rustbgpd
```

On an [IPv6-only host](#run-on-an-ipv6-only-host), also change the
starter config's IPv4 metrics address before enabling the service.

The kernel-dataplane capability drop-in ships as documentation at
`/usr/share/doc/rustbgpd/examples/rustbgpd-dataplane.conf`; copy it
into `/etc/systemd/system/rustbgpd.service.d/` only for deployments
that program the kernel (see below). The host-network container unit ships
as documentation at
`/usr/share/doc/rustbgpd/examples/rustbgpd-container.service`.
On Ubuntu images with `/etc/dpkg/dpkg.cfg.d/excludes`, dpkg skips man pages
and most of `/usr/share/doc`. If the drop-in is missing, extract the same
`.deb` without installing it again. For a kernel dataplane, run this before
starting the service:

```sh
tmp=$(mktemp -d) &&
dpkg-deb -x ./rustbgpd_X.Y.Z_amd64.deb "$tmp" &&
sudo install -D -m 0644 "$tmp/usr/share/doc/rustbgpd/examples/rustbgpd-dataplane.conf" \
  /etc/systemd/system/rustbgpd.service.d/rustbgpd-dataplane.conf &&
sudo systemctl daemon-reload
```

`/etc/rustbgpd` is packaged as
`0750 rustbgpd:rustbgpd` (owned by the service user, with no group or
other write) because the commit-confirmed v3 journal requires a private
daemon-owned parent directory (`uid == euid`, `mode & 0o022 == 0`), and
it also lets config-mutating RPCs (`rbgp neighbor <address> add`, `rbgp config
apply <FILE> --expected-runtime-snapshot-token <TOKEN> --confirm-id <ID>`,
gNMI `Set`) stage and atomically rename `config.toml`
out of the box without manual `chown`. The packaged skeleton
`/etc/rustbgpd/config.toml` starts as `0640 root:rustbgpd`
(`config|noreplace`); once the daemon persists a mutation, the atomic
rename replaces the inode with a `0600 rustbgpd:rustbgpd` file. For
SIGHUP-only deployments that should keep `/etc/rustbgpd` read-only to
the daemon across upgrades, add a systemd drop-in with
`ReadOnlyPaths=/etc/rustbgpd`.

Removing the package (`apt-get remove`/`purge`, `dnf remove`) stops and
disables `rustbgpd` and every `rustbgpd@` instance before the binaries are
deleted, so the unit's `ExecStopPost` still releases any EVPN core-isolation
links. The stop is graceful and withdraws the daemon's routes from its peers.
`/var/lib/rustbgpd` and the `rustbgpd` user are kept; `purge` also deletes
`/etc/rustbgpd/config.toml` and the now-empty `/etc/rustbgpd` directory on
Debian and Ubuntu. On RPM systems, removal
renames an edited config to `/etc/rustbgpd/config.toml.rpmsave`; rename it back
if you install the package again and want to keep it.

#### SELinux and `firewalld` on RHEL / Rocky / Alma

The `.rpm` does not ship a custom SELinux policy module. `/usr/bin/rustbgpd`
keeps the default `bin_t` label, so systemd runs the daemon in
`unconfined_service_t`. With SELinux enforcing under the targeted policy,
binding TCP/179, TCP MD5, reloads, `rbgp config apply` with history, running
`rbgp` as `rustbgpd`, and TLS files under `/etc/rustbgpd` work without AVCs.
If you add a custom confined policy, the targeted policy already defines
`bgp_port_t` for `tcp/179` (and `tcp/2605`), `/etc/rustbgpd` uses `etc_t`,
and `/var/lib/rustbgpd` uses `var_lib_t`. After moving TLS or config files
into `/etc/rustbgpd` from `/root` or a home directory (which preserves
`admin_home_t`), relabel them:

```sh
sudo restorecon -Rv /etc/rustbgpd
```

Cloud base images may omit `firewalld`; on hosts running `firewalld`, allow
inbound TCP/179 only from configured peer addresses (or IPv6 with
`family="ipv6"`):

```sh
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="198.51.100.2/32" port port="179" protocol="tcp" accept'
sudo firewall-cmd --reload
```

### Switching from a tarball install to the package

Install the package first; these steps run afterward, and the old daemon keeps
running until the final restart.

The tarball install puts `rustbgpd.service` and `rustbgpd@.service` in
`/etc/systemd/system`, and binaries in `/usr/local/bin`. The package ships a
unit in `/lib/systemd/system` (`/usr/lib/systemd/system` on merged-`/usr`
systems) with binaries in `/usr/bin`; systemd prefers the `/etc` unit, so an
installed package can keep starting the old binary.

On Debian or Ubuntu, keep the existing configuration when dpkg asks (answer
`N`, the default). Without a terminal, for example under Ansible, `dpkg`
prompts on stdin and fails with "end of file on stdin at conffile prompt"; use
`sudo apt-get install -o Dpkg::Options::=--force-confold ./rustbgpd_..._amd64.deb`
or `sudo dpkg --force-confold -i ./rustbgpd_..._amd64.deb`. The package writes
the new example as `config.toml.dpkg-dist` (Fedora: `config.toml.rpmnew`).

Remove the tarball units, binaries, and manual pages, keeping the drop-in
directory and configuration:

```bash
sudo rm -f /etc/systemd/system/rustbgpd.service /etc/systemd/system/rustbgpd@.service
sudo rm -f /usr/local/bin/rustbgpd /usr/local/bin/rbgp \
  /usr/local/bin/rs-config-render /usr/local/bin/birdwatcher-adapter
sudo rm -f /usr/local/share/man/man1/rbgp.1 /usr/local/share/man/man8/rustbgpd.8
# Keep /etc/systemd/system/rustbgpd.service.d/, but check it for /usr/local/bin paths.
sudo systemctl daemon-reload
# After deleting the unit, is-enabled still reports "enabled" while the symlink points at the deleted file.
if systemctl is-enabled --quiet rustbgpd; then sudo systemctl reenable rustbgpd; fi
systemctl show -P FragmentPath rustbgpd
sudo -u rustbgpd /usr/bin/rustbgpd --check --strict /etc/rustbgpd/config.toml
sudo systemctl restart rustbgpd
# For each configured template instance:
# sudo systemctl restart rustbgpd@<handle>
```

`FragmentPath` must name the package unit under `/lib/systemd/system` or
`/usr/lib/systemd/system`. `reenable` replaces the stale
`multi-user.target.wants` link; on a disabled service it would enable it, so
only run it when `is-enabled` succeeds. Compare the running and package
versions with the [upgrade runbook](#upgrade) before considering the switch
complete.

### Verifying release artifacts

Each release archive target has a `checksums-<suffix>.txt` manifest covering
its tarball (and native `.deb`/`.rpm` packages for the glibc targets). Select
the exact downloaded filename before
passing the row to `sha256sum`; checking the whole manifest fails when the
other package formats have not also been downloaded:

```sh
SUFFIX=linux-amd64          # or linux-arm64, linux-amd64-musl, linux-arm64-musl
ARTIFACT=rustbgpd-${SUFFIX}.tar.gz
curl -fLO "https://github.com/lance0/rustbgpd/releases/latest/download/${ARTIFACT}"
curl -fLO "https://github.com/lance0/rustbgpd/releases/latest/download/checksums-${SUFFIX}.txt"
awk -v file="$ARTIFACT" '$2 == file || $2 == "./" file { print }' \
  "checksums-${SUFFIX}.txt" | sha256sum -c -
```

Releases carry SHA-256 checksums and no signatures. The check detects a
download that differs from the manifest published with the GitHub release; it
does not independently authenticate GitHub. The committed
`Cargo.lock` is the exact Rust dependency inventory for a tagged source tree.
Release binaries and containers are provided under the repository's license
terms and warranty disclaimers.

### Monitoring payloads

Every release archive carries its version-matched Grafana dashboards,
Prometheus alert rules, and promtool test suite under `share/monitoring/`.
Native packages put the same files under
`/usr/share/doc/rustbgpd/monitoring/`. Keep `rustbgpd-alerts.yml` beside
`rustbgpd-alerts_test.yml`: the suite deliberately uses the relative
`rule_files` entry `rustbgpd-alerts.yml`.

Install `promtool` from a matching Prometheus release, then validate the
shipped rules before loading them:

```sh
# From an extracted release tarball:
(cd share/monitoring && promtool test rules rustbgpd-alerts_test.yml)

# Or from a native package:
(cd /usr/share/doc/rustbgpd/monitoring && \
  promtool test rules rustbgpd-alerts_test.yml)
```

Copy or reference `rustbgpd-alerts.yml` from Prometheus's `rule_files`
configuration, then import `rustbgpd-overview.json` and, when operating EVPN,
the Alpha `rustbgpd-evpn.json` dashboard in Grafana. The [Grafana
guide](grafana.md) supplies the matching scrape job and dashboard setup; keep
the payloads from one rustbgpd release together so rules and metrics do not
drift across versions.

### From source

```sh
# Prerequisites: Rust ≥ 1.95, protobuf-compiler
sudo apt-get install -y protobuf-compiler   # Debian/Ubuntu
git clone https://github.com/lance0/rustbgpd
cd rustbgpd
# Builds exactly what a deployment ships: daemon, rbgp, the route-server
# config renderer, and Birdwatcher adapter. (`--workspace` would also build
# dev/bench helpers you don't need.)
cargo build --release -p rustbgpd -p rustbgpctl -p rs-config-render -p birdwatcher-adapter
sudo install -m 0755 \
  target/release/rustbgpd target/release/rbgp \
  target/release/rs-config-render target/release/birdwatcher-adapter \
  /usr/local/bin/
```

### Container image

The current release workflow can build and runtime-verify images natively on
Linux amd64 and arm64, then publish a single multi-arch (amd64+arm64) manifest
on a tagged release. This does not backfill existing images: `:0.68.0` and
`:0.68` remain amd64-only. `:latest` follows the newest non-prerelease release
and inherits that release's platform set. The workflow configuration produces
three tag flavors with `docker/metadata-action` in
[`.github/workflows/container.yml`](../../.github/workflows/container.yml):

| Tag | Resolves to | Updates on |
|-----|-------------|------------|
| `:X.Y.Z` | exact version and its published platform set | nothing (immutable) |
| `:X.Y` | latest patch in the X.Y minor | each X.Y.Z release |
| `:latest` | latest non-prerelease release, including its platform set | each minor or patch release |

A [release candidate](#release-candidates) publishes only its full version,
`:X.Y.Z-rc.N`.

Major-minor is the usual operator default — auto-receives bug-fix
releases but pins against minor-version churn. The examples in this
document use `:latest` so the tag stays copy-pasteable across releases.
Substitute the major-minor tag of the series you standardize on:

```sh
docker pull ghcr.io/lance0/rustbgpd:latest
```

The published image is the Dockerfile's default `runtime` target: a lean daemon
with `rbgp` and `birdwatcher-adapter`, running as a nonroot `rustbgpd` user. No
dev/test/bench helpers are included. `rs-config-render` is deliberately left
out too: the IXP refresh loop is a host-side cron job that runs
`arouteserver` and the renderer next to each other and hands the daemon a
finished config directory, so the renderer belongs on the host, not in the
daemon's image. Install it from the tarball. If you'd rather build the
image locally:

```sh
docker build -t rustbgpd:latest .
```

The *development* image — adds `evpn-tester` / `evpn-monitor`,
`iproute2`, and the interop start script, and runs as root for lab
plumbing — is the `dev` target. It's what the M-series interop suite
and the soak harnesses run against:

```sh
docker build --target dev -t rustbgpd:dev .
```

### Birdwatcher adapter

<!-- release-install-contract:birdwatcher-production:start -->
Native packages install `birdwatcher-adapter` at
`/usr/bin/birdwatcher-adapter`; the production container installs it at
`/usr/local/bin/birdwatcher-adapter`. For a same-host deployment, point it at
the daemon's absolute Unix socket and run it under a supervisor as the
`rustbgpd` user:

```sh
sudo -u rustbgpd birdwatcher-adapter \
  --grpc-addr unix:///var/lib/rustbgpd/grpc.sock \
  --listen 127.0.0.1:8080
```

TCP remains supported with `--grpc-addr http://127.0.0.1:50051`. The adapter
may start before the daemon/socket: REST requests return `502 Bad Gateway`
while gRPC is unavailable and recover without restart. No service unit is
installed; use the supervisor and lifecycle policy appropriate for
the Alice-LG deployment. See the
[adapter README](../../examples/birdwatcher-adapter/README.md) for bearer-token
and endpoint details. This convenient owner-only socket authenticates as the
operator-tier `local-operator`; use a dedicated token-authenticated listener
mapped to `observer` when least privilege is required.
<!-- release-install-contract:birdwatcher-production:end -->

## Virtual machines, pauses and clock changes

Set the **negotiated hold time** above the longest pause you expect, with
room for scheduling and the next keepalive. With a 9-second hold and
3-second keepalives, a 2-second container freeze kept sessions up. At 20,
100 and 400 seconds, peers timed out. Freezing just one neighbor affected
only its sessions. After reconnect, every receiver matched a fresh run
in the 20-member dual-stack exchange, VPN/EVPN reflector and FlowSpec labs.

A stopped process cannot withdraw a route or roll back a change. After a
400-second freeze, a 12-second FlowSpec lease expired about 388 seconds
late. The watchdog ping gap reached 402 seconds, longer than the example
unit's five-minute limit. The lab recorded pings without enforcing a restart.
When we simulated a guest whose monotonic clock stopped for 20 seconds,
the lease still had nearly 12 seconds left on resume. Its peers kept time.

Give the daemon enough CPU to answer probes. With 12 daemons sharing 4% of
one CPU for five minutes, sessions stayed up but `/readyz` timed out or
returned `503`. One policy reload rolled back. After restoring CPU, check
`rbgp config last-reload`, `rbgp config status` and `rbgp doctor`.

Synchronize clocks before accepting TLS connections. Stepping wall time
by an hour in either direction left timers alone but put a short-lived
client certificate outside its validity window. Starting in 1970 and
correcting the clock ten seconds later restored new TLS connections.
See [Clock changes and pauses](../reference/operations.md#clock-changes-and-pauses)
for event ordering and dump timestamps.

## systemd

A hardened unit lives at
[`examples/systemd/rustbgpd.service`](../../examples/systemd/rustbgpd.service).
It runs the daemon **unprivileged by default**: a dedicated `rustbgpd`
system user, the standard sandbox set (`NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `StateDirectory` /
`RuntimeDirectory`), and a capability set of exactly
`CAP_NET_BIND_SERVICE` (bind port 179 as non-root). Deployments with
[interface-only neighbors](#interface-only-neighbors-opt-in-privilege-drop-in)
also need the opt-in `CAP_NET_RAW` drop-in.

Releases also ship the opt-in
[`rustbgpd@.service`](../../examples/systemd/rustbgpd@.service) for IXP Manager.
Literal `%i` is the exact router handle: it selects
`/var/lib/rustbgpd/%i/activation/current/config.toml`, a private per-handle
runtime/UDS, and no writable access to the shared lifecycle fence. Pre-create
each exact handle and the one shared fence directory before the first lifecycle
run; authorize and invoke only literal instances, never a wildcard sudoers rule:

```sh
handle=rs1-ipv4
sudo install -d -m 0700 -o rustbgpd -g rustbgpd \
  "/var/lib/rustbgpd/$handle" "/var/lib/rustbgpd/$handle/activation" \
  /var/lib/rustbgpd/ixp-manager-host
sudo systemctl enable "rustbgpd@$handle"
```

Use distinct runtime/activation/UDS paths for every handle and the same
`/var/lib/rustbgpd/ixp-manager-host` for all lifecycle commands on that host.

### Boot order

The native unit requests `network-online.target` and starts after it. Configure
your network manager's wait-online service to wait for the addresses in
`listen_addresses`, including IPv6 duplicate address detection. The target
alone doesn't guarantee that a particular address is usable. With five quick
failures, the last attempt can start about 20 seconds after the first. If the
journal says `Start request repeated too quickly`, fix the prerequisite, then
run `sudo systemctl reset-failed rustbgpd` and `sudo systemctl start rustbgpd`.

Have the gRPC listener's certificates, keys and token file in place before
startup. If a service creates them, add `Requires=` and `After=` for that
service under `[Unit]` in a drop-in. `StateDirectory=` already orders the
native unit after the mounts for `/var/lib/rustbgpd` known to systemd.
For separate config, credential or dump mounts, add `RequiresMountsFor=`
with their absolute paths. Mounting over a live directory can hide the
socket or files the daemon already created.

Check `rbgp summary` and the routes at the receiving peers. `active` and
`/readyz` do not mean that peers have exchanged routes or that an RPKI
cache or BMP collector has connected.

### Service settings

- `CAP_NET_BIND_SERVICE` lets the daemon bind port 179 without running
  as root. Nothing else is granted by default — in particular **not**
  `CAP_NET_ADMIN`, so the unprivileged unit cannot program the kernel.
- With `ProtectSystem=strict`, `ReadWritePaths` permits writes to
  `/var/lib/rustbgpd` (state) and `/etc/rustbgpd` (config).
  `RuntimeDirectory=rustbgpd` also makes `/run/rustbgpd` writable.
  For a socket or MRT dumps elsewhere, create the directory first and add
  it to `ReadWritePaths=` under `[Service]` in a drop-in. This cannot make
  a read-only filesystem writable. Check `rbgp mrt-dump` separately:
  `/readyz` can still return 200 when a dump fails.
- `ExecStart` passes `--runtime-state-dir /var/lib/rustbgpd` (and
  `--runtime-state-dir /var/lib/rustbgpd/%i` in `rustbgpd@.service`); the
  daemon refuses to start when that differs from the config's
  `runtime_state_dir`, so change both together. `ExecStopPost=-` runs
  `rustbgpd --release-core-isolation --runtime-state-dir ...` after every
  stop, crash or failed start: it raises CE-facing links that an EVPN
  [core-isolation hold](../reference/configuration.md#evpn_core_isolation)
  left down, needs `CAP_NET_ADMIN` only when there is something to release,
  and exits 0 when there is nothing to release. The `-` prefix lets systemd
  record a helper failure and its stderr in the journal without turning a
  clean `rbgp shutdown` (exit 0) into a `Restart=on-failure` restart
  (`RestartPreventExitStatus=` applies only to the main process); any
  unreleased entries remain in the receipt for the next start or a manual
  release run.
- `ExecReload=kill -HUP` is the supported reload path. `systemctl reload`
  returns once the signal is sent; automation that needs the outcome runs
  `rbgp reload`, which sends the same signal, waits for the reload to settle
  and exits non-zero unless it completed. See the
  [reload matrix](../reference/reload-matrix.md) for which fields hot-apply vs.
  need a restart.
- The native unit inherits the service manager's file descriptor limits.
  rustbgpd raises its soft limit to the hard limit at startup. Check
  `systemctl show rustbgpd -p LimitNOFILE` and set `LimitNOFILE=` under
  `[Service]` in a drop-in if needed. Budget a socket per connected peer,
  plus listeners, management connections, files and overlapping reconnects.
  The 4,096 floor in `rbgp doctor` is not a session capacity estimate.
- `Type=notify` is load-bearing. The daemon sends `READY=1` only after every
  configured gRPC listener is bound, the configured peer roster is installed,
  and BGP ingress is active — the same boundary `/readyz` cannot go green
  before — so `systemctl start` and units ordered `After=rustbgpd.service`
  wait for a daemon that can accept sessions, not for a forked process. A gRPC
  bind failure prevents peer registration, BGP ingress, telemetry, dial-out,
  and readiness publication before entering shortened coordinated teardown.
  `STOPPING=1` marks the start of coordinated
  shutdown. `TimeoutStartSec=10min` bounds initial roster installation before
  `READY=1`.
- `WatchdogSec=5min` restarts a daemon whose core actors have stopped
  answering. Every 10 seconds the daemon asks the PeerManager and the RIB
  actor for an answer, waits up to 5 seconds, and sends `WATCHDOG=1` when
  both answered. This is a liveness sample, not `/readyz`:

  - A RIB that answers "stalled" at a checkpoint is still responding.
    `/readyz` returns `503` and the watchdog keeps pinging.
  - Only silence withholds the ping: an actor that does not answer within
    5 seconds, a closed channel or a dropped reply. A ping that the notify
    socket refuses counts the same way. The daemon logs a WARN, increments
    `bgp_systemd_watchdog_pings_skipped_total` and samples again one second
    later, so a silent actor is asked every 6 seconds (5 seconds of waiting,
    then the 1-second retry).
  - The sampler runs on its own thread. It does not depend on the telemetry
    listener being configured, and a busy daemon worker cannot delay it.
  - The sample ignores the shutdown gate, so pings continue through
    coordinated shutdown for as long as the actors answer. Once the peer
    manager starts draining sessions it stops answering, so the counter
    moves until the process exits. That cannot abort a stop: systemd stops
    enforcing the watchdog when it receives `STOPPING=1`, and
    `TimeoutStopSec` bounds the stop from then on.

  The watchdog does not bound how long the RIB may keep answering
  "stalled". A unit of work that keeps making progress is never aborted,
  however long it runs. Alert on it instead: the daemon samples the RIB every
  5 seconds and exports `bgp_rib_stalled` (1 while the latest sample was a
  stalled answer). The shipped `BgpReadinessRibStalled` rule fires when it
  reads 1 on every evaluation for ten minutes. It needs only a `/metrics` scrape, no
  `/readyz` probe. Restart by hand only if the work is not finishing.

  PID 1 independently sends SIGABRT five minutes after the last ping, and
  `Restart=on-failure` covers that expiry. Measured from the moment an actor
  stops answering, that is about five minutes: 290 to 300 seconds when
  answers were prompt, and 285 to 305 seconds at the edges. A sample that
  took almost 5 seconds to answer makes the last ping up to 15 seconds old,
  and an actor that stops while the other's answer to the same sample is
  still on its way lets one more ping out up to 5 seconds later. A stopped
  process (SIGSTOP, a debugger) is aborted 285 to 300 seconds after it
  stops. With another `WatchdogSec` the sample period is a quarter of it
  and the sample deadline an eighth, capped at 10 and 5 seconds, so the
  abort comes between five eighths and nine eighths of the timeout after an
  actor stops.
- `TimeoutAbortSec=2min` bounds the wait after that SIGABRT. The daemon does
  not handle the signal. If the host collects core dumps, the restart waits
  for the process to exit. After two minutes systemd sends SIGKILL, which
  can truncate a dump.
  Without the setting systemd would wait `TimeoutStopSec`, 32 minutes. Raise
  it if complete cores of a very large table matter more than restart time.
  It needs systemd 243 or newer; older versions ignore it with a warning.

  Without `NOTIFY_SOCKET` — a foreground run or Docker — every notification
  is a silent no-op. A native unit opting out must disable all inherited notify
  behavior:

  ```ini
  [Service]
  Type=simple
  NotifyAccess=none
  WatchdogSec=0
  ```

  The container unit keeps `Type=simple` because Docker, not the daemon, is
  its main process.
- `Restart=on-failure` is load-bearing. The daemon exits `0` only on an
  operator-initiated shutdown (SIGINT/SIGTERM, the `Shutdown` RPC) and
  `1` on a component failure it cannot recover from in place. Startup exits
  immediately if legacy BGP mode binds neither family, explicit
  `listen_addresses` cannot bind every configured endpoint, or a configured
  `prometheus_addr` health listener cannot bind, or any configured gRPC
  listener cannot bind. An unexpected
  RIB manager, peer manager, RPKI subsystem task, BGP listener task, inbound
  accept-forwarding task, or injection lease expiry
  task exit instead runs the
  coordinated peer teardown before exit 1. These components are not respawned in place; the supervisor is the
  recovery path. The gRPC server and the metrics/readiness server are the
  exception: the daemon restarts them in place and keeps BGP running (see
  [gRPC server dies unexpectedly](../reference/operations.md#grpc-server-dies-unexpectedly) and
  [Metrics/readiness server exits unexpectedly](../reference/operations.md#metricsreadiness-server-exits-unexpectedly)).
  Exit 70 is also a failure: it is the runtime-config settlement watchdog's
  fail-stop recovery request and must remain restartable. `RestartSec=5`
  retries a transient failure, while `StartLimitBurst=5` and
  `StartLimitIntervalSec=10min` stop a deterministic failure from flapping
  forever. systemd counts every start in that window, including clean
  `systemctl start`, `systemctl restart`, upgrades, and rollbacks. After
  correcting config authority or permissions, or when systemd refused a sixth
  start in ten minutes, recover a rate-limited unit (`start-limit-hit`) with
  `systemctl reset-failed rustbgpd` followed by `systemctl start rustbgpd`. An explicit `systemctl stop` suppresses restart,
  and `TimeoutStopSec=32min` gives an already-owned mutation longer than its
  30-minute watchdog plus five-second terminal grace to settle or fail-stop.
  Nothing else in the stop path needs that long: waits outside settlement
  ownership are bounded in seconds, and a second SIGTERM or SIGINT skips the
  ones that have no deadline, so `TimeoutStopSec` does not need to change.
  A second signal while a mutation is still settling instead forces the
  watchdog's fail-stop at once (`fence_reason="operator_forced"`, exit 70
  after the grace). The supervisor consequence depends on how the stop was
  requested: raw signals to a running unit end in exit 70, an unclean exit
  code that `Restart=on-failure` restarts, while a unit stopped explicitly
  with `systemctl stop` is never restarted automatically whatever its exit
  status. If the stop times out, look for `status=9/KILL` and `Result=timeout`
  in `systemctl status rustbgpd` and `systemctl show rustbgpd -p Result`.
  Recovery from the persisted transaction runs on the next actual start
  either way.
  `rbgp doctor` reports listener failures through its `bgp.listener` check.

### Installation

The [Debian/RPM packages](#debian--rpm-packages) perform all of the
below on install (unit at `/lib/systemd/system`, `ExecStart` at
`/usr/bin`). The tarball commands above use its `share/systemd/` tree.
The following paths are only for a source checkout:

<!-- release-install-contract:source-checkout:start -->
```sh
sudo useradd --system --home-dir /var/lib/rustbgpd \
  --shell /usr/sbin/nologin rustbgpd
sudo install -m 0644 examples/systemd/rustbgpd.service \
  /etc/systemd/system/rustbgpd.service
sudo install -d -o rustbgpd -g rustbgpd -m 0755 /etc/rustbgpd
sudo install -m 0640 examples/minimal/config.toml /etc/rustbgpd/config.toml
sudo chgrp rustbgpd /etc/rustbgpd/config.toml   # readable by the service user
sudo sed -i 's#^runtime_state_dir = "/tmp/rustbgpd"#runtime_state_dir = "/var/lib/rustbgpd"#' \
  /etc/rustbgpd/config.toml
$EDITOR /etc/rustbgpd/config.toml    # set ASN, router_id, neighbors
sudo systemctl daemon-reload
sudo systemctl enable --now rustbgpd
```
<!-- release-install-contract:source-checkout:end -->

### Interface-only neighbors: opt-in privilege drop-in

When at least one neighbor has `interface` without `address`, grant
`CAP_NET_RAW` for ICMPv6 discovery, including with
`[global.unnumbered] router_advertisements = false`. Static link-local
neighbors with an explicit address and RS/RR deployments without
interface-only neighbors do not need this capability. The base unit keeps its
existing capability set. Packages ship the drop-in as an inactive example
at `/usr/share/doc/rustbgpd/examples/rustbgpd-unnumbered.conf`. Where dpkg
excludes `/usr/share/doc`, use `share/systemd/rustbgpd-unnumbered.conf` from
the release archive as the source below; for a tarball use that path, or
`examples/systemd/rustbgpd-unnumbered.conf` for a source checkout:

```sh
sudo mkdir -p /etc/systemd/system/rustbgpd.service.d
sudo install -m 0644 /usr/share/doc/rustbgpd/examples/rustbgpd-unnumbered.conf \
  /etc/systemd/system/rustbgpd.service.d/rustbgpd-unnumbered.conf
sudo systemctl daemon-reload
sudo systemctl restart rustbgpd
```

The drop-in adds `CAP_NET_RAW` to `AmbientCapabilities` and
`CapabilityBoundingSet`. Install the dataplane drop-in alongside it when the
configuration also programs the kernel. For a per-handle unit, place the
capability drop-in under the exact `rustbgpd@<handle>.service.d/` directory.

A peer RA with a non-zero Router Lifetime can install a kernel default route
independently of BGP if the host accepts RA defaults. Disable those defaults
on dedicated peering ports (for example, `net.ipv6.conf.<port>.accept_ra=0`)
when routing must follow BGP. rustbgpd receives discovery packets on its raw
socket regardless of that sysctl. Its own RAs also carry a non-zero Router
Lifetime (three times `ra_interval_secs`, 30 seconds by default), so neighboring
hosts must apply the same RA-default policy when their routing should follow BGP.
See the [interface-only configuration](../reference/configuration.md#interface-only-neighbors).

### Kernel dataplane: opt-in privilege drop-in

On hosts that run `systemd-networkd`, first set `ManageForeignRoutes=no`.
Otherwise networkd can delete the routes that rustbgpd installs. See
[`[[fib_tables]]`](../reference/configuration.md#fib_tables).

If — and only if — the config programs the kernel (`[[fib_tables]]`
per ADR-0061, `install_blackhole_discard`, SRv6 VPN edge, or the EVPN
VTEP/IRB dataplane), the daemon needs `CAP_NET_ADMIN` for rtnetlink route /
nexthop programming, VXLAN + bridge FDB writes, and the
`RTNLGRP_NEIGH` subscription behind local-MAC learning. Grant it via
the shipped drop-in
[`examples/systemd/rustbgpd-dataplane.conf`](../../examples/systemd/rustbgpd-dataplane.conf)
instead of editing the base unit — systemd merges capability sets, so
the drop-in *adds* `CAP_NET_ADMIN` on top of the unprivileged default:

```sh
sudo mkdir -p /etc/systemd/system/rustbgpd.service.d
sudo install -m 0644 examples/systemd/rustbgpd-dataplane.conf \
  /etc/systemd/system/rustbgpd.service.d/rustbgpd-dataplane.conf
sudo systemctl daemon-reload
sudo systemctl restart rustbgpd
```

RR-only boxes should **not** install this drop-in — the unprivileged
default is the point.

Dataplane host caveat: **if rustbgpd programs the kernel** on a host
that also runs systemd-networkd, set `ManageForeignRoutes=no`,
`ManageForeignRoutingPolicyRules=no`, and (where supported)
`ManageForeignNextHops=no` in `networkd.conf`. The defaults are
`yes`, and networkd will delete routes and next-hop groups it did
not create — including rustbgpd's, especially across a daemon
restart (ADR-0079). Changing the route protocol does not prevent this.

#### Running unicast BGP beside FRR zebra

This section is about a table of its own.
On restart, zebra can remove `proto bgp` routes even in a separate
table, without `bgpd` running. For the alpha Linux unicast FIB, give
rustbgpd a free route protocol number. This is the setup for IPv4 and
IPv6 with FRR 10.7.1 running zebra and `isisd`, without `bgpd`:

```toml
[[fib_tables]]
name = "edge"
table_id = 1001
metric = 20
protocol = 201
```

Check `/etc/iproute2/rt_protos`, your distribution's `rt_protos` and
`rt_protos.d` files, and the configuration of other route writers.
Check live routes with `ip -N -4 route show table all proto 201` and
`ip -N -6 route show table all proto 201`. An empty result cannot rule
out a writer that is down. Reserve the number locally. **201 is an
example**, not a global assignment. Avoid 0 through 4 and 197 (SRv6).

Keep the table, metric and prefixes separate from other writers. Linux
can replace another writer's route at the same key regardless of protocol.
The `main` table needs
[protocol 186 and a metric other than 20](../reference/configuration.md#install-into-the-main-table)
next to zebra instead.
This setup covers zebra restart, not route redistribution, competing
writers, EVPN, blackhole discards or SRv6. Check both families after
a restart and see [FIB recovery and downgrade](../reference/configuration.md#fib_tables)
before changing the daemon version.

#### Routes whose next hop is not directly connected

When iBGP next hops are loopbacks or reachable only through an IGP, name the
Linux table that holds those paths:

```toml
[[fib_tables]]
name = "edge"
table_id = 1001
metric = 20
resolve_via_table = 254
```

`resolve_via_table` is disabled when omitted. It accepts 1 through 254 or 256
through 4294967295 (255 local is refused), may equal `table_id`, and never
resolves through a default route. Check the resolved gateways with
`rbgp rib fib` and `ip -N -4 route show table 1001`; the route shows
`unresolved` while no covering path exists. See
[Resolving a next hop through another table](../reference/configuration.md#resolving-a-next-hop-through-another-table).

#### Reserved nexthop-ID ranges (EVPN dataplane)

When the EVPN VTEP/IRB dataplane is enabled, rustbgpd **exclusively
owns** four kernel nexthop-ID ranges, distinguished by the ID's high
nibble (deliberately offset from FRR's `0x1000`/`0x2000` tags so both
daemons can't collide on `NLM_F_REPLACE`):

| Range | Use |
|---|---|
| `0x3000_0000`–`0x3FFF_FFFF` | L2 per-VTEP FDB nexthop members (ADR-0059 aliasing ECMP) |
| `0x4000_0000`–`0x4FFF_FFFF` | L2 FDB nexthop groups (ADR-0059) |
| `0x5000_0000`–`0x5FFF_FFFF` | L3VXLAN per-VTEP nexthop members (legacy all-active Type 5 cleanup) |
| `0x6000_0000`–`0x6FFF_FFFF` | L3VXLAN FDB nexthop groups (legacy all-active Type 5 cleanup) |

This is a deployment contract: **no co-resident netlink writer may
create nexthop objects with IDs in these ranges** (`ip nexthop add
id …`, another routing daemon, orchestration tooling). rustbgpd
adopts objects it finds there across restarts and garbage-collects
the ones nothing references — an unrelated agent's object parked in
the range would be treated as rustbgpd state.

rustbgpd validates the shape of every in-range object it dumps at
startup adoption and during drift recovery (FDB flag, member vs
group structure matching the tag). For an **untracked** in-range object
that does not look like anything rustbgpd writes, it fails closed per ID:
the object is left untouched, excluded from adoption and from every
reap/delete path, its ID is quarantined so the allocator can never hand it
out (and thus never `NLM_F_REPLACE` over it), and the violation is logged
once and counted on the `evpn_foreign_nhid_range_conflicts_total`
Prometheus counter. A nonzero counter means a co-resident writer is
violating this contract — find and remove that writer; the quarantined IDs
are not reclaimed until a daemon restart after the foreign objects are
gone. For a **tracked** ID already installed during this run, drift
recovery treats a shape conflict as drift and attempts to re-install or
replace it (logging `drift: re-installed ...` / `drift: re-added/replaced ...`,
or `drift: re-add ... failed; deferring`) without quarantining the ID.

Note this shape check cannot distinguish a foreign object that is
byte-for-byte identical to what rustbgpd writes; stamping
`nh_protocol` on owned nexthop objects as a provenance marker is a
possible future defense-in-depth, not a substitute for this
contract (any netlink writer can set the same protocol value — it is
provenance, not kernel-enforced exclusivity).

### Operational checks

Before replacing the file, run `sudo rbgp config diff FILE` on your candidate.
Look for `session reset` under each neighbor. For automatic rollback if you
lose access, use [confirmed apply](../../crates/cli/README.md#config-transactions)
instead of a reload.

To change an existing neighbor, edit its `[[neighbors]]` entry in
`/etc/rustbgpd/config.toml`, for example add `hold_time = 30`, and run
`sudo rbgp reload`. `rbgp neighbor ADDRESS add` only adds a neighbor. To see
the effect first, edit a copy and run `sudo rbgp config plan FILE`; it prints
the command that applies the copy.

Replace the config atomically (write a temporary file, then rename it), or
wait for the save to finish before reloading. The daemon rejects changes it
detects during the read, but a paused writer can leave valid, incomplete TOML.

```sh
systemctl status rustbgpd            # is it running?
journalctl -u rustbgpd -f            # follow logs
sudo systemctl reload rustbgpd       # SIGHUP → config reload
sudo rbgp reload                     # SIGHUP, wait, print the outcome receipt
sudo rbgp config last-reload         # outcome of the latest settled reload
sudo rbgp config diff /etc/rustbgpd/config.toml  # installed file vs running config
sudo rbgp prepare-restart && sudo systemctl restart rustbgpd  # request route retention during restart
sudo systemctl restart rustbgpd      # full restart (state drained)
```

If broken TOML caused `rejected_no_effect`, the previous config still runs.
Inspect it with `sudo rbgp config effective` (secrets redacted). [Undo the
file edit](../reference/configuration.md#undo-an-edit-of-the-config-file) before
restarting. For `known_partial`, check [which changes took effect](../reference/operations.md#configuration-reload-sighup)
rather than assuming a rollback.

[Planned restart](../reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors)
explains which neighbors keep the routes and for how long.

## Docker / Docker Compose

A worked starting point at
[`examples/docker-compose/`](../../examples/docker-compose/docker-compose.yml)
brings up rustbgpd alongside an FRR peer that advertises sample
prefixes — no real routers required.

```sh
cd examples/docker-compose
docker compose up -d --build
docker compose exec rustbgpd \
  rbgp -s http://127.0.0.1:50051 neighbor
docker compose down
```

For your own deployment:

- **Image name and command**: published GHCR version tags have **no leading
  `v`**: use `ghcr.io/lance0/rustbgpd:0.90.4`, not
  `ghcr.io/lance0/rustbgpd:v0.90.4`. The older `:0.68.0` image is
  amd64-only; it is not backfilled when a later release publishes multiple
  platforms. The production image runs as uid/gid 999 — pinned in the
  `Dockerfile` runtime stage (`useradd --uid 999 --gid 999` and
  `USER 999:999`), not allocated by the base image, and asserted against
  the built image by the container workflow — and its
  default command is exactly `rustbgpd /etc/rustbgpd/config.toml`. If the config
  is mounted under another container filename, pass that filename explicitly
  after the image, for example `rustbgpd /etc/rustbgpd/router.toml`.

- **Bridge networking and state**: Published ports work for IPv4 peers
  with a TTL of at least 2. This includes iBGP (default TTL 64) and eBGP
  with multihop enabled on the router. For directly connected eBGP or IPv6
  peers, use [host networking](#host-networking-and-privileged-bgp-ports).

  Mount a volume at the daemon's `runtime_state_dir` so the
  GR restart marker and FIB and BLACKHOLE ownership receipts survive container
  restarts. The daemon runs as uid/gid 999 and rewrites its config in
  place, so both host directories must be owned by that uid and the
  config must already exist — the image's default command is
  `rustbgpd /etc/rustbgpd/config.toml` and it will not create one:

  ```sh
  # One-time host prep.
  sudo install -d -o 999 -g 999 /etc/rustbgpd /var/lib/rustbgpd
  docker run --rm ghcr.io/lance0/rustbgpd:latest \
    rustbgpd --init-config edge > config.toml
  # Edit config.toml for your ASN, router ID, peers, and policy.
  sudo install -o 999 -g 999 -m 0600 config.toml /etc/rustbgpd/config.toml

  docker run --rm -d \
    --name rustbgpd \
    --network=bridge \
    --stop-timeout=1920 \
    -v /etc/rustbgpd:/etc/rustbgpd \
    -v /var/lib/rustbgpd:/var/lib/rustbgpd \
    -p 179:179 \
    -p 9179:9179 \
    --ulimit nofile=65536:524288 \
    ghcr.io/lance0/rustbgpd:latest
  ```

  If a host port is already in use, change only the host side of its `-p`
  mapping; the daemon still listens on 179 and 9179 inside the container.

  Mount the directory, not the single file. The daemon persists runtime
  mutations with a temp-file + rename, which fails when the single file is a
  mount point (`it is a mount point, so it cannot be replaced`). With a
  directory mount, both an in-place write and a host-side rename are visible
  inside the container, so a reload sees the new file. With a single-file
  mount, an in-place write is visible, but replacing the host file by rename
  leaves the container reading the old inode.

  Keep the config file readable by uid/gid 999 after an edit or replacement.
  A root-owned `0600` file replacing the host copy makes `rbgp reload` report
  `rejected_no_effect` at `parse.preflight`; keep the file owned by 999 with
  mode `0600`, or readable by group 999.

  Before stopping, follow [Upgrade](#upgrade) with the candidate binaries
  and the mounted directories. Use the running container's `rbgp` for
  preparation (`docker exec rustbgpd rbgp prepare-restart`), then
  `docker stop rustbgpd`, not `rbgp shutdown`. Repeat the offline checks
  before repeating `docker run` with the new tag and the same mounts.
  For a downgrade, choose the [rollback procedure](#rollback) first:
  a kernel route installer going back to 0.90.4 must stop **without**
  preparation.

  Docker sets
  `net.ipv4.ip_unprivileged_port_start=0` inside its default bridge network
  namespace. Port 179 is therefore not privileged there; no capability flag is
  responsible for the bind. Add `NET_ADMIN` only when the container actually
  programs its network namespace.

  The `edge` profile is used because its `runtime_state_dir`,
  `grpc_uds` path, and `0.0.0.0` metrics bind are already the container
  forms. The `lab` profile's `/tmp` state directory and `127.0.0.1` metrics
  bind both need editing first, and so does the `127.0.0.1` metrics bind of
  the `route-server` profile.

### Host networking and privileged BGP ports

Use host networking for directly connected eBGP and for IPv6 peers.
A directly connected eBGP router sends packets with TTL 1 by default, so
the host drops them on the extra hop to the container. On Docker's default
IPv4-only bridge, Docker's proxy accepts IPv6 connections and rustbgpd
sees the proxy's address instead of the peer's.

Host networking is also required when `listen_addresses` names a host or
peering LAN address, a multihop session pins its source address, or the
daemon must program the host network namespace.

Host networking uses the host's low-port setting unless the daemon receives
`NET_BIND_SERVICE` as an ambient capability.

| Docker network mode | Effective `net.ipv4.ip_unprivileged_port_start` | Recipe below can bind `:179` |
|---|---:|---|
| default bridge | `0` in the container namespace | yes |
| `--network=host` | the host value (commonly `1024`) | yes, through ambient `NET_BIND_SERVICE` |

`--cap-add=NET_BIND_SERVICE` is **not sufficient** for a container started
directly as uid 999 in host mode: Docker does not provide that capability as
an ambient capability to the non-root process, so it is unavailable after the
uid 999 exec. The recipe starts the container as root with all Docker
capabilities dropped, then uses `setpriv` to switch to uid/gid 999 and keep
only `NET_BIND_SERVICE` in the inheritable, permitted, effective, bounding,
and ambient sets with `no_new_privs` enabled. This matches the bare-binary
systemd unit's `AmbientCapabilities=CAP_NET_BIND_SERVICE`.

Use exactly one of these deployment paths:

1. If none of the cases above apply, keep the default bridge and published
   ports. The image runs as uid 999.
2. Use `--network=host` with the root-to-uid-999 `setpriv` handover. The
   config and state directories are owned by uid/gid 999, the same ownership
   used by bridge networking:

   ```sh
   sudo install -d -o 999 -g 999 -m 0755 /etc/rustbgpd
   sudo install -d -o 999 -g 999 -m 0700 /var/lib/rustbgpd
   sudo install -o 999 -g 999 -m 0600 config.toml /etc/rustbgpd/config.toml

   docker run --rm -d \
     --name rustbgpd \
     --network=host \
     --user=0:0 \
     --cap-drop=ALL \
     --cap-add=NET_BIND_SERVICE \
     --cap-add=SETUID \
     --cap-add=SETGID \
     --cap-add=SETPCAP \
     --cap-add=DAC_OVERRIDE \
     --stop-timeout=1920 \
     --ulimit nofile=65536:524288 \
     --entrypoint=/usr/bin/setpriv \
     --mount=type=bind,source=/etc/rustbgpd,target=/etc/rustbgpd,readonly \
     --mount=type=bind,source=/var/lib/rustbgpd,target=/var/lib/rustbgpd \
     ghcr.io/lance0/rustbgpd:0.90.4 \
     --reuid=999 --regid=999 --clear-groups \
     --inh-caps=-all,+net_bind_service \
     --ambient-caps=-all,+net_bind_service \
     --bounding-set=-all,+net_bind_service \
     --no-new-privs -- \
     rustbgpd /etc/rustbgpd/config.toml
   ```

The config mount is read-only in this example. To persist runtime mutations
from `rbgp`, mount `/etc/rustbgpd` read-write and keep the directory owned by
uid 999; see the config-directory note below.

The daemon process has exactly `NET_BIND_SERVICE` (`0x400`) in every
capability set and `NoNewPrivs: 1` in `/proc/1/status`. `SETUID`, `SETGID`,
and `SETPCAP` are needed only by the root `setpriv` handover. `DAC_OVERRIDE`
is kept by the root container only so Docker's healthcheck and `docker exec`
can open the uid-999 control socket; the daemon does not retain it.

Do not omit the host state bind. A mounted state directory not owned by uid
999 is unsafe: the runtime-state owner guard treats that mismatch as unsafe
and refuses to start with `refusing to start: runtime_state_dir must be a
directory owned by the daemon user and not group- or world-writable`. A
root-owned `0700` state directory is not traversable by uid 999 and instead
reports `refusing to start: runtime_state_dir ... cannot be used: Permission
denied`. The v0.69.0 and
later images also reject the default gRPC UDS listener at startup. A
uid-999-owned, non-group/world-writable bind mount makes the authority match
the running uid. The socket parent must allow the daemon read/write/search
access, with no symlinks or untrusted writable ancestors; see
[Unix socket path integrity](../reference/security.md#unix-socket-path-integrity).

**Upgrading from the root host-network recipe.** Earlier host-network
guidance required a root-owned state directory and ran the container as root.
The new recipe runs the daemon as uid/gid 999 and restricts the container
filesystem: the config and state directories must be owned by that uid. The
unit file also changed, so replace it before restarting.

The commands below use the default host directories, `/etc/rustbgpd` and
`/var/lib/rustbgpd`. If your environment file sets `RUSTBGPD_CONFIG_DIR` or
`RUSTBGPD_STATE_DIR`, use those host directories in every `chown` instead. A
custom state directory left as root-owned `0700` worked with the old recipe,
but uid 999 cannot open it and the daemon refuses to start. Keep a copy of the
installed unit file if you changed it.

For a systemd-supervised container, follow these steps in order:

1. Stop the service:

   ```sh
   sudo systemctl stop rustbgpd-container
   ```

2. Move the environment file out of `/etc/rustbgpd`, keeping it root-owned:

   ```sh
   sudo install -d -m 0755 /etc/default
   sudo install -o root -g root -m 0644 \
     /etc/rustbgpd/rustbgpd-container.env /etc/default/rustbgpd-container
   ```

3. Remove the old environment file:

   ```sh
   sudo rm /etc/rustbgpd/rustbgpd-container.env
   ```

   Then set `RUSTBGPD_IMAGE` in `/etc/default/rustbgpd-container` to the
   release you are installing. Image tags omit the leading `v`:

   ```sh
   sudo sed -i 's|^RUSTBGPD_IMAGE=.*|RUSTBGPD_IMAGE=ghcr.io/lance0/rustbgpd:<version>|' \
     /etc/default/rustbgpd-container
   ```

4. Give the config and state directories to uid/gid 999. Replace the paths if
   you override them:

   ```sh
   sudo chown -R 999:999 /etc/rustbgpd /var/lib/rustbgpd
   ```

5. Install the new unit file. From v0.89.0 the release tarball carries it at
   `share/systemd/rustbgpd-container.service` (the `.deb` and `.rpm` also ship
   it as documentation at
   `/usr/share/doc/rustbgpd/examples/rustbgpd-container.service`). Extract
   that file from the tarball you are installing and install it; the example
   below uses `rustbgpd-linux-amd64.tar.gz`:

   ```sh
   tmp=$(mktemp -d)
   tar -xzf rustbgpd-linux-amd64.tar.gz -C "$tmp" \
     share/systemd/rustbgpd-container.service
   sudo install -m 0644 "$tmp/share/systemd/rustbgpd-container.service" \
     /etc/systemd/system/rustbgpd-container.service
   rm -rf "$tmp"
   ```

   The source tag remains the alternative: install
   `examples/systemd/rustbgpd-container.service` from a checkout of the
   release tag, or fetch it directly with `<release-tag>` set to that tag:

   ```sh
   curl -fsSL -o rustbgpd-container.service \
     https://raw.githubusercontent.com/lance0/rustbgpd/<release-tag>/examples/systemd/rustbgpd-container.service &&
     sudo install -m 0644 rustbgpd-container.service /etc/systemd/system/
   ```

   If you edited the old installed unit instead of replacing it, change
   `EnvironmentFile=/etc/rustbgpd/rustbgpd-container.env` to
   `EnvironmentFile=/etc/default/rustbgpd-container`; change
   `--user=root` to `--user=0:0` and add `--cap-add=SETUID`,
   `--cap-add=SETGID`, `--cap-add=SETPCAP`, and
   `--cap-add=DAC_OVERRIDE`; then add `--entrypoint=/usr/bin/setpriv` and
   insert `--reuid=999 --regid=999 --clear-groups --inh-caps=-all,+net_bind_service --ambient-caps=-all,+net_bind_service --bounding-set=-all,+net_bind_service --no-new-privs --`
   immediately before `rustbgpd ${RUSTBGPD_CONFIG_FILE}`. Keep any local
   additions such as `NET_ADMIN`/`NET_RAW` in both the `--cap-add` flags and
   all three `setpriv` capability lists as described below.

6. Reload systemd so it reads the replaced unit, then start the service:

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl start rustbgpd-container
   ```

7. Check that the daemon runs as uid/gid 999 and retained only the capabilities
   the recipe grants (default control-plane recipe):

   ```sh
   docker exec rustbgpd sh -c \
     'grep -E "^(Uid|Gid|CapEff|NoNewPrivs)" /proc/1/status'
   ```

   Expect `Uid: 999`, `Gid: 999`, `CapEff: 0000000000000400` (`0x400`,
   `NET_BIND_SERVICE`), and `NoNewPrivs: 1`. Add the `NET_ADMIN` (`0x1400`)
   and `NET_RAW` (`0x2400`) bits if you enabled those recipes below. If it
   does not start, check `journalctl -u rustbgpd-container` and
   `docker logs rustbgpd`.

If you run `docker run` by hand instead of the unit, stop and remove the old
container, run the step 4 `chown` on the host directories you mount, and
start the new
[host-network command](#host-networking-and-privileged-bgp-ports) with the
new image tag; there is no environment file or unit to install.

The same uid-999 ownership then works for bridge and host networking.

The recipe does not change the host's low-port sysctl; if changing
`net.ipv4.ip_unprivileged_port_start` is part of a separately managed host
policy, validate that policy outside this unit.

The command above and the systemd unit below are control-plane defaults. A
configuration that programs the host FIB or interfaces also needs
`--cap-add=NET_ADMIN` on the container and `+net_admin` in all three
`setpriv` capability lists (`--inh-caps=-all,+net_bind_service,+net_admin`,
`--ambient-caps=-all,+net_bind_service,+net_admin`,
`--bounding-set=-all,+net_bind_service,+net_admin`). The daemon's capability
sets then contain exactly `NET_BIND_SERVICE|NET_ADMIN` (`0x1400`); state
ownership stays uid/gid 999.

Interface-only neighbor discovery also needs `--cap-add=NET_RAW` on the
container and `+net_raw` in all three `setpriv` capability lists, even when
`router_advertisements = false`. Its daemon capability sets contain exactly
`NET_BIND_SERVICE|NET_RAW` (`0x2400`). Add both when both apply. Static
link-local neighbors with an explicit address do not need `NET_RAW`.

**Going back to v0.88.0.** The v0.88.0 unit reads the old environment file and
runs the container as root (`--user=root`). It cannot read the uid-999-owned
`0600` config produced by the new recipe and does not use `setpriv`. To revert
a systemd-supervised host-network container:

1. Stop the service:

   ```sh
   sudo systemctl stop rustbgpd-container
   ```

2. Restore the old environment file from the new location and remove the new
   file:

   ```sh
   sudo install -o root -g root -m 0644 \
     /etc/default/rustbgpd-container /etc/rustbgpd/rustbgpd-container.env
   sudo rm /etc/default/rustbgpd-container
   ```

   Then select the v0.88.0 image, or the newer one starts again:

   ```sh
   sudo sed -i 's|^RUSTBGPD_IMAGE=.*|RUSTBGPD_IMAGE=ghcr.io/lance0/rustbgpd:0.88.0|' \
     /etc/rustbgpd/rustbgpd-container.env
   ```

3. Return the config and state directories to root ownership. If the
   environment file sets `RUSTBGPD_CONFIG_DIR` or `RUSTBGPD_STATE_DIR`, use
   those host directories instead:

   ```sh
   sudo chown -R root:root /etc/rustbgpd /var/lib/rustbgpd
   ```

4. Put back the unit file you ran before. If you have no copy, install the one
   from the v0.88.0 source tag (the v0.88.0 tarball has no such file), or
   reverse the line changes in step 5 above (remove the setpriv
   flags/capabilities and `--entrypoint`, set `--user=root`, and point
   `EnvironmentFile` back to `/etc/rustbgpd/rustbgpd-container.env`). The
   stock unit grants only `NET_BIND_SERVICE`. If the daemon programs routes or
   interfaces, or uses interface-only neighbors, add `--cap-add=NET_ADMIN` or
   `--cap-add=NET_RAW` to its `docker run` command again:

   ```sh
   curl -fsSL -o rustbgpd-container.service \
     https://raw.githubusercontent.com/lance0/rustbgpd/v0.88.0/examples/systemd/rustbgpd-container.service &&
     sudo install -m 0644 rustbgpd-container.service /etc/systemd/system/
   ```

5. Reload systemd and start the v0.88.0 image:

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl start rustbgpd-container
   ```

   Check that `rbgp --version` in the container reports 0.88.0 and that the
   daemon runs as uid 0:

   ```sh
   docker exec rustbgpd rbgp --version
   docker exec rustbgpd grep -E "^(Uid|Gid)" /proc/1/status
   ```

   For a manual `docker run` deployment, stop the container,
   run the step 3 `chown` on the host directories you mount, and use the
   v0.88.0 root `docker run` command
   (`--user=root --cap-drop=ALL --cap-add=NET_BIND_SERVICE`, without
   `setpriv`), with the `NET_ADMIN` or `NET_RAW` capability you used before.

### systemd-supervised host-network container

[`examples/systemd/rustbgpd-container.service`](../../examples/systemd/rustbgpd-container.service)
generalizes the host-network recipe above. It keeps `docker run` attached so
the daemon's exit status drives `Restart=on-failure`, maps `systemctl reload`
to SIGHUP, gives Docker the full 32-minute settlement grace and systemd a
33-minute outer margin, and makes the registry pull best-effort so an
explicitly selected cached image remains usable during a registry outage. A
missing or empty `RUSTBGPD_IMAGE` fails closed before any Docker command runs.

Install the unit and its root-owned image environment file after creating the
uid-999-owned config and state directories:

```sh
sudo install -d -o 999 -g 999 -m 0755 /etc/rustbgpd
sudo install -d -o 999 -g 999 -m 0700 /var/lib/rustbgpd
sudo install -o 999 -g 999 -m 0600 config.toml /etc/rustbgpd/config.toml
sudo install -m 0644 examples/systemd/rustbgpd-container.service \
  /etc/systemd/system/rustbgpd-container.service
sudo install -d -m 0755 /etc/default
sudo tee /etc/default/rustbgpd-container >/dev/null <<'EOF'
RUSTBGPD_IMAGE=ghcr.io/lance0/rustbgpd:0.90.4
EOF
sudo chown root:root /etc/default/rustbgpd-container
sudo chmod 0644 /etc/default/rustbgpd-container
sudo systemctl daemon-reload
```

The overridable host defaults are `RUSTBGPD_CONFIG_DIR=/etc/rustbgpd` and
`RUSTBGPD_STATE_DIR=/var/lib/rustbgpd`; both are bind-mounted at their standard
container paths. `RUSTBGPD_CONFIG_FILE=/etc/rustbgpd/config.toml` selects the
file inside the read-only config mount. Put any overrides beside
`RUSTBGPD_IMAGE` in the environment file. `/etc/default/rustbgpd-container`
stays root-owned and outside the uid-999 config directory because it chooses
the image and host bind mounts for the unit that starts as root. An upgrade is
one image-tag edit followed by `systemctl restart rustbgpd-container`. Run
`docker exec rustbgpd rbgp prepare-restart` just before it to let neighbors with
plain graceful restart
[keep the routes](../reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors);
this needs the state directory to survive the restart, as it does here. Version
tags still omit the leading `v`. `RUSTBGPD_IMAGE` must be non-empty and is
required; the unit checks it before its best-effort pull.

The unit deliberately mounts the config directory read-only. Runtime mutation
(`rbgp neighbor <address> add`, policy edits, gNMI `Set`, and `rbgp config apply`) is
therefore excluded: those calls cannot persist and are rejected. Supporting
them requires removing `readonly` from the config bind and keeping the host
directory writable by uid 999; the shipped unit is for externally managed
config plus SIGHUP.

Before the first start, and before restarting after an image or config change,
validate the exact externally managed config directory and selected image
without touching the running container:

```sh
docker run --rm \
  --user=0:0 \
  --cap-drop=ALL \
  --cap-add=NET_BIND_SERVICE \
  --cap-add=SETUID \
  --cap-add=SETGID \
  --cap-add=SETPCAP \
  --cap-add=DAC_OVERRIDE \
  --cap-add=NET_RAW \
  --entrypoint=/usr/bin/setpriv \
  --mount=type=bind,source=/etc/rustbgpd,target=/etc/rustbgpd,readonly \
  ghcr.io/lance0/rustbgpd:0.90.4 \
  --reuid=999 --regid=999 --clear-groups \
  --inh-caps=-all,+net_bind_service,+net_raw \
  --ambient-caps=-all,+net_bind_service,+net_raw \
  --bounding-set=-all,+net_bind_service,+net_raw \
  --no-new-privs -- \
  rustbgpd --check --strict /etc/rustbgpd/config.toml
```

`--cap-add=NET_RAW` and `+net_raw` matter when the config uses interface-only
neighbor discovery: the preflight's `--check` probes a raw socket, and
`--cap-drop=ALL` alone makes it exit 1 there — the same requirement the
daemon's own container run carries for those neighbors (see [interface-only
neighbor privileges](#interface-only-neighbors-opt-in-privilege-drop-in)).
Configs with only statically addressed neighbors can drop `NET_RAW` from a
preflight copy of the recipe. Configs that program the kernel also add
`--cap-add=NET_ADMIN` and `+net_admin` to all three `setpriv` capability
lists. Keep the config and state directories owned by uid 999.

Only enable the service after that check succeeds:

```sh
sudo systemctl enable --now rustbgpd-container
```

The image's declared healthcheck remains active under systemd supervision and
runs `rbgp health --liveness` (gRPC handler liveness, not core-actor readiness)
against the default state-directory UDS. An
`unhealthy` result remains observable with
`docker inspect --format '{{.State.Health.Status}}' rustbgpd`, but Docker health
status does not terminate the attached process and therefore does not drive
systemd's `Restart=on-failure`. Docker's own `--restart=on-failure` also
requires an exit. Without a retry count it can keep retrying a bad config
indefinitely. If the config moves the socket, set `RUSTBGPD_ADDR` for the
container by extending the unit's `docker run` command.

- **File descriptors**: `--ulimit nofile` sets the ceiling. rustbgpd
  raises its soft limit to the hard limit at startup, so the hard limit
  must cover all peer sockets plus headroom for reconnects, listeners, management
  connections and files. The 4,096 floor in `rbgp doctor` is a minimum check.

- **Writable config directory**: mount `/etc/rustbgpd` read-write and
  make it owned by the daemon user (`chown` the host directory to the
  container's `rustbgpd` uid) if you use runtime mutation — `rbgp
  neighbor <address> add`, policy edits, gNMI `Set`, `rbgp config apply`. Config
  persistence rewrites the file with a temp-file + rename, so the
  *directory*, not just the file, has to be writable, and every mutating
  RPC is rejected without it. Mount the directory, not `config.toml` alone:
  a file that is mounted by itself cannot be replaced, so each such change
  fails. On Linux 5.8 or newer the daemon refuses it before it touches a
  neighbor, with `it is a mount point, so it cannot be replaced; mount its
  directory instead of the file`. An older kernel does not report the mount,
  so the change fails only when the file is replaced; the daemon then restores
  the neighbors, whose sessions may have been reset. Mount the directory `:ro`
  only when the config is managed entirely from outside and reloaded with SIGHUP.

- **Settlement fail-stop**: `--stop-timeout=1920` gives the daemon a 32-minute
  Docker stop grace; the shipped container unit's `TimeoutStopSec=33min` is the
  supervisor margin around that operation. A frozen process can consume the
  full grace before Docker kills it. A shorter `docker stop -t` overrides
  the grace and can interrupt settlement. A failure to create the initial
  persistence stage rejects cleanly before runtime mutation. After
  runtime mutation begins, a failed rename is `NotPublished`: only complete
  acknowledged compensation returns cleanly; otherwise known divergence fences
  recovery. A post-rename directory-fsync failure is `PublicationAmbiguous`:
  the complete visible candidate is adopted without rollback, and restart
  selects durable authority. A fenced daemon
  marks readiness unavailable, closes persisted-mutation admission, and exits
  70 within five seconds; a silent owner is fenced at 30 minutes and exits five
  seconds later. This standalone command has no restart policy; use bounded
  supervisor retries and inspect durable config authority before recovery.

- **Health**: the image runs `rbgp health --liveness` every 30 seconds.
  Success means only that the authenticated gRPC handler answered; it does
  not check core-actor readiness, BGP convergence, or forwarding. This is an
  intentional change from the previous image probe, which used `GetHealth`
  and checked core actors. To retain that behavior, start the container with
  `--health-cmd='rbgp health'`. Ordinary `rbgp health` keeps its detailed
  output and readiness behavior. The liveness RPC requires only the `read`
  listener tier; credentials and principal-role checks still apply. Failed,
  refused, or unreachable probes exit non-zero. The default endpoint is
  `unix:///var/lib/rustbgpd/grpc.sock`; set `RUSTBGPD_ADDR` on the container
  if configuration moves it. HTTP `/livez` is also available on the metrics
  listener; `/readyz` retains core-actor readiness checks.

- **Logs**: `[global.telemetry] log_format = "json"` emits structured JSON.
  Bound retention when creating the container, for example with
  `--log-driver=json-file --log-opt max-size=10m --log-opt max-file=3`
  on `docker run`. Add these flags to the container systemd unit's `docker run`
  command too. For Compose, set `logging.driver: json-file` and
  `logging.options: {max-size: "10m", max-file: "3"}` on the service.
  These limits keep approximately 30 MB per container; recreate existing
  containers to apply them. The image cannot configure the host logging
  driver. Forward logs to an aggregator when longer retention is needed.
  Docker's default log mode is blocking: when the log driver stalls, so does
  the container's stdout. The daemon keeps routing and holds up to 8 MiB of
  lines, then drops and
  [counts](../reference/operations.md#grpc-audit-and-resource-guardrails) new
  ones. `--log-opt mode=non-blocking` makes Docker drop them instead, from a
  1 MB buffer by default, and the daemon cannot count those.
  Successful `read` authorization audits are DEBUG; counters and existing
  denied, error, sensitive-read, and mutation audit levels are unchanged.

- **Networking**: Linux FIB integration and BFD require access to the network
  namespace they operate on. For host addresses, use the [host-network
  container path](#host-networking-and-privileged-bgp-ports) above; if the
  configuration also programs the host FIB or interfaces, add its documented
  `NET_ADMIN` flags and capability-list entry. A bridge container affects only
  its own namespace. The interop suite
  runs rustbgpd as a containerlab `kind: linux` node, which is the cleanest
  reference setup for an isolated lab namespace.

## Kubernetes probes

Kubernetes does not run the image's Docker health check; configure
[probes](https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/)
against the telemetry HTTP listener instead. The probes exist only when
`prometheus_addr` is set under `[global.telemetry]` (the `edge` profile binds
`0.0.0.0:9179`). Their status codes and bodies are listed under
[HTTP probes](../reference/operations.md#http-probes).

The Deployment below assumes a ConfigMap named `rustbgpd-config` holds your
`config.toml`. It runs as uid/gid 999 with a read-only root filesystem and a
writable state volume; the init container gives the `emptyDir` the ownership
and mode the daemon requires.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: rustbgpd
spec:
  replicas: 1
  strategy: {type: Recreate}   # an update stops the old pod first; see Pod replacement
  selector:
    matchLabels: {app: rustbgpd}
  template:
    metadata:
      labels: {app: rustbgpd}
    spec:
      terminationGracePeriodSeconds: 1920   # ordinary stops; same as docker --stop-timeout
      securityContext:
        runAsNonRoot: true
        runAsUser: 999
        runAsGroup: 999
      initContainers:
        - name: state-dir
          image: ghcr.io/lance0/rustbgpd:latest
          command: ["sh", "-c", "chmod 0700 /var/lib/rustbgpd && chown 999:999 /var/lib/rustbgpd"]
          securityContext:
            runAsNonRoot: false
            runAsUser: 0
            runAsGroup: 0
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
              add: ["CHOWN"]
          volumeMounts:
            - {name: state, mountPath: /var/lib/rustbgpd}
      containers:
        - name: rustbgpd
          image: ghcr.io/lance0/rustbgpd:latest   # pin a release tag in production
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
              add: ["NET_BIND_SERVICE"]
          ports:
            - {name: telemetry, containerPort: 9179}
            - {name: bgp, containerPort: 179}
          startupProbe:
            httpGet: {path: /livez, port: telemetry}
            periodSeconds: 10
            timeoutSeconds: 1
            failureThreshold: 60   # 10 minutes, the unit's TimeoutStartSec
          readinessProbe:
            httpGet: {path: /readyz, port: telemetry}
            periodSeconds: 10
            timeoutSeconds: 1
            failureThreshold: 3
          livenessProbe:
            httpGet: {path: /livez, port: telemetry}
            periodSeconds: 10
            timeoutSeconds: 1
            failureThreshold: 3
            terminationGracePeriodSeconds: 90   # liveness kills only; Kubernetes 1.25+
          volumeMounts:
            - {name: config, mountPath: /etc/rustbgpd, readOnly: true}
            - {name: state, mountPath: /var/lib/rustbgpd}
      volumes:
        - name: config
          configMap: {name: rustbgpd-config}
        - name: state
          emptyDir: {}
```

**State directory.** `rustbgpd` refuses a `runtime_state_dir` it does not own
or that is group- or world-writable. An `emptyDir` starts as `root:root` with
mode `0777`, and `fsGroup: 999` only makes it `root:999` mode `2777`, so the
init container above sets both. It needs only `CAP_CHOWN`. A pre-owned persistent volume works instead when the state must
survive pod replacement. ConfigMap files default to mode `0644` and are
readable by uid 999. Keep `NET_BIND_SERVICE` to bind port 179 on a normal
cluster; some runtimes, including the kind node, set
`net.ipv4.ip_unprivileged_port_start=0` and hide the requirement.

**Readiness** uses `/readyz` with the Kubernetes defaults: a 10 s period, a
1 s timeout and three failures. `/readyz` answers `200 ready` when the
PeerManager and RIB actors both respond within one 200 ms deadline and the
gRPC server is not in the middle of an in-place restart. It means
the control plane is up and admitting work. It does not mean the daemon has
converged, received any routes, or established any peers; a daemon with zero
Established peers can be ready.

That is deliberate for a route server or reflector. Peers open BGP sessions
to a configured speaker address, not through a load-balanced Service, so
readiness does not steer them toward a healthy replica. If readiness
waited for Established peers, an outage on the peer side would mark every
rustbgpd pod unready at once: the failure would appear to be in rustbgpd,
rolling updates would stall, and restarting the pods could not fix it. Watch
session state through its own signals instead, such as the
`BgpSessionNotEstablished` rule in
[`examples/prometheus/rustbgpd-alerts.yml`](../../examples/prometheus/rustbgpd-alerts.yml).

**Liveness** uses `/livez`. It returns `200 ok` whenever the HTTP listener
accepts a connection and checks no actors. The listener has its own thread,
so `/livez` keeps answering while the daemon's runtime workers are saturated.
It restarts a process that is gone or cannot serve HTTP at all. It does not
restart a daemon whose RIB or PeerManager has deadlocked while the listener
still answers; Kubernetes has no equivalent of the systemd watchdog's
actor check (see [systemd](#systemd)). Alert on that case instead: a
`/readyz` that stays `503`, or
`bgp_readiness_probe_failures_total{reason=~"(peer_manager|rib)_(timeout|unavailable)"}`
still rising after several minutes, means the actors are not answering.

The daemon restarts the telemetry listener's HTTP server in place if that
server crashes, instead of exiting (see
[Metrics/readiness server exits unexpectedly](../reference/operations.md#metricsreadiness-server-exits-unexpectedly)).
A restart gap is at most 10 seconds, under the three consecutive failures
this probe needs, so a server that comes back does not get the pod killed.
A server that can never restart still fails liveness, and Kubernetes then
restarts a daemon whose BGP side was healthy. To let BGP outlive that, point
liveness at something other than this listener or raise `failureThreshold`.

The gRPC server is restarted in place the same way. While it is down
`/readyz` answers `503 not ready: gRPC server is restarting`, so the pod is
unready for the length of the restart; `/livez` is not affected.

Do not point liveness at `/readyz`, with any `failureThreshold`. `/readyz`
fails for conditions that are not a dead daemon:

- The RIB reports its active readiness owner as stalled once it has run
  for 30 seconds, and keeps
  reporting it until the work finishes. The actor is answering and making
  progress the whole time. On a large table that work can outlast any
  threshold chosen in advance; a restart then drops every session and the
  daemon repeats the same work after it comes back.
- Either core actor can miss the 200 ms deadline under heavy load and
  recover on its own.

The Kubernetes documentation warns that
[liveness probes that fail under load](https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/#liveness-probe)
cause restarts that add to the load and can cascade. A restart of a BGP
speaker resets every session it holds, so a liveness probe must fail only
when a restart is the fix.

**Startup.** The listener is bound early, but nothing answers HTTP, not even
`/livez`, until startup wiring has finished and the configured peer roster is
installed, the same boundary as systemd `READY=1`. Until then, probes connect
and time out. The startup probe uses `/livez` for that reason: its first
`200` already means startup finished, and unlike `/readyz` it cannot be held
red by a long RIB unit of work during initial table loading. It holds
liveness off for the 10 minutes the
systemd unit allows (`TimeoutStartSec=10min`). BGP ingress opens at that
boundary, so routes from peers, including full tables, load while the probes
already answer; the startup probe does not need to cover table loading.

**Grace periods.** Set the pod-level `terminationGracePeriodSeconds` to at
least the stop budget described under [systemd](#systemd): an owned
runtime-config mutation can take up to its 30-minute settlement watchdog plus
a five-second grace to finish. During coordinated shutdown `/readyz` returns
`503 not ready: daemon is shutting down`.

A failed liveness probe only starts that same termination. Without a
probe-level override, Kubernetes applies the pod-level grace period to a
liveness kill too, so the time to restart a daemon that stopped serving HTTP
is the detection time plus up to 32 minutes of shutdown. A wedged daemon usually cannot
shut down cleanly: coordinated shutdown waits without a deadline for the
PeerManager to drain its peers, and only a second termination signal skips
that wait. Kubernetes sends one SIGTERM, then SIGKILL when the grace period
ends.

The snippet therefore sets a
[probe-level `terminationGracePeriodSeconds`](https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/#probe-level-terminationgraceperiodseconds)
of 90 seconds on the liveness probe. The Kubernetes documentation supports
the field from 1.25 and marks it stable since 1.28. The shutdown stages that
have deadlines add up to about 75 seconds: a five-second runtime-config
drain, then the
[pre-Cease ceilings](settlement-watchdog.md) of 30 seconds for the warm
checkpoint, 5 seconds for each of two restart-marker writes, 10 seconds for the
EVPN runtime-apply fence and 5 seconds for each of four EVPN actor drains. 90
seconds covers them with headroom if the actors recover.

The 90 seconds is an intentional cap, not an estimate of a clean stop. A
daemon that is still wedged when it expires is killed, and the PeerManager
drain, which has no deadline, is deliberately not waited for. Graceful drain
is moot by then: the process could not answer a plain HTTP request. The systemd path is no gentler: the shipped
unit keeps systemd's default watchdog signal, SIGABRT, which the daemon does
not handle, so a watchdog expiry ends the process without coordinated
shutdown. In either case a runtime-config mutation that was cut short is
reverted or adopted from its durable state on the next start (see
[settlement-watchdog.md](settlement-watchdog.md)). On clusters older than
1.25, the pod-level value applies to liveness kills as well.

**Pod replacement.** With `strategy: Recreate`, an update of the Deployment
stops the old pod before it starts the new one. Do not use the default rolling
update: it runs the old and the new daemon side by side with the same router ID.

`Recreate` covers updates only. If you delete the pod by hand, Kubernetes
[creates the replacement at once](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#recreate-deployment),
while the old daemon can still be shutting down for up to the 32-minute grace
period. To replace the pod without an update, stop it and wait until it is gone:

```bash
kubectl scale deployment/rustbgpd --replicas=0
kubectl wait --for=delete pod -l app=rustbgpd --timeout=33m
kubectl scale deployment/rustbgpd --replicas=1
```

A clean stop sends a Cease and, with Graceful Restart, writes
`gr-restart.toml` to the state directory. A container restart inside the pod
keeps that file. A new pod starts with an empty `emptyDir`, so it does not
announce a restart; use a persistent volume to keep the file across pods.
Routes injected through the API are kept in memory only. After every restart,
the controller must inject them again. List prefixes that must always be
announced in [`[[networks]]`](../reference/configuration.md#networks).

Neighbors are configured with an address, and a new pod gets a new one. Give the
daemon a fixed address, for example with `hostNetwork` on a pinned node. A
neighbor that still uses the old address keeps its stale routes until its timer
ends. Readiness turns green before the first session is up.

## Containerlab quick start

[Containerlab](https://containerlab.dev/) is the easiest way to get a
working rustbgpd ↔ FRR session on your laptop with no real routers.
The simplest topology in the repo is
[`tests/interop/m0-frr.clab.yml`](../../tests/interop/m0-frr.clab.yml)
(abridged below; the file adds the config and start-script binds and the
interface addresses):

```yaml
name: m0-frr
topology:
  nodes:
    rustbgpd:
      kind: linux
      image: rustbgpd:dev
      cmd: sleep infinity
    frr:
      kind: linux
      image: quay.io/frrouting/frr:10.7.1
  links:
    - endpoints: ["rustbgpd:eth1", "frr:eth1"]
```

Bring it up:

```sh
# Build the dev image
docker build --target dev -t rustbgpd:dev .

# Deploy
sudo containerlab deploy -t tests/interop/m0-frr.clab.yml

# Start rustbgpd (the node runs `sleep infinity` until you do)
sudo docker exec -d clab-m0-frr-rustbgpd /usr/local/bin/start-rustbgpd.sh

# Check the session from the FRR side
sudo docker exec clab-m0-frr-frr vtysh -c "show bgp summary"

# More checks: the test driver scripts under tests/interop/scripts/ show
# the typical incantations for FRR vtysh + rbgp gRPC.

# Tear down
sudo containerlab destroy -t tests/interop/m0-frr.clab.yml --cleanup
```

For more topologies (route-reflector, EVPN, FlowSpec, BFD, etc.), see
[`INTEROP.md`](../interop.md).

## Recommended first production-ish topology

The smallest deployment that exercises the full operator loop —
**build → validate → reload → observe** — without depending on more
than one peer. This is your "did I install this correctly" gate before
scaling out.

1. **One rustbgpd instance + one FRR peer** (or any compliant BGP
   peer). Provision the peer first; record its address + AS.
2. **Prometheus scrape on `:9179`.** Add the scrape target in your
   Prometheus config:

   ```yaml
   - job_name: rustbgpd
     static_configs:
       - targets: ["10.0.0.1:9179"]
   ```

3. **Config validation.** Build the config, then:

   ```sh
   rustbgpd --check /etc/rustbgpd/config.toml
   ```

   Run this **every time** before swapping the live config. Validation errors
   name the file and, when possible, mark the problem with carets.

   A check that finds nothing to flag prints `config OK: <file>`. A check
   that flags something still exits 0, but the summary reads
   `config VALID, <n> WARNING(S) — NOT a clean check: <file>` and the
   warnings are framed on stderr above it. Common warnings are: a configured
   eBGP neighbor or dynamic range with no explicit policy in a direction
   (unfiltered when `[global] ebgp_requires_policy` is off, carrying no routes in that
   direction when it is on); an RFC 8212 posture still inherited from legacy
   omission (`rfc8212_secure_default_ready` — set an explicit root
   `config_epoch` plus `[global] ebgp_requires_policy`); an `orr_vantage`
   with no `linkstate`-negotiating neighbor; and, when a gRPC TCP listener
   sets a positive `tls_expiry_warning_seconds`, a TLS certificate whose
   notAfter falls inside that window. None is rejected — a permit-all
   route server is a legitimate configuration — but none should reach
   production unnoticed. The full list is under
   [Starting the daemon](../reference/operations.md#starting-the-daemon).

4. **First start.**

   ```sh
   sudo systemctl start rustbgpd
   journalctl -u rustbgpd -f
   ```

   Watch for the session to reach `Established`:

   ```sh
   rbgp neighbor
   ```

5. **Edit + reload cycle.** Edit a copy of the config, then dry-run
   the diff of the candidate against the current on-disk config
   (`--diff` takes the candidate; the positional argument is the
   config to compare against, default `/etc/rustbgpd/config.toml`):

   ```sh
   cp /etc/rustbgpd/config.toml /tmp/new-config.toml
   $EDITOR /tmp/new-config.toml
   rustbgpd --diff /tmp/new-config.toml /etc/rustbgpd/config.toml
   ```

   When the diff looks right, install the candidate over
   `/etc/rustbgpd/config.toml` before reloading.

   `--diff` calls into the same `ConfigDiff` machinery the reload
   path uses; what it reports is what reload will do. Cross-reference
   against the [reload matrix](../reference/reload-matrix.md) to confirm which
   changes hot-apply and which are restart-required. Apply:

   ```sh
   sudo systemctl reload rustbgpd
   ```

6. **Restart cycle.** Check whether FRR will keep routes before restarting:

   ```sh
   sudo rbgp prepare-restart
   # The FRR neighbor's "Keeps routes" entry must show a time, not "no".
   # Begin the stop within 5 minutes of preparation.
   sudo systemctl restart rustbgpd
   ```

   Compare FRR's routes before, during and after the restart. Check for R=1
   on rustbgpd's next OPEN. The time beside the peer starts at disconnect.
   Check when the session returns and when the expected routes return.

7. **Observability sanity-check.** Read at least one Prometheus counter
   and one neighbor field:

   ```sh
   curl -s http://10.0.0.1:9179/metrics \
     | grep -E "bgp_session_established_total|bgp_messages_received_total"
   rbgp neighbor 10.0.0.2
   ```

If all seven steps work end-to-end, your install is sound. Scale from
there: add more peers, add policy chains, wire BMP / gNMI / MRT
according to your needs.

## Run on an IPv6-only host

Set `[global].router_id` even if the host has no IPv4 addresses. Choose a
stable, nonzero 32-bit identifier unique within the AS and write it as a
dotted quad, for example `192.0.2.17`. It need not belong to an interface.
A [route reflector](../reference/configuration.md#route-reflector-rfc-4456)
also uses dotted quads for `cluster_id` and `ORIGINATOR_ID`. A reflector
with clients at startup defaults to its own router ID for the cluster ID.
For unicast and EVPN reflection, it preserves an existing originator ID
or supplies the originating peer's BGP identifier. You don't configure
an originator address.

Use bare IPv6 addresses for neighbors and `listen_addresses`; add brackets
when you include a port, as in `[::1]:9179`.

For local scrapes, change `prometheus_addr = "127.0.0.1:9179"` to
`prometheus_addr = "[::1]:9179"` in the package starter, the `lab`,
`route-server` and `route-reflector` profiles from `rustbgpd --init-config`, or any
`examples/*/config.toml` that sets it.
Without IPv4 loopback the original bind fails and the daemon exits.
`rustbgpd --check --strict config.toml` validates the address syntax but
doesn't bind it.
The `edge` profile starts on Linux with `0.0.0.0:9179`, but you can't
scrape it over IPv6. For remote scrapes, bind to the daemon's private
IPv6 address instead of loopback. Update the scrape target too.

The default local `rbgp` socket needs neither IP family. For remote
access use an endpoint such as `https://[2001:db8::17]:50051` with
[client credentials](../../crates/cli/README.md#connection-and-authentication).

For link-local gRPC, set `address = "[::]:50051"` in
`[global.telemetry.grpc_tcp]`. The server doesn't accept an interface
name such as `%eth0` in the bind address. This wildcard listens on every
IPv6 address, so require client certificates and restrict access with a
firewall.

On the client, include the outgoing interface in the endpoint, for
example `https://[fe80::17%eth0]:50051`.
`rbgp` drops the zone when it checks the certificate. If the certificate
lists `fe80::17` as an IP address, you don't need `--tls-server-name`.
To verify a DNS name instead, pass it with `--tls-server-name`.

IPv6 transport doesn't restrict the routes a session carries. To exchange
IPv4 routes with IPv6 next hops (RFC 8950), enable both `ipv4_unicast`
and `ipv6_unicast` on the neighbor or peer group. The peer must also
negotiate extended next hop. To exclude IPv4 unicast, configure
`ipv6_unicast` and set
[`disable_ipv4_unicast = true`](../reference/configuration.md#ipv6-only-peering-disable_ipv4_unicast)
on the neighbor or peer group.
For link-local peers, keep the default BGP listeners and specify the
interface on the neighbor, not in `listen_addresses`.

## Config validation workflow

These cover the config lifecycle, from bootstrap to reload:

| Command | What it does |
|---|---|
| `rustbgpd --init-config <lab\|edge\|route-server\|route-reflector>` | Print a curated, commented starter TOML to stdout and exit (file output is not yet supported). `lab` is a minimal single-box profile; `edge` is an eBGP edge skeleton; `route-server` is a self-contained IPv4 two-member skeleton with fail-closed import policy and transparent export; `route-reflector` is the [unicast reflector example](../../examples/route-reflector/config.toml). Every profile uses a mode-`0600` local UDS whose filesystem permissions authenticate access as the implicit `local-operator`, sets `[global] ebgp_requires_policy = true`, and passes `--check --strict` as emitted. Cannot be combined with `--check` / `--diff`. |
| `rustbgpd --check <file>` | Parse + validate; print `config OK: <file>`, `config VALID, <n> WARNING(S) — NOT a clean check: <file>` (warnings framed on stderr; still exit 0), or a validation diagnostic naming the file to fix — with line and carets when a source span is known — and exit 1. Does not start the daemon. The running daemon logs the same config advisories as WARN lines: all of them at startup, and after a SIGHUP reload or API config change is adopted, each advisory that the previous config did not raise. |
| `rustbgpd --check --strict <file>` | The same check, but any warning exits 1 instead of 0 — for CI and deployment gates that must not accept a valid-but-risky config. A clean check still exits 0. `--strict` without `--check` is an error (exit 2). |
| `rbgp policy check [--fail-on-empty] [--deny-lints[=LINT,...]] [-j] <file.rpol>` | Compile a `.rpol` file and run its `test` blocks offline, without a daemon — a CI or editor gate for policy files. Exit 0 = clean, 1 = compile error, 2 = failing test (or no tests under `--fail-on-empty`), 3 = coverage below a requested threshold, 4 = a lint denied by `--deny-lints`. `-j` prints one `rbgp-policy-check/2.0` document with located findings. See [policy check as a CI and editor gate](../../crates/cli/README.md#policy-check-as-a-ci-and-editor-gate). |
| `rustbgpd --migrate-config <pin-legacy\|prepare-secure> --offline [--dry-run] <file>` | Rewrite the RFC 8212 posture representation in place, offline (Linux only). `pin-legacy` writes epoch 1 + explicit `false`. `prepare-secure` writes epoch 2 + explicit `true`. `--dry-run` performs the same validation proof and discards the stage. `--offline` is an operator assertion, not a daemon probe — stop or quiesce the daemon first. |
| `rustbgpd --diff <candidate> [<current>]` | Compare a candidate file against the current on-disk config (`<current>` defaults to `/etc/rustbgpd/config.toml`); print per-section change list with expected reload class and the `SIGHUP reload route`. Exit 0 = no actionable changes, 1 = actionable changes or a refused SIGHUP reload route, 2 = load error. This is a static file-vs-file compare: once the candidate is installed over `<current>`, it reports no changes. To compare against the running daemon's view, use `rbgp config diff`. |
| `rustbgpd --check-mrt <recording> [--json] [<file>]` | Report which recorded BGP messages of each neighbor the config's import side accepts, and why it rejects the others. Import only: no RPKI or ASPA state, prefix limits or export. Exit 0 = ran to the end with at least one configured neighbor evaluated, 1 = config rejected, 2 = bad arguments, damaged file, too many routes, or no configured neighbor evaluated. See [Check a config against recorded routes](offline-import-check.md). |
| `rbgp config diff <candidate>` | Compare a candidate file against the running daemon's config snapshot, with the same reload-class annotations. Run it on the installed file after a reload to see what did not take effect, such as restart-required edits. As with `rustbgpd --diff`, exit 0 = no actionable changes, 1 = actionable changes (including dataset-only reloads or a refused SIGHUP reload route), 2 = error. |
| `rbgp config plan <candidate>`, then `rbgp config apply <candidate> --expected-runtime-snapshot-token <token>` | Check the candidate against the running daemon, then apply it and write it to the daemon's config file. The plan prints the full apply command, which applies the file only as it was planned. The written file has no comments; keep your annotated copy elsewhere. See [Plan and apply](../reference/operations.md#config-diff-dry-run-reload). |
| `rbgp reload` | Reload the edited config file, wait, and print the outcome; the exit status is the outcome. |
| `systemctl reload rustbgpd` (or `kill -HUP $(pidof rustbgpd)`) | The same reload without the wait or the outcome. Live fields hot-apply; restart-required fields are pinned and logged at `ERROR` (the live values are kept). |

`--check --strict` can fail a file that passed on an earlier release, because
releases add warnings, for example for
[settings that cannot take effect](../reference/configuration.md#settings-that-cannot-take-effect).
Run the new binary's `--check` on the file before you upgrade.

The validation pipeline is the same in all three places: TOML parse
→ `validate()` → `ConfigDiff`. A config that passes `--check` will
not error on `--diff`; a `--diff` that loads cleanly and does not report
`SIGHUP reload route: rejected` will not error on reload. A `rejected` route
means the reload would change nothing; split it as the reason says (see
[SIGHUP reload routes](../reference/reload-matrix.md#sighup-reload-routes)).

## Observability

### Prometheus

The exporter binds at `[global.telemetry] prometheus_addr`. The same listener
serves `/livez` and `/readyz` for orchestrators. Key counters operators watch:

- **Session liveness** — `bgp_session_established_total`,
  `bgp_session_flaps_total`, `bgp_messages_received_total`,
  `bgp_messages_sent_total` (all by peer).
- **Loop / leak detection** — `bgp_as_path_loop_detected_total`,
  `bgp_rr_loop_detected_total`,
  `bgp_otc_routes_blocked_total{peer, reason}`
  (RFC 9234 / ADR-0071), `bgp_role_mismatch_total{peer, local_role,
  remote_role}`. Canonical `reason` values are documented in
  `docs/reference/operations.md` ("Ingress rejection / route-leak detection").
- **Route processing** — `bgp_rib_prefixes{peer, family}`,
  `bgp_rib_loc_prefixes{family}`, `bgp_max_prefix_exceeded_total{peer, family,
  stage}`.
- **GR / FIB** — `bgp_gr_active_peers`, `bgp_gr_stale_routes`,
  `bgp_fib_routes_installed_total`, `bgp_fib_kernel_failures_total`.
- **Allocator** — `jemalloc_allocated_bytes`, `jemalloc_active_bytes`,
  `jemalloc_resident_bytes`, `jemalloc_mapped_bytes`. Present in builds
  with the `jemalloc` feature (the published container image and
  release tarballs); refreshed at scrape time. `allocated` is live
  application bytes, `resident` is jemalloc's contribution to RSS —
  a widening gap between the two is retained-but-unused allocator
  memory, the first thing to check before suspecting a leak. This
  jemalloc build takes run-time options from `_RJEM_MALLOC_CONF`, not
  `MALLOC_CONF`; see
  [heap profiling with jemalloc](../benchmarks.md#heap-profiling-with-jemalloc).

**Policy filtering visibility — Prometheus.** `bgp_policy_routes_total
{peer, policy, direction, action}` attributes each import and export
policy evaluation to the decisive member on Deny. A nonempty chain that
completes without rejection uses the bounded
`policy="chain_default_permit"` sentinel; `policy="inline"` remains the
label for an inline Deny or a Permit from an absent / genuinely empty chain.
Initial table dumps, route refreshes, dirty resyncs, and forced outbound
refreshes can increment export counters because they re-evaluate export
policy. Each label identity remains monotonic while its policy/action is
reachable from the installed chain. After a successful policy replacement,
an unreachable identity is retired and goes stale; reinstalling that exact
identity creates a fresh counter starting from zero. Prometheus `rate()` and
`increase()` handle the resulting counter reset.

```promql
# Routes denied by a named filter on each peer's import side:
rate(bgp_policy_routes_total{direction="import", action="deny"}[5m])
```

An operator policy literally named `chain_default_permit` remains ordinary
Deny attribution. The sentinel interpretation applies only when
`action="permit"`.

**Policy evaluation errors — Prometheus.** `bgp_policy_eval_errors_total
{direction, kind}` counts routes denied by the fail-closed evaluation-
error rail (ADR-0103 Decision 4: an action that needs an absent
operand, fuel/loop-cap exhaustion, ...; arithmetic saturates and cannot
fail). These denies also appear in
`bgp_policy_routes_total` as `action="deny"`; this counter separates
"the policy said no" from "the policy is broken". The exception is
`direction="condition"`: a conditional advertisement's `condition_policy`
error denies no route and does not appear in `bgp_policy_routes_total`; it
can leave the condition `unknown`. Any nonzero rate deserves a look. For
`import` and `export` errors, `rbgp policy stats --direction both` names the
failing chain, policy, and term (`eval_errors` count + `last_error` per
chain), and the rate-limited daemon WARN carries the same blame line. For
`condition` errors, `bgp_conditional_advertisement_condition{state="unknown"}`
names the definition, and `rbgp rib --prefix P advertised PEER --explain` for
a route its `advertise_policy` selects names the failing `condition_policy`
and term in the `conditional_advertisement` step.

```promql
# Any policy erroring anywhere is alert-worthy:
sum by (direction, kind) (rate(bgp_policy_eval_errors_total[5m])) > 0
```

**Policy filtering visibility — gRPC scalar aggregates.** `NeighborState`
carries four per-peer running totals to give operators a cheap
sanity-check on the labeled Prometheus counter:

| Field | Direction | Scope |
|---|---|---|
| `import_policy_routes_permitted` | import | Daemon lifetime per neighbor — survives session resets and reconfigures; cleared by daemon restart or neighbor deletion. |
| `import_policy_routes_denied` | import | Daemon lifetime per neighbor — same. |
| `export_policy_routes_permitted` | export | Daemon lifetime per neighbor — same. |
| `export_policy_routes_denied` | export | Daemon lifetime per neighbor — same. |

Both directions keep counting across reconnects, like `updates_*` and
`flap_count`. For a rate or a per-session window, use `increase()` over
`bgp_policy_routes_total`.
The CLI surfaces these in `rbgp neighbor <peer>` as a Policy Stats
block:

```
Policy Stats:
  Import:                 permitted=1247 denied=31
  Export:                 permitted=892 denied=0
```

JSON output (`rbgp --json neighbor <peer>`) carries the same
fields under `import_policy_routes_permitted` / `import_policy_routes_denied`
/ `export_policy_routes_permitted` / `export_policy_routes_denied`,
elided when zero.

### BMP

If `[bmp]` is configured, rustbgpd opens a TCP session to each BMP
collector and exports the selected views (`rib_in_pre`, `rib_in_post`,
`loc_rib`, `rib_out_post`) plus Peer Up / Peer Down
events. Collector edits hot-apply on SIGHUP without restarting the
daemon; `rbgp doctor` reports if a live collector switch is still
pending. See [`CONFIGURATION.md`](../reference/configuration.md#bmp) for
the schema.

### gNMI

The gNMI adapter (ADR-0070) exposes `Capabilities` / `Get` / `Subscribe`
telemetry plus the static numbered-neighbor `Set` subset over the same
sockets as the native API. Native gNMI is registered on
`[global.telemetry.grpc_tcp]` only when native mTLS is configured; the
UDS listener, including the implicit default at
`<runtime_state_dir>/grpc.sock`, serves gNMI unconditionally as a local-only
extension. RFC 7951 JSON encoding. See [`GNMI.md`](../reference/gnmi.md)
for the path namespace and supported mutation leaves.

### CLI introspection

`rbgp` is the operator interface for read queries.

```sh
rbgp neighbor                  # list all neighbors
rbgp neighbor 10.0.0.2         # detail
rbgp neighbor 10.0.0.2 --compare 10.0.0.3  # live update-group relationship
rbgp rib                       # browse Loc-RIB
rbgp bfd                       # BFD sessions (ADR-0067)
rbgp evpn                      # EVPN best routes, all route types
rbgp evpn instances            # local instances and readiness
rbgp top                       # live TUI dashboard
```

Most data-oriented read commands support `--json` for scripting. Commands with
fixed formats, such as `metrics`, `completions`, and `top`, keep their
command-specific output.

For an Established neighbor, `rbgp neighbor <addr>` reports whether the peer
negotiated Route Refresh, Enhanced Route Refresh, and Extended Messages, plus
the directional maximum BGP message size rustbgpd may send (4096 or 65535
bytes). The JSON fields preserve `false` as an explicit negotiated result and
omit values an older daemon did not expose; a missing live-session snapshot is
reported separately by `negotiation_available`.

## Rotate keys or replace a router

### Rotate credentials

Change authentication separately from policy. Keep a working management
path and the old files until you verify the change. Stage complete files
with the [required permissions](../reference/configuration.md#grpc-credential-file-permissions),
then run `sudo -u rustbgpd rustbgpd --check --strict /etc/rustbgpd/config.toml`.
For SIGHUP, run `sudo systemctl reload rustbgpd` and check
[`rbgp config last-reload`](../reference/operations.md#configuration-reload-sighup).
Check the start time, outcome and pending restart fields. `complete` alone
does not prove the other end switched.

| Change | How to activate it | What to check |
|---|---|---|
| Neighbor or peer-group MD5 | Coordinate both ends. SIGHUP rebuilds each affected static session. | Expect a gap even with matching keys. A mismatch prevents reconnect. Check `rbgp neighbor ADDRESS` and the prefixes at both ends. To move a neighbor between MD5 and TCP-AO, restart the daemon. |
| Dynamic range MD5 | Change its group's password and send SIGHUP. The listener switches, but existing sockets keep the old key. | Once the peer is ready, use `rbgp neighbor ADDRESS reset` and have it reconnect. An old session still passing routes proves nothing about the listener. |
| BGP TCP-AO | Install a non-preferred successor on both ends, select it as RNext, then delete the deprecated key. Use a separate SIGHUP per step. The second key needs array tables: change `[neighbors.tcp_ao]`, the form in which the daemon saves a single key, to `[[neighbors.tcp_ao]]`. | Check [live KeyIDs and counters](../reference/operations.md#check-tcp-ao-readiness). At `awaiting_peer`, get traffic on the successor and repeat the identical reload. Wait for `idle` and matching desired/applied generations. Delete only when neither Current nor RNext uses the old key. |
| API token | Replace the file at the same path and send SIGHUP. Supply the new token on the next RPC, even on an open connection. | Try `rbgp --token-file NEW health`, then check that the old token fails. An open watch survives. A refused `RenewLease` does not extend the deadline. |
| API server key, certificate or client CA bundle | Replace files at the same paths and send SIGHUP. Rebuild clients with their new identity and trust roots. | Test fresh connections with both identities. Check [certificate dates and handshake logs](../reference/operations.md#native-grpc-certificate-expiry), not a running `WatchEvents` stream. |
| [RTR](../reference/configuration.md#transport-authentication) MD5 or TCP-AO | Coordinate with the cache and restart rustbgpd. Native RTR uses TCP, not TLS or SSH, and both keys require a numeric `address`. A host-name cache uses the system resolver before each dial and cannot use either key. | Check `rbgp rpki caches` for a new accepted data set and any `Last error` line. A key mismatch prevents the handshake. |

Tested client-side commands for BGP key rotation:

- **TCP MD5:** update the peer password and send SIGHUP on rustbgpd:
  - Nokia SR Linux 26.7.2: `set / network-instance default protocols bgp group <group> authentication password <new>` (then `commit now`)
  - Juniper cJunos Evolved 25.2R1.8-EVO: `set protocols bgp group <group> authentication-key <new>` (then `commit`)
  - FRR 10.7.1: `neighbor <addr> password <new>`
- **TCP-AO planned rotation with Juniper cJunos Evolved 25.2R1.8-EVO** (`hmac-sha-1-96` matching `hmac(sha1)`, with `send-id`/`recv-id` reversed relative to rustbgpd):
  1. Add the successor key with a future `start-time` (receive-only) on Junos (`set security authentication-key-chains key-chain <chain> key <new> secret <secret> start-time <future> algorithm ao ao-attribute send-id <peer-send> recv-id <peer-recv> cryptographic-algorithm hmac-sha-1-96 tcp-ao-option enabled`, then `commit`). Add it as a non-preferred key on rustbgpd and reload.
  2. On rustbgpd, remove `preferred = true` from the old key if it has it, mark that key `deprecated = true` and the successor `preferred = true`, and reload. A key that is both preferred and deprecated fails validation before the reload starts. If the peer has not moved to the successor yet, this valid selection reload reports `awaiting_peer` with desired and applied generations. On Junos, move the successor's `start-time` into the past after the old key's `start-time` (`set security authentication-key-chains key-chain <chain> key <new> start-time <past-after-old>`) and commit. Once BGP traffic uses the new key, repeat the identical reload on rustbgpd and wait for `idle` with matching desired and applied generations.
  3. Delete the old key on rustbgpd and reload, and delete it on Junos (`delete security authentication-key-chains key-chain <chain> key <old>`, then `commit`). In testing, the session stayed Established with zero flaps across all three steps.

For a CA change, first trust both roots on each side that checks the
changing certificates. Reload the server and rebuild client channels.
Switch the leaf certificates and matching keys, preserving the client's
role mapping. Test a new RPC before removing the old roots. Repeat the
reload and client update, then verify that a fresh connection using only
the retired chain fails. Replacing a client certificate alone does not
revoke the old one. Expiry or removal of trust does not end an open TLS
connection. Close existing channels to force a new handshake.

Changing API credential paths or roles requires a restart. A failed
credential reload keeps the old credentials on all listeners. Check for
`parse.preflight` or `grpc_credentials.reload` before retrying. Config
history stores inline keys and file paths, not copies of token or PEM files.
A rollback can fail if a file is missing. It does not publish new file
contents. To revert a file rotation, restore the files and send SIGHUP.

### Replace the machine

If the machine is gone:

1. Keep it off the network: power it off or shut its switch port. Two machines
   with one address break each other's sessions.
2. Install the [package](#debian--rpm-packages) of the same release. An older
   one can [reject the config](#rollback).
3. Before selecting files to restore, check the config path in the backup for
   a `*.commit-confirm-locator.json` file. If it is present, read
   [unconfirmed change](#unconfirmed-change-in-the-backup) first and restore a
   config known to have been accepted, without the locator. If the backup has
   no pending state and you cannot show that the config was accepted, use a
   config you know was accepted. Then copy the files on the
   [backup list](#what-to-back-up) to their old paths. Render generated configs
   again instead.
4. Run `sudo ls /etc/rustbgpd`. If it shows a `*.commit-confirm-locator.json`
   file, stop and read [unconfirmed change](#unconfirmed-change-in-the-backup).
5. For the config and each token and private key, run
   `sudo chown root:rustbgpd FILE && sudo chmod 0640 FILE`.
6. If the address changed, [edit the config](#new-address).
7. Run `sudo -u rustbgpd rustbgpd --check --strict /etc/rustbgpd/config.toml`.
   It finds missing files, unknown fields and exposed secrets.
8. Run `sudo systemctl daemon-reload`, then
   `sudo systemctl enable --now rustbgpd`.
9. Check `sudo rbgp health`, `sudo rbgp neighbor`, `sudo rbgp rpki caches`, and
   the routes at both ends. All routes come from the neighbors again.
10. Have controllers [send all routes and rules again](../reference/api.md#leased-injection)
    (`CheckLiveness.incarnation` has changed). Check them at the receivers.

#### What to back up

First finish any change that `sudo rbgp config status` shows as pending.

- `/etc/rustbgpd/config.toml`. It can hold BGP passwords.
- Every file it names, wherever it is: policies and their imports, datasets,
  tokens, certificates, keys.
- `/etc/systemd/system/rustbgpd.service.d/`, and the input of any tool that
  renders the config.
- Optional, for `rbgp config rollback`: `/var/lib/rustbgpd/config-history/`,
  mode `0700`, owner `rustbgpd`. It can hold passwords too.

Restore nothing else from `/var/lib/rustbgpd`: an old `gr-restart.toml` can
announce a false restart, and the `*-owned.json` files describe the old
machine's kernel ([all files](../reference/operations.md#what-state-persists)).
For IXP Manager, [activate again](../cookbook/ixp-manager-route-server.md#3-activate-atomically)
without the old locks and journals.

#### Unconfirmed change in the backup

The locator file means that `config.toml` still waited for `rbgp config confirm`.
After a file copy, the daemon refuses to start (`v3 commit-confirm boot
authority is invalid or unavailable`). From a disk image, it can put the earlier
config back over a newer one. Without the locator, it runs the unconfirmed
config as final.

So do not just delete the locator. Keep the backup unchanged and install a
config that you know was accepted, without the locator. If the backup contains
the pending state, the config from before the change is
`/var/lib/rustbgpd/commit-confirm-v3-prior.toml` in the backup; otherwise
restore a config you know was accepted.

#### New address

Where they hold the old address, change `listen_addresses` in `[global]`,
`prometheus_addr` in `[global.telemetry]`, `local_ipv6_nexthop` on neighbors
and peer groups, any export-policy `set_next_hop` address that names the old
host, `address` in `[global.telemetry.grpc_tcp]`, and the server certificate.
Update neighbors, firewalls, monitoring and controllers. For IPv6 routes over
IPv4 transport, rustbgpd advertises `local_ipv6_nexthop`; leaving the old
address can leave Established sessions whose routes still point to the lost
host.

For a planned move, freeze config changes, take the backup and keep the old
machine up. Give the new one its own `router_id`. Then:

1. Add the new session on every neighbor before you remove an old one.
   Otherwise clients on separate servers can lose each other's routes while
   both report `Established`.
2. Check that the new machine has all sources and that clients receive the
   expected paths through it.
3. Remove the old sessions one at a time. Check the receivers each time.

#### Only part is lost

- **Only `/var/lib/rustbgpd`:** run `sudo ls /etc/rustbgpd`. If it shows a
  `*.commit-confirm-locator.json` file, the pending prior and metadata were lost
  with the directory and the daemon refuses to start. Do not just delete the
  locator; install a config you know was accepted, without it, as in
  [unconfirmed change](#unconfirmed-change-in-the-backup). Then restore any
  files that the config names there and start the daemon. The config history is
  gone. After a crash without a reboot,
  [routes and links](../reference/operations.md#what-state-persists) that the
  daemon changed in the kernel need cleaning up by hand.
- **Only the config:** do not start the package's example config. The
  `config-history` rows share one sequence across `v2-`/`v4-` payload files and
  `v3-`/`v5-` metadata-only files. A config over 10 MiB produces a metadata-only
  row, and history recording is best-effort, so the highest-numbered `v2-` or
  `v4-` file is a retained recovery candidate, not necessarily the last config.
  Check for newer metadata rows, verify that the candidate is the configuration
  you intend, and remember that it has no policies, datasets, tokens or keys.
  With `jq` installed:

  ```sh
  sudo sh -c 'umask 077; jq -er .normalized_toml "$1" > /root/config.toml' sh FILE
  ```

#### Full or read-only disk

If the daemon cannot stage the config file, it refuses the change and
sessions stay up. If the disk filled **during** a write, do not assume the
old file is still in place. A failure after the rename can leave the new file
in place and [force a restart](../reference/operations.md#runtime-config-settlement-fail-stop).

Check `sudo rbgp doctor` and the daemon log. Free space or restore write
access. Once the daemon answers, run `sudo rbgp config diff /etc/rustbgpd/config.toml`
with your installed file to compare it with the running config. Check
`sudo rbgp config status` for a pending transaction before retrying.

Fix the disk before a planned restart:

- If `/var/lib/rustbgpd` is read-only, the daemon does not start. The journal
  says that the directory is not writable: `Read-only file system`.
- If it is full or read-only, `rbgp prepare-restart` fails and names the error.
  A stop now would make neighbors with plain graceful restart drop the routes.
  Daemons up to v0.90.4 report success all the same.

## Package upgrade and rollback

Keep the current package and a private copy of its working config and
referenced files. Before you [roll back](#rollback), check the intended
config with the **old** binary. A newer daemon can write fields the old
one cannot read.

This is the canonical procedure for the release `.deb` and `.rpm` packages.
The package scripts create the service user and run `systemctl daemon-reload`;
on upgrade they deliberately do **not** stop, start, or restart rustbgpd. An
operator must therefore own the graceful stop and the verification that follows
it. An upgrade over a running daemon leaves the old binary running, and the
package says a restart is required; `rbgp health` reports the version of the
running daemon, not the file on disk.

Ubuntu's `needrestart` restarts services after an upgrade of their package or
libraries, before you can run `rbgp prepare-restart`. Since the release after
v0.90.4, the `.deb` therefore ships `/etc/needrestart/conf.d/rustbgpd.conf`,
which exempts `rustbgpd.service` and `rustbgpd@*.service`. An upgrade from
v0.90.4 installs that file in time. A tarball install does not have it; create
it yourself:

```perl
$nrconf{override_rc}->{qr(^rustbgpd\.service$)} = 0;
$nrconf{override_rc}->{qr(^rustbgpd@.+\.service$)} = 0;
```

Install or extract the new release first and keep the old daemon running. The
new `rbgp` and regenerated client stubs work against the older daemon, but
fields added since that daemon's release are omitted or shown as `null` or `-`.
An RPC the older daemon does not implement returns `UNIMPLEMENTED` if it
passes authorization. Unknown methods require `operator_only`, so a lower
role or listener cap can give `PERMISSION_DENIED` first. The older daemon
can silently ignore new optional request fields, so check response
acknowledgements first.
An older client still works against a newer daemon for the commands it knows,
but it omits fields and columns added after its release and can show older
JSON forms without a warning. The mixed period ends when the new daemon starts.
Until then, use only commands that both versions know.

When comparing reports across the upgrade from v0.90.4 or earlier:

- Use the candidate `rbgp doctor` for config freshness. Clients from
  v0.80 and v0.81 cannot read the fractional timestamp in `config-last-persist`
  from v0.82.0 onward. They can warn about a change the daemon itself saved.

- Some metrics keep their name and labels but count differently. Export
  `bgp_policy_eval_errors_total` includes failures that an update group
  shares, so `BgpPolicyEvalErrors` can fire for an old policy fault. Peer
  identity, retention and missing-policy gauges exist before the first
  session. The CHANGELOG upgrade notes list the other series.
- BMP collectors with `loc_rib` reconnect when the daemon loses a live
  Loc-RIB change. This is not a BGP session flap.
- `GetHealth.total_routes` now counts best routes across all families. The
  old count included only unicast. Use the two unicast `bgp_rib_loc_prefixes`
  series if you need the previous scope.
- A sent NOTIFICATION event, `bgp_notifications_sent_total` and the
  NOTIFICATION part of `bgp_messages_sent_total` now require the writer to
  accept the frame. Failed queue attempts no longer count. This is not a
  delivery receipt. Look for send-hold expiry on session loss instead.
- Session and NOTIFICATION events use `primary` after promotion. An empty
  `old_state` on a `session_state_changed` event marks a promotion snapshot.
  gNMI ON_CHANGE ignores pending candidates.
- For BFD and FIB, `missed_count` counts lost data events before filtering.
  It can combine several gaps and includes events outside your filter.
- Discard rejected-route pages and restart the walk on `ABORTED`. For a
  VPN or labeled family with Add-Path send, single-path export explain
  returns `FAILED_PRECONDITION`. List advertised paths instead.

### Upgrade

When upgrading from v0.90.4 or earlier, a stale neighbor can now report nonzero
lifetime message totals in text and JSON. Use `stale`, not a zero message
count, to detect a missing session snapshot. Pass the address family only
once on VPN, labeled and BGP-LS route listings.

1. Read the target release's CHANGELOG section and verify the downloaded
   package against its release checksum. Across 1.x minor releases, keys in
   the [stable inventory](../reference/v1-stable-surface.json) stay compatible
   except for documented security fixes that require a break. Do not assume
   that guarantee for other keys or for 0.x upgrades.

   If the general FIB installer has a v1–v4 `fib-owned.json`, first start
   v0.87.0, the last release that reads those versions, with the existing FIB
   configuration and runtime state directory. Otherwise the new daemon
   quarantines the receipt and treats the installed routes as foreign.
   The v5 writer shipped in v0.29.0, but later releases could leave older
   receipts untouched when routes stayed the same. After startup, check the
   version in the configured `runtime_state_dir` with `jq -e '.version == 5' fib-owned.json`.
   This works with both indented and compact JSON.
   Resolve any write or verification error in the daemon log before continuing.
2. Extract the package where the service user can run the **new** binary.
   If `/tmp` is mounted `noexec`, first set `TMPDIR` to a suitable directory
   and export it. `chmod` alone cannot override `noexec`. Use the config
   and state paths from the unit's `ExecStart`. The examples use
   `rustbgpd.service`. For `rustbgpd@<handle>`, use `--runtime-state-dir
   /var/lib/rustbgpd/<handle>` and `/var/lib/rustbgpd/<handle>/activation/current/config.toml`:

   ```sh
   candidate_pkg=/path/to/rustbgpd_X.Y.Z_amd64.deb # or the .rpm
   candidate_root=$(mktemp -d)
   chmod 0755 "$candidate_root"

   case "$candidate_pkg" in
     *.deb) dpkg-deb --extract "$candidate_pkg" "$candidate_root" ;;
     *.rpm) rpm2archive - < "$candidate_pkg" | tar -xzf - -C "$candidate_root" ;;
     *) echo "expected a .deb or .rpm" >&2; exit 2 ;;
   esac

   sudo -u rustbgpd \
     "$candidate_root/usr/bin/rustbgpd" --check --strict \
     --runtime-state-dir /var/lib/rustbgpd \
     /etc/rustbgpd/config.toml
   ```

   For a release tarball install, unpack with `tar -xzf "$candidate_tarball" -C "$candidate_root"`
   and run `$candidate_root/rustbgpd` and `$candidate_root/rbgp` (there is no
   `usr/bin/` prefix inside the tarball).

   Fix every error before proceeding. There is no general schema-migration
   tool; make release-note field renames by hand, then repeat the candidate
   check. The one exception is the RFC 8212 posture representation, which
   `rustbgpd --migrate-config pin-legacy|prepare-secure
   --offline [--dry-run] CONFIG_PATH` rewrites in place (see
   [`CONFIGURATION.md`](../reference/configuration.md) → `config_epoch`); stop or quiesce
   the daemon first — `--offline` is an operator assertion, not a daemon probe.
   `--check` validates the candidate and rejects a `--runtime-state-dir`
   path that is a symlink or differs from the configured directory. It does
   not read saved runtime state or the commit-confirm record beside the config.

   For the import explain and rejected-route retention capacity limit, older
   configs with `[policy.explain] cache_size` or
   `[policy.reject_retention] capacity` above 2,097,152 now fail startup and
   reload validation, even if that section has `enabled = false`. Reduce each
   named value to at most 2,097,152, then run the **new** binary's
   `--check --strict` against the edited file before stopping or restarting
   the daemon. The defaults remain 4096 and 1024; zero still acts as one.

   Before any upgrade, use the still-running daemon to run the pre-upgrade
   diagnostic against the file the new binary will boot. The file does not
   select the live daemon. For `rustbgpd@<handle>`, pass the instance's
   endpoint before `doctor`, normally `--addr unix:///var/lib/rustbgpd/<handle>/grpc.sock`.
   For the default unit:

   ```sh
   sudo -u rustbgpd "$candidate_root/usr/bin/rbgp" doctor --pre-upgrade /etc/rustbgpd/config.toml
   ```

   A pending transaction turns the check red. Wait while it applies or an
   automatic rollback is due. With a live confirmation deadline, verify
   the change and run `rbgp config confirm <id>` or `rbgp config abort <id>`.
   After a failed rollback, read `rbgp config status` before trying again.
   If the outcome is ambiguous or the daemon requires recovery, restart
   the **running release** for a boot revert. Do not switch versions yet.
   [Check the outcome](../reference/operations.md#config-diff-dry-run-reload)
   before proceeding. Reconcile any staged config with the result and
   repeat both `--check --strict` and `doctor --pre-upgrade`.

   The check is also red while a runtime-config change is settling, if the
   file and live daemon differ on RFC 8212 epoch or posture, or if evidence
   for any of these checks is unavailable or denied. A separate
   credential inspection can warn even on exit 0. If doctor cannot inspect a
   file, verify its ownership and permissions with an authorized local account
   and test the authenticated connection before stopping. Doctor never confirms, aborts,
   rewrites, or stops anything. The checks run at different times. A transaction
   can start after its status check but before the last check finishes. JSON
   now includes `observation_started_at_unix_seconds`; the existing
   `observed_at_unix_seconds` marks the end of the checks, not an atomic
   snapshot. A known panic report fails doctor (exit 2) even without an
   attachment. An unknown inventory alone warns (exit 0). Check the bundle's
   `sections.crashes` and `sections.session_events` for incomplete evidence.
   Stop the daemon as in step 3 and repeat the offline checks. See
   [the check reference](../reference/operations.md#pre-upgrade-checks).

   When the installed release is v0.64.0 or earlier, also clear retired
   commit-confirm authority first: a locator-free
   `commit-confirm-journal.json` or a retired v2
   `*.commit-confirm-locator.json` must be recovered with exactly rustbgpd
   v0.64.0. Do not proceed while either artifact is present or inaccessible;
   delete one only after proving the transaction terminal and the current
   config intended. v0.65.0 and every later release otherwise refuse boot and
   leave the authority untouched.
3. Check which neighbors must stay down. A restart clears runtime
   `rbgp neighbor <addr> disable`, `rbgp gshut`, max-prefix and session-crash
   latches, and any max-prefix restart countdown. A peer still over its
   limit can reconnect and trip the limit again. Set `admin_down = true`
   in the boot config for each neighbor that must stay down, then repeat
   the preflight checks. Reapply any required drains after startup.

   **Move traffic off this router before stopping a kernel route installer.**
   During the first upgrade from v0.90.4 or earlier, even a prepared stop
   attempts to remove the unicast routes. Some may remain if cleanup times
   out. Plan for an interruption until the new daemon relearns the routes.
   Later [prepared restarts](../reference/configuration.md#prepared-restart)
   can keep them on the same boot.
   If Graceful Restart is off for all neighbors, `prepare-restart` can
   succeed but the daemon writes no restart marker and drains the tables.
   Even with a marker, a prepared stop tries to remove local BLACKHOLE
   discards and EVPN forwarding entries. Make sure the alternate path
   drops the same traffic before you switch.

   Check the **running daemon** version, especially if you have already
   replaced the package. `prepare-restart` requires both daemon and CLI
   v0.90.1 or later. A newer CLI cannot prepare an older daemon. For
   v0.90.0 or earlier, drain traffic first and use
   `sudo systemctl stop rustbgpd` alone. With a running daemon from v0.90.1
   through v0.90.4, check the [state disk](#full-or-read-only-disk) yourself:
   even the new CLI cannot make that daemon test the restart marker.
   On v0.90.1 or later, prepare the restart and confirm the stop:

   ```sh
   sudo rbgp prepare-restart &&
     sudo systemctl stop rustbgpd
   test "$(systemctl is-active rustbgpd)" = inactive
   ```

   `systemctl is-active` prints `inactive` and exits 3 for a stopped unit.
   Test the output: a failed unit can also return 3.
   If `rbgp prepare-restart` fails, the daemon keeps running; fix the cause first,
   for example a [full or read-only disk](#full-or-read-only-disk).
   After restart, check both address families in Linux and verify forwarding
   before returning traffic to this router.

   Run it before each normal restart. Without it, a neighbor with plain
   graceful restart removes the routes on receipt of the shutdown notification.
   Its retry delay and the time to replay the routes determine how long
   they are missing. Even after preparation, a second failure during replay
   can cost routes. Check the neighbor's table before the next stop.
   Leave out `rbgp prepare-restart` when the host is staying
   down rather than beginning its stop within the printed five-minute window;
   that window is time to signal the stop, not time to be back online. See
   [Planned restart](../reference/operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors)
   and [Graceful shutdown](../reference/operations.md#graceful-shutdown-daemon-exit).
   Check the shutdown log for restart-marker errors. If the daemon cannot
   renew the marker before closing sessions, it sends Cease to all neighbors,
   including those with plain GR. With a valid marker and GR enabled, the new
   process can advertise `R=1` while sessions rebuild.
   Families with configured kernel installers (FIB, blackhole discard, EVPN)
   still advertise `forwarding_preserved = false`, while control-plane-only
   families advertise F=1 under the [role rules](../reference/rfc-notes.md#3--graceful-restart-capability).
   This is not a forwarding-continuity guarantee; use a drained route-server
   pair when traffic continuity matters.

   If a configured Graceful Restart neighbor does not come back, End-of-RIB
   toward helpers
   [waits up to 30 seconds](../reference/configuration.md#planned-restart-wait-for-returning-neighbors)
   after daemon start.

   If a controller injects routes that must survive the restart at a GR
   helper (for example blackholes), consider
   [`gr_eor_grace_time`](../reference/configuration.md#planned-restart-end-of-rib-grace-window)
   on that neighbor: End-of-RIB then waits for the controller's replay, up
   to a fixed deadline, instead of leaving with the initial table.

   With the daemon inactive, repeat the checks that only a stopped daemon can
   make authoritative: verify the absence of a config-adjacent
   `*.commit-confirm-locator.json`, make any explicit offline posture correction
   the check called for, then repeat the candidate `--check --strict` from
   step 2 against the final file after every rewrite. The live diagnostic
   observed an earlier instant; these post-stop checks are the ones that hold.
4. Install the already-checked package:

   ```sh
   sudo apt-get install -y -o Dpkg::Options::=--force-confold "$candidate_pkg" # Debian / Ubuntu
   sudo dnf install -y "$candidate_pkg"     # RHEL / Rocky / Alma
   ```

   On Debian and Ubuntu, `--force-confold` keeps a locally modified
   `/etc/rustbgpd/config.toml` without an interactive conffile prompt when the
   new package ships a changed example; without it, a noninteractive run fails
   with "end of file on stdin at conffile prompt". An unmodified file is
   updated to the new package's example.

   Use only the host's package manager. Resolve any installation errors before
   starting. Check the version and the command systemd will actually run:

   ```sh
   dpkg-query -W -f='${Status} ${Version}\n' rustbgpd # Debian / Ubuntu
   rpm -q --qf '%{VERSION}\n' rustbgpd               # RHEL / Rocky / Alma
   systemctl show -p ExecStart -p DropInPaths rustbgpd
   ```

   On Debian and Ubuntu require `install ok installed` with the intended
   version. An unpacked package already reports the new version. Check that
   `ExecStart` uses the intended binary and config. A drop-in can override
   the packaged unit without changing `FragmentPath`.

   The package marks
   `/etc/rustbgpd/config.toml` as `config|noreplace`: a locally modified config
   stays in place. Inspect any replacement candidate reported by the package
   manager before starting (normally `.dpkg-dist` or `.rpmnew`). Recheck
   with the binary, state directory and config from the upgraded unit's
   effective `ExecStart`, including drop-ins. For a named instance, run
   `systemctl show -p ExecStart -p DropInPaths rustbgpd@<handle>`.
   For the default unit:

   ```sh
   sudo find /etc/rustbgpd -maxdepth 1 -type f \
     \( -name '*.dpkg-dist' -o -name '*.rpmnew' \) -print
   sudo -u rustbgpd /usr/bin/rustbgpd --check --strict \
     --runtime-state-dir /var/lib/rustbgpd \
     /etc/rustbgpd/config.toml
   ```

   For a release tarball install, replace the binaries, man pages, completions,
   and unit files from `$candidate_root`, then reload systemd before starting
   and verify `/usr/local/bin/rustbgpd --version`:

   ```sh
   sudo install -m 0755 "$candidate_root/rustbgpd" "$candidate_root/rbgp" \
     "$candidate_root/rs-config-render" "$candidate_root/birdwatcher-adapter" \
     /usr/local/bin/
   sudo install -D -m 0644 "$candidate_root/share/man/man1/rbgp.1" /usr/local/share/man/man1/rbgp.1
   sudo install -D -m 0644 "$candidate_root/share/man/man8/rustbgpd.8" /usr/local/share/man/man8/rustbgpd.8
   sudo install -D -m 0644 "$candidate_root/share/completions/rbgp.bash" \
     /usr/share/bash-completion/completions/rbgp
   sudo install -m 0644 "$candidate_root/share/systemd/rustbgpd.service" \
     "$candidate_root/share/systemd/rustbgpd@.service" /etc/systemd/system/
   sudo systemctl daemon-reload
   systemctl show -p ExecStart -p DropInPaths rustbgpd
   sudo -u rustbgpd /usr/local/bin/rustbgpd --check --strict \
     --runtime-state-dir /var/lib/rustbgpd \
     /etc/rustbgpd/config.toml
   ```

5. Start and verify the installed version and its operator surfaces:

   ```sh
   sudo systemctl start rustbgpd
   sudo systemctl --no-pager --full status rustbgpd
   sudo -u rustbgpd rbgp health
   sudo -u rustbgpd rbgp summary
   ```

   Compare the `Version:` line from `rbgp health` with the version from
   `/usr/bin/rustbgpd --version`. The first reports the running daemon's
   version, the second the binary on disk. They should match after restart.
   For a template instance, check its own socket. For example, run
   `sudo -u rustbgpd /usr/bin/rbgp --addr unix:///var/lib/rustbgpd/rs1-ipv4/grpc.sock health`
   for `rustbgpd@rs1-ipv4.service` unless you configured a different endpoint.
   Wait for every expected session to return to `Established`; `systemd`
   active alone does not prove routing convergence.

   **Before returning traffic after upgrade or rollback**, compare the
   routes with your pre-stop list. Sessions can be `Established` while
   `rbgp rib fib` still says `No general FIB routes`. Run the checks for
   the features you use, substituting your table and VXLAN devices (here
   `vxlan100` for an L2VNI and `vni5000` for an L3VNI):

   ```sh
   sudo -u rustbgpd rbgp fib-table list
   sudo -u rustbgpd rbgp rib fib
   ip -N -4 route show table 1000
   ip -N -6 route show table 1000
   sudo -u rustbgpd rbgp rib blackholes
   ip -4 route show table main type blackhole proto bgp
   ip -6 route show table main type blackhole proto bgp
   sudo -u rustbgpd rbgp evpn instances
   sudo -u rustbgpd rbgp evpn vrfs
   bridge fdb show dev vxlan100
   bridge fdb show dev vni5000
   ip nexthop show
   ip -d neigh show dev vni5000
   ```

   Check the next hops, metrics and protocol numbers in each table.
   After a crash, `restart_hold` means the daemon has not yet confirmed
   the route from replay. Check the [routing rules](../reference/configuration.md#forward-traffic-through-a-table)
   and test both forwarding and discard from the traffic source. For an
   EVPN IP-VRF, check the remote prefixes in its Linux table and test
   traffic in both directions. For each EVPN VXLAN device, compare the
   `extern_learn` rows with those from before the stop: every remote MAC with
   its `dst` VTEP, and on an L2VNI [one zero-MAC flood row](evpn-vtep-troubleshooting.md#bum-traffic-does-not-reach-a-remote-vtep)
   for each remote VTEP. A MAC behind a multi-homed segment can have
   `nhid <group-id>` instead of `dst`. For those rows, find the group in
   `ip nexthop show` and compare the `via` addresses of its members, not the
   IDs; see [multi-homed MACs](evpn-vtep-troubleshooting.md#multi-homed-mac-not-load-sharing-across-alias-vteps).

### Rollback

A rollback is another compatibility migration, not merely a package command.
For `[[fib_tables]]`, read [Rollback with kernel route tables](#rollback-with-kernel-route-tables)
before choosing the stop command.

Read the release notes of both versions; the newer one lists the steps and
limits for going back. Extract the old package as above and
run its `rustbgpd --check --strict` against the intended rollback config before
stopping the current daemon. If the old binary rejects the current config,
restore a version-controlled config known to that release, preflight that exact
file with the old binary, and install it only after the stop.

Canonical persistence omits genuinely optional sections while they remain at
their defaults. This keeps routine runtime changes from adding unused feature
tables to the file. Omitted values use the receiving release's defaults, as
they do in hand-written TOML; this is not a cross-release semantic round-trip
or downgrade compatibility promise. Once a new feature is configured, its
section is retained; renamed fields use the current canonical spelling. An
older binary can therefore still reject a newer persisted config; v0.89.1, for
example, rejects one that contains `retain_pre_policy`. Restoring an
older version-controlled config also discards API-driven changes made since
that saved copy, so reconcile those changes explicitly before the rollback.

Before downgrading, run `rbgp doctor --pre-upgrade <rollback.toml>` with
the intended rollback config (or `rbgp --json config status`). Wait while
an apply or automatic undo is in progress. With a live confirmation deadline,
use `rbgp config confirm <id>` or `rbgp config abort <id>` and recheck. Do not
delete a live locator to force the downgrade. Once the transaction is terminal,
verify that the config-adjacent `*.commit-confirm-locator.json` and the retired
locator-free `commit-confirm-journal.json` are absent. Check again after the
stop. If the locator exists then, start the current release once more so that
it finishes the undo, then repeat these steps. The fixed v3 raw prior
and metadata may remain after a warning-only cleanup failure: once locator
absence is verified they are non-authoritative, and rustbgpd v0.64.0 ignores
those commit-confirm v3-only names. Delete both after stopping the daemon:
newer releases such as v0.89.1 read them, and can then start but
[refuse every confirmed apply](../reference/operations.md#config-diff-dry-run-reload)
while they remain. If the target predates any retained
history format, preserve and move the complete `config-history/` directory
aside after stopping the daemon and before installing the older binary. In
particular, writable downgrade after a config-history v3 row has been published
is unsupported without moving the directory aside: the older writer ignores
v3, can expose stale rows, and may reuse its sequence. There is no
backfill or down-conversion. Re-upgrade fails closed on duplicate sequences or
an over-cap roster; it cannot make an old writer's collisions trustworthy.
Builds that recognize newer-format history rows (see
[ADR-0124](../adr/0124-bounded-config-history-retention.md)) list them as
unreadable and skip recording, with a warning, until they are moved aside.
For example, v0.87.0 preserves v4 and v5 rows but cannot read them or
record more history while they remain in the directory.

Version 0.90.4 can read the history entry but reject the config inside
it. Preview with `rbgp config diff --history N` even if `rbgp config history`
lists the entry as eligible. An error about a missing or changed external
source can also mean that the entry uses a newer setting such as
`[[fib_tables]].protocol` or `[[fib_tables]].policy`. In that case
0.90.4 exits 2 even if no external file changed. Use the saved, checked
config instead.

For a rollback to v0.64.0 that needs an epoch-aware config converted, v0.83.0
was the last release with the Linux `downgrade-v0.64` action. Extract both
release binaries. After settling pending transactions and stopping the daemon,
run the v0.83.0 binary on a copy of the config alongside the original so
relative paths resolve from the same directory:

```sh
/path/to/v0.83.0/rustbgpd --migrate-config downgrade-v0.64 --offline \
  --validator /path/to/v0.64.0/rustbgpd /etc/rustbgpd/rollback.toml
```

This converts only the RFC 8212 posture and preserves its effective boolean.
If either release rejects the config, use a saved v0.64.0 config and reconcile
later changes. Run the v0.64.0 binary's `--check --strict` on the rollback
file before installing it.

When rolling back to v0.80.0 or v0.80.1, drain traffic first if any
Graceful Restart neighbor will stay down, including one with `admin_down`.
With a valid restart marker those releases can defer route selection until
the restart window expires, even for sessions that have come back up.
From v0.81.0 only neighbors that re-establish can hold selection.

**Going back to v0.90.4 or earlier with kernel route tables?** Skip the
stop commands here. Use [the kernel rollback steps](#rollback-with-kernel-route-tables),
then continue with the offline checks.

Otherwise, prepare the **running** daemon as in upgrade step 3.
A plain Graceful Restart neighbor drops
routes on an unprepared stop. Use the running release's CLI even when the
rollback target lacks `prepare-restart`. If preparation fails, resolve the
error before stopping.
Allow time for installation and reconvergence within the shortest printed
retention time.

If the running release is v0.90.0 or earlier, the target cannot read the
restart marker, or the work will outlast that time, drain traffic first
and use `sudo systemctl stop rustbgpd` alone in place of the first command
below. Check the stopped daemon's transaction files as above before installing.

```sh
sudo rbgp prepare-restart && sudo systemctl stop rustbgpd
test "$(systemctl is-active rustbgpd)" = inactive
```

Continue only if the service is inactive and the offline checks passed.
Remove the retired v3 files as described above. Preserve and move
`config-history/` aside if the target cannot read it. Install the previous
package with the command for your distribution:

```sh
previous_pkg=/path/to/rustbgpd_W.X.Y_amd64.deb # or the .rpm
sudo apt-get install -y --allow-downgrades -o Dpkg::Options::=--force-confold "$previous_pkg" # Debian / Ubuntu
sudo dnf downgrade -y "$previous_pkg"                     # RHEL / Rocky / Alma
```

On Debian and Ubuntu, `--force-confold` keeps a locally modified
`/etc/rustbgpd/config.toml` without an interactive conffile prompt, as in the
upgrade step. For a release tarball rollback, extract the previous tarball and
install its binaries, man pages, completions, and `share/systemd/rustbgpd{,@}.service`
unit files as in upgrade step 4, then run `sudo systemctl daemon-reload`.

Inspect any `.dpkg-dist`/`.rpmnew`, install the preflighted compatible config,
then repeat the start and verification commands from the upgrade procedure.
Because systemd's `StartLimitBurst=5` in `StartLimitIntervalSec=10min` counts
planned starts as well as failure restarts, rapid upgrade/rollback/re-upgrade
restarts inside ten minutes can hit `start-limit-hit`; run
`sudo systemctl reset-failed rustbgpd` before `sudo systemctl start rustbgpd`
if that happens.
A binary that predates GR marker v3 rejects the v3 marker and cold-starts
without restarting-speaker mode. Do not count on peer route retention across
that boundary; drain the route-server member of a redundant pair first when
continuity matters.

#### Rollback with kernel route tables

Use these steps when a router with `[[fib_tables]]` goes back to v0.90.4 or
earlier. They replace the stop commands above. The other rollback steps and
checks still apply. Without `[[fib_tables]]`, prepare the stop as usual.

**Move traffic away first.** Expect a gap until the older daemon relearns
routes. Plain Graceful Restart neighbors drop this router's routes on an
unprepared stop.

For BLACKHOLE discards or EVPN, go beyond `rbgp health` in step 2.
Wait for the expected routes to return before step 3. A stop can leave
entries from the crashed process that the new process has not yet claimed.
Check them separately from the unicast tables in step 4. Keep
`blackhole-owned.json` in the state directory. If the rollback turns
off discards, [check for leftover rows](../reference/configuration.md#honor_blackhole--rfc-7999-receiver-scoping)
before starting the older daemon.

Do **not** prepare this stop. Version 0.90.4 ignores `fib-owned.json.delta`.
It can recover matching routes from a v5 receipt, but quarantines a v6
receipt as a whole, even for routes with protocol 186. After a successful
drain, 0.90.4 can still log `quarantined stale general FIB owned-state`
with `unsupported_version` and move an empty v6 receipt to
`fib-owned.json.stale`. Use the kernel checks below to verify the drain.
See [which receipt
version the daemon writes](../reference/configuration.md#changing-the-route-protocol).

When preparing the **rollback file**, leave out `protocol` (even 186),
`policy`, `resolve_via_table`, `allow_default_route` and `preferred_sources`
on every `[[fib_tables]]` entry. Version 0.90.4 rejects them
and may report only the first one. Removing `policy` can install routes
the filter rejected. Restore the old restrictions if they still admit
only the intended routes. Otherwise omit that table. Do not remove the
filter from the running table as an intermediate step.

Version 0.90.4 also rejects `table_id = 254`: omit that entry, or give it a
table of its own. Omit entries and neighbors with `vrf`, too.

1. Write down every combination of `table_id`, `metric` and `protocol` used
   since the upgrade, also for tables you removed (protocol 186 if you never
   set one). Keep the configuration, the state directory and the installed
   package as they are for now.
2. The newer version must do the last stop. If it is not running, start it,
   no matter how it stopped:

   ```sh
   sudo systemctl start rustbgpd
   sudo -u rustbgpd rbgp health
   ```

   Continue when `rbgp health` answers. If the journal says
   `Start request repeated too quickly`, run
   `sudo systemctl reset-failed rustbgpd` and start it again. If this version no longer starts, use
   [the cleanup below](#remove-leftover-kernel-routes).
3. Stop it without preparation. The first command cancels any earlier
   `prepare-restart`:

   ```sh
   sudo rbgp prepare-restart --cancel &&
     sudo systemctl stop rustbgpd
   test "$(systemctl is-active rustbgpd)" = inactive
   ```

4. Check both address families. Repeat this for every combination from step 1,
   with your own values for 1000, 186 and 200:

   ```sh
   ip -N -4 route show table 1000 proto 186 metric 200
   ip -N -6 route show table 1000 proto 186 metric 200
   ```

   No routes may be listed. `FIB table does not exist` also means that
   the table is empty (the command exits non-zero in that case). The daemon
   spends at most 90 seconds on removing routes. If
   [cleanup](../reference/configuration.md#shutdown-and-table-retirement)
   timed out, repeat steps 2 to 4: start the daemon again, then stop it.
   For routes that persist, check
   [ownership](#remove-leftover-kernel-routes) before deleting anything.
5. Do the offline checks described under [Rollback](#rollback). Then install
   the older package and the preflighted rollback config, and start the daemon.
   If systemd refuses the start, run `reset-failed` as in step 2.

##### Remove leftover kernel routes

If you start the old daemon with routes it cannot recover, a withdrawn
route can keep forwarding or a changed route can retain its old next hop.
For prefixes the daemon wants to install, check `rbgp rib fib --state rejected`
for `foreign_route_exists`.

To remove them, stop the daemon with `sudo systemctl stop rustbgpd`. Then run the
check from step 4 again. What it still lists is left over, or belongs to another
program that uses the same table, protocol **and** metric. FRR also uses
protocol 186 for BGP routes. If you are sure that no other program does, delete
them for every combination from step 1:

```sh
sudo ip -4 route flush table 1000 proto 186 metric 200
sudo ip -6 route flush table 1000 proto 186 metric 200
```

Always give all three values. Without `metric`, the command also deletes other
programs' routes with that protocol.

If another program shares all three, do not flush. Delete a single route only if
both of these are true:

- The other program confirms that the route is not its own.
- rustbgpd's latest record names the route, with the same protocol and next
  hops (no `protocol` in the record means 186). Look for the table, metric and
  prefix in `fib-owned.json.delta` first. Its last entry for them replaces the
  one in `fib-owned.json`. If that entry has neither `previous` nor `attempted`,
  rustbgpd no longer owns the route: leave it. Ignore the delta if its
  `base_generation` differs from the one in `fib-owned.json`. For a VRF,
  use `fib-owned-vrf-NAME.json` and its own delta instead.

A `.stale` copy is not proof. It can name routes that rustbgpd gave up and
another program installed since. Use it only to find routes to ask about.

Run the check again. When nothing of rustbgpd's is left, continue with step 5,
or start the older daemon if it is already installed.

### Persistent state on disk

Runtime state lives in `runtime_state_dir` (default `/var/lib/rustbgpd`). The
v3 commit-confirm locator instead lives beside the lexical launch config so
startup finds the sole pending authority before trusting candidate contents.

Give each live daemon its own writable config path and `runtime_state_dir`.
While confirmation is pending, restart with the same launch path. Do not
switch a parent symlink to another generation: the daemon would look for
the locator in the new directory.

| Path | Purpose | Survives restart |
|---|---|---|
| `gr-restart.toml` | Graceful Restart coordination marker. With GR enabled, the daemon attempts to write it at shutdown. A valid, unexpired marker allows the next process to set the R-bit in OPEN. | Yes |
| `gr-loss-ipv4.toml`, `gr-loss-ipv6.toml`, `gr-loss-evpn.toml`, `gr-loss-vpn.toml`, `gr-loss-{ipv4,ipv6}-vrf-NAME.toml` | Address families whose forwarding ended with an earlier stop or cleanup, and until when a neighbor may hold the old routes. Written only if the daemon forwarded for the family. If deleted: if the table, EVPN instance or VRF is also gone from the config, the next OPEN claims that forwarding survived. | Yes; removed by the first start after their time |
| `gr-restart-check.toml` | `prepare-restart` tests whether it can write a marker. This file cannot activate Graceful Restart. | Normally removed after the check |
| `stream-plan-v1/` | Private folder for the candidates of `rbgp config plan` and `rbgp config apply`, each in a file that is unlinked before it is written. A crash can leave an empty `.candidate-*` file, which is never read. | Yes, but plan tokens do not; created again at start if missing |
| `warm-bundle-v1/` | Optional owner-private shutdown checkpoint (`manifest.json` plus a content-addressed MRT artifact). Published only when `warm_cache_checkpoint_on_shutdown = true`; not restored on startup. | Yes |
| `<runtime_state_dir>/commit-confirm-journal.json` | Retired locator-free v1/v2 authority; secret-bearing normalized TOML. Its presence makes v0.65.0 and every later release refuse boot untouched. | Until recovery with rustbgpd v0.64.0 or operator-proven terminal deletion |
| `<runtime_state_dir>/commit-confirm-v3-prior.toml` | Fixed v3 raw accepted prior; secret-bearing normalized TOML. Published first. | Until terminal cleanup; safe residue may remain |
| `<runtime_state_dir>/commit-confirm-v3-metadata.json` | Fixed confidential provenance, digest, and file-identity metadata; no raw TOML. Published after the raw prior. | Until terminal cleanup; safe residue may remain |
| `<absolute lexical config path>.commit-confirm-locator.json` | Confidential paths/digests and sole v3 pending boot authority; no raw TOML. Published last and checked before candidate contents. | Until durable unlink and parent sync make the transaction terminal |
| `<recorded config target>.unconfirmed-<16 hex digits>` | Unconfirmed config that a boot revert moved aside; can hold secrets. The daemon never deletes it. If deleted: only that copy is lost. | Yes |
| `config-last-persist` | Modification time of the config file when the daemon last read or wrote it. Only `rbgp doctor` reads it. If deleted: `rbgp doctor` compares with the daemon's start time and can report the daemon's own config write as an outside change, until the next start, reload or config write creates the file again. | Yes; rewritten at start |
| `config-history/*` | Last 20 owner-private JSON rows for `rbgp config history`; newest is index 0. v2/v4 payloads retain secret-bearing TOML up to 10 MiB and hash external sources without archiving them. Rollback requires matching live sources. Larger snapshots get v3/v5 metadata rows (at most 64 KiB) without payloads, source rosters or rollback capability. v4/v5 add the recorded principal. History is independent of commit-confirm recovery. Retired TOML files are ignored and retained. | Yes |
| `fib-owned.json`, `fib-owned-vrf-NAME.json` | [Unicast FIB ownership record](../reference/configuration.md#kernel-route-records). Keep each with its own delta. The following suffixes apply to both. | Yes |
| `fib-owned.json.delta` | Changes since the full receipt. See [rollback with kernel route tables](#rollback-with-kernel-route-tables). | Until the next full receipt |
| `fib-owned.json.delta.stale` | Changes set aside at startup. Diagnostic only. | Yes; replaced by the next one |
| `fib-owned.json.stale` | Receipt set aside or copied during [recovery](../reference/configuration.md#recovering-kernel-routes). Diagnostic only. | Yes; replaced by the next one |
| `srv6-v1-*`, `srv6-encap-v1-*` | Ownership of local service SIDs and imported VPN routes. Keep the same state directory after a crash. [Check cleanup before rollback](srv6-vpn-edge.md#check-readiness-and-recovery). | Yes, if cleanup did not finish. Records from a previous boot can suppress the VPN forwarding-state bits |
| `blackhole-owned.json` | Exact BLACKHOLE prefix authority. Mode `0600`; adoption and deletion require this receipt plus the kernel marker. | Yes |
| `evpn-core-isolation-owned.json` | Links that an EVPN [core-isolation hold](../reference/configuration.md#evpn_core_isolation) took down; removed when none is left. If deleted while the daemon is stopped: nothing raises links that are still down, so raise them by hand. An unreadable receipt is left untouched and no link is changed: stop the daemon, raise any links it held by hand, keep or move the damaged file aside, then restart or rerun the release helper. | Yes, while links are held |
| `evpn-core-isolation-owned.json.lock` | Empty lock that keeps the daemon and `rustbgpd --release-core-isolation` apart; that command, which the host systemd units run after every stop, also creates it. Created again when needed. Delete it only while neither the daemon nor that command runs; otherwise two of them can change the links at the same time. | Yes |
| `events.db`, `events.db-wal`, `events.db-shm`, `events.last_id`, `events.db.stale*` | Left behind by the removed durable event history. Current releases never open them; delete them after upgrading. Settle any pending commit-confirm with the previous release first (`rbgp config confirm` or `rbgp config abort`): a retained prior that still holds `[event_history]` stops the upgraded daemon at startup with "v3 commit-confirm boot authority is invalid or unavailable". To recover, reinstall the previous release and start it (its boot recovery restores the prior and ends the transaction), remove the section, then upgrade again. | Not used |
| `crash/panic-*.toml` | Panic reports (message, location, thread, binary version, timestamp; never environment or arguments), written through a temporary file and renamed into place. Write-only; the newest 10 are kept, and `rbgp doctor` includes them in support bundles. An interrupted write can leave a `panic-*.toml.tmp` file, which retention and `rbgp doctor` ignore. | Yes |
| `grpc.sock` | Default gRPC UDS endpoint at `<runtime_state_dir>/grpc.sock`; enabled unless `[global.telemetry.grpc_uds]` overrides the path or sets `enabled = false`. | Recreated on start |

Stop the daemon before deleting `blackhole-owned.json`; deletion intentionally
preserves all surviving marker rows as foreign. Never share `runtime_state_dir`
between live instances, and do not downgrade to marker-only adoption without a
drain plan.

The lexical config, metadata, and raw-prior paths resolve to absolute
identities. A writer or present pending object requires daemon-owned real
parents that are not group- or world-writable; locator absence carries no
authority or ordinary-startup storage requirement. Pending and staging files
must be daemon-owned regular files with mode `0600`; symlinks and special files
fail closed. Locator unlink plus parent `fsync` is terminal; only subsequent
verified metadata/raw cleanup and pending-directory `fsync` are warning-only.

Production reads and writes v3. Retired v1/v2 authority refuses boot untouched;
finish it before upgrade or recover with rustbgpd v0.64.0. Offline `--check`
does not inspect this runtime state. Before downgrade, finish or abort v3 and
never delete its live locator manually.

The daemon rebuilds the BGP RIB from peer announcements. This is separate
from [keeping routes in Linux](../reference/configuration.md#start-after-a-crash).
The optional shutdown checkpoint contains
only eligible post-import-policy Adj-RIB-In views for future use; Loc-RIB,
Adj-RIB-Out, and policy evaluation state are not checkpointed, and the current
startup path loads none of it. Check forwarding as peers reconnect.

The config file itself is mutable across runs: neighbor add/delete
operations via gRPC persist back to the config file (see
[`CONFIGURATION.md`](../reference/configuration.md) → "Config Persistence").

### Bounded family reads

The seven whole-table family reads are removed; a current daemon answers each
with `UNIMPLEMENTED`. Replace them as follows. In every replacement, the old
`peer_filter` becomes `source_peer_filter`, and the VPN and labeled string
`afi_safi` becomes the typed `AddressFamily`.

| Removed method | Replacement |
|---|---|
| `ListVpnRoutes` | `ListVpnRibRoutes` with `view = BEST` |
| `ListLabeledRoutes` | `ListLabeledRibRoutes` with `view = BEST` |
| `ListRtcRoutes` | `ListRtcRibRoutes` with `view = BEST` |
| `ListBgpLsRoutes` | `ListBgpLsRibRoutes` with `view = BEST` |
| `ListEvpnRoutes` | `ListBestEvpnRoutes`; select each of Types 1–5 separately for the scoped EVPN role |
| `ListTopologyNodes` | `ListOrrTopologyNodes` |
| `ListTopologyLinks` | `ListOrrTopologyLinks` |

The methods were deprecated outside v1 with a note that none would be
removed. That note is withdrawn: they are removed before the v1 freeze, after
four minor releases but before 90 days, and the removal waives the 90-day half
of that notice. Plain CLI JSON arrays keep their shape; `rbgp` already builds
them from the bounded pages, in the pages' key order. Use `rbgp` v0.83.0 or
later against this daemon. In v0.80.0 through v0.82.0, `rbgp evpn`,
`rbgp evpn diagnose` and `rbgp rib vpn|labeled|rtc` call removed methods
and get `UNIMPLEMENTED`. Contrary to the v0.86.0 upgrade note, those clients
already use bounded reads for `rbgp rib bgpls` and `rbgp topology nodes|links`.

Follow `next_page_token` until it is empty. A continuation walks the live
table, not a snapshot: a table change between pages does not cause `ABORTED`.
Advertised VPN and EVPN pages can still return `FAILED_PRECONDITION` during
outbound admission or recovery.
Page size 0 defaults to 100; values above 1000 clamp to 1000. A daemon older
than the bounded methods returns `UNIMPLEMENTED` for them, so check server
support before switching automation. See the
[family page contract](../reference/api.md#bounded-vpn-labeled-rtc-bgp-ls-and-evpn-best-pages)
for view, filter and peer semantics. Clients using additive EVPN peer filters
must also verify the documented response acknowledgement before using rows.

## Sample profiles

Copy the closest match from [`examples/`](../../examples) and adapt it to your network.

| Profile | File | Use case |
|---|---|---|
| Minimal | [`examples/minimal/config.toml`](../../examples/minimal/config.toml) | Single eBGP peer; dev-friendly, state in `/tmp`. |
| IX route server | [`examples/route-server/config.toml`](../../examples/route-server/config.toml) | RPKI, Add-Path, dual-stack, per-member policy chains. |
| Route reflector | [`examples/route-reflector/config.toml`](../../examples/route-reflector/config.toml) | IPv4/IPv6 unicast reflector: client peer group, dynamic client range, non-client peer, Add-Path send, GR/LLGR. |
| MANRS IXP Action 1 | [`examples/manrs-action1/config.toml`](../../examples/manrs-action1/config.toml) | Route server with RPKI-invalid rejection and IRR-derived member filtering; walkthrough in [`cookbook/manrs-ixp-action1.md`](../cookbook/manrs-ixp-action1.md). |
| Fabric edge / Linux FIB | [`examples/linux-edge-fib/config.toml`](../../examples/linux-edge-fib/config.toml) | FIB integration on configured unicast tables; ECMP, weighted multipath. |
| EVPN VTEP leaf | [`examples/evpn-vtep-leaf/config.toml`](../../examples/evpn-vtep-leaf/config.toml) | Bidirectional VTEP: kernel FDB → Type 2 origination. |
| Route reflector, all families | [`examples/rr-all-families/config.toml`](../../examples/rr-all-families/config.toml) | IPv4, IPv6, VPN, EVPN and route target constraint in one client peer group. |
| EVPN RR fabric | [`examples/rr-evpn-fabric/config.toml`](../../examples/rr-evpn-fabric/config.toml) | Route Reflector mode, stateless EVI (no `[[evpn_instances]]`). |
| Route collector | [`examples/route-collector/config.toml`](../../examples/route-collector/config.toml) | Passive listener, MRT dumps, BMP export. |
| FlowSpec controller | [`examples/flowspec-controller/config.toml`](../../examples/flowspec-controller/config.toml) | gRPC-driven IPv4/IPv6 FlowSpec origination to border routers over FlowSpec-only iBGP sessions. |
| VPN FlowSpec controller | [`examples/vpn-flowspec-controller/config.toml`](../../examples/vpn-flowspec-controller/config.toml) | gRPC-driven IPv4/IPv6 VPN FlowSpec origination; RD and RT are supplied per rule. |
| DDoS mitigation | [`examples/ddos-mitigation/config.toml`](../../examples/ddos-mitigation/config.toml) | FlowSpec injection + RTBH (RFC 7999 BLACKHOLE). |
| Hosting provider | [`examples/hosting-provider/config.toml`](../../examples/hosting-provider/config.toml) | iBGP injector for customer-prefix automation. |
| Docker Compose | [`examples/docker-compose/`](../../examples/docker-compose/docker-compose.yml) | Quick-start with an FRR peer (gRPC on TCP). |

Each config profile validates with `rustbgpd --check` out of the box; the
Docker Compose quick-start validates inside its container after copying the
test-only token. Edit the AS, addresses, and TLS material before deploying.

## Security checklist

See [`SECURITY.md`](../reference/security.md) for the full posture document. The
short version for first deployment:

- **Bind addresses.** `prometheus_addr`, `grpc_tcp.address`, `grpc_uds.path`
  default to listening on what the config says. Don't expose the
  Prometheus or gRPC endpoint to untrusted networks without
  authentication.
- **gRPC.** Use mTLS in production. Set `[security.grpc] enforcement = "tier"`
  and map principals to roles under `[security.grpc.roles]`
  (`observer` / `automation` / `operator`) per
  [`SECURITY.md`](../reference/security.md); the per-method tier matrix itself is
  compiled into the daemon (`crates/api/src/authz.rs`), not configured
  per-tier in TOML. UDS with a restrictive `mode`
  is fine for single-host operator access.
- **BGP authentication.** TCP-MD5 (RFC 2385) and TCP-AO (RFC 5925) are
  both supported. TCP-AO is preferred and needs mainline Linux 6.7 or newer,
  or a downstream kernel with TCP-AO backported, built with
  `CONFIG_TCP_AO=y`; see ADR-0062.
- **RPKI cache transport.** RTR (RFC 8210) sessions are TCP with optional
  per-cache `md5_password` or `tcp_ao` authentication; they are never
  encrypted. Set a key when the cache supports one; otherwise run caches on
  loopback or a trusted segment, or tunnel the session (WireGuard, an SSH or
  stunnel forward). A host-name cache resolves the name with the system
  resolver before each connection attempt, and cannot use `md5_password` or
  `tcp_ao`; use a numeric address when you need TCP authentication. A remote
  cache reached over an untrusted path is a validation-integrity
  problem: anything on the path can rewrite the VRPs the daemon validates
  against.
- **Firewall.** Allow inbound TCP/179 only from configured peer
  addresses (or address ranges if using `[[dynamic_neighbors]]`).
  Block everything else.

## Troubleshooting

| Symptom | Where to look |
|---|---|
| Session won't establish | `rbgp neighbor <addr>` + `journalctl -u rustbgpd -p warning` (or, from JSON logs, `journalctl -u rustbgpd -o cat \| jq -c 'select(.level=="WARN" or .level=="ERROR")'`) |
| Routes received but not installed | `rbgp rib`, then `rbgp rib received <peer> --rejected`; for the statement-level trace, `rbgp policy explain --neighbor <peer> --prefix <CIDR> --direction import` (opt-in: needs `[policy.explain] enabled = true`) |
| Next hop down, unresolved, or not taking the expected table path | `rbgp nexthop <addr>` or `rbgp nexthop --unreachable` for tracker and recursive-resolver state, dependent route counts, and first prefixes; then `rbgp rib --prefix <CIDR> --explain` for the best-path rank and `rbgp rib fib` for per-route resolver state |
| Reload didn't change behavior | `rbgp config last-reload` for pending restart-required fields and the outcome (`known_partial` lists unapplied identities), then `rbgp config diff /etc/rustbgpd/config.toml` for edits the running config does not hold, such as restart-required fields; cross-reference the [reload matrix](../reference/reload-matrix.md). `rustbgpd --diff` compares two files, so it reports no changes once the new file is installed |
| FIB programming failures | `bgp_fib_kernel_failures_total` + `journalctl -u rustbgpd -g 'failed to apply general FIB route op\|general FIB route outcome is unknown'`; an unknown outcome means the kernel may have applied the change |
| FIB or BLACKHOLE planning stops before kernel access | `increase(bgp_dataplane_reconcile_planning_failures_total[10m]) > 0` + matching structured warning; status remains the last successful snapshot |
| EVPN-specific issues | [`evpn-vtep-troubleshooting.md`](evpn-vtep-troubleshooting.md) |
| Anything not above | [`OPERATIONS.md`](../reference/operations.md) "Debugging" section |

For deeper investigation, raise the daemon log level globally with the
`RUST_LOG` environment variable — there is no log-level key in
`[global.telemetry]`; `log_format` selects `"json"` or `"text"` output and does
not control verbosity. Under systemd, set the
log level in the unit's `[Service]` section:

```ini
[Service]
Environment=RUST_LOG=debug
```

`RUST_LOG` accepts the usual `tracing` filter syntax, so a targeted
directive beats a daemon-wide `debug` — including the per-peer span form
documented in
[`OPERATIONS.md`](../reference/operations.md#per-peer-log-filtering):

```ini
Environment=RUST_LOG=info,[peer{peer_addr=10.0.0.1}]=debug
```

To increase verbosity for one neighbor, set `log_level = "debug"` in its
`[[neighbors]]` entry. This adds to `RUST_LOG`: a peer setting of `"error"`
cannot hide messages enabled by `RUST_LOG=info`. Start with a quiet global
level if you need to limit the volume.

When systemd connects the daemon's stdout to the journal (it sets
`JOURNAL_STREAM` to stdout's device and inode), each line starts with its
level's syslog priority, which journald strips and stores: `ERROR` as `err`
(3), `WARN` as `warning` (4), `INFO` as `info` (6), and `DEBUG`/`TRACE` as
`debug` (7). This detection is automatic; it needs no configuration and
applies to both log formats. `journalctl -p` therefore filters by the
daemon's level. Output to a terminal, a file or a pipe has no prefix.
Restart required for the global setting; per-peer log_level is **live** —
replaced on SIGHUP, so a level edit reaches running sessions without a
restart (see the [reload matrix](../reference/reload-matrix.md)).

## Related

- [`OPERATIONS.md`](../reference/operations.md) — start/stop, reload, upgrade, debugging.
- [`CONFIGURATION.md`](../reference/configuration.md) — config reference.
- [`reload-matrix.md`](../reference/reload-matrix.md) — per-field reload classification.
- [`SECURITY.md`](../reference/security.md) — security posture + firewall guidance.
- [`INTEROP.md`](../interop.md) — M-series interop matrix.
- [`adr/`](../adr) — architectural decisions per protocol and design choice.
