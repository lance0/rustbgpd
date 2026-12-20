# Junos RR comparison trial

This local trial compares the post-policy Adj-RIB-Out BMP feeds of a Junos
route reflector, vJunos-router or cJunos Evolved, and rustbgpd main toward
the same observer, with `rbgp diff snapshots`. It is operator-run and never
part of CI: the Junos images are not redistributed, and both need KVM.

## Shape

- [Topology](../rr-vjunos-bmp-trial.clab.yml): one Junos incumbent,
  rustbgpd main, two GoBGP 4.10.0 originators, one GoBGP observer and the M81
  raw BMP sink on a Linux bridge (10.97.0.0/24 and 2001:db8:97::/64). The
  incumbent runs BGP and BMP on a data port, not on its management
  interface: `ge-0/0/0` on vJunos, `et-0/0/0` on cJunos Evolved.
- Both reflectors use AS 65001, cluster ID 192.0.2.1, distinct router IDs,
  IPv4 and IPv6 unicast over IPv4 sessions, and no Add-Path. They do not peer
  with each other. The incumbent's startup configuration, for
  [vJunos](../configs/vjunos-rr-bmp.conf) or
  [cJunos Evolved](../configs/evo-rr-bmp.conf), exports `route-monitoring { rib-out { post-policy; } }`; rustbgpd's
  [configuration](../configs/rustbgpd-rr-vjunos-bmp.toml) uses
  `monitor = ["rib_out_post"]`.
- The [checker](check-rr-vjunos-bmp-trial.py) generates the route set: 200
  IPv4 and 100 IPv6 prefixes with varied ORIGIN, AS_PATH length, MED,
  LOCAL_PREF, communities and large communities. A quarter of the prefixes
  come from both originators and differ in one decision step: higher
  LOCAL_PREF, shorter AS_PATH, lower MED from the same neighbor AS, or a full
  tie decided by the lower BGP identifier. Each snapshot must hold exactly the
  expected winner of every prefix, with the original NEXT_HOP and the
  winner's ORIGINATOR_ID.
- Both originators reject every route from the reflectors on import. GoBGP
  prefers its own route over a reflected one with equal LOCAL_PREF, but it
  takes a reflected path with higher LOCAL_PREF and withdraws its own, which
  would leave the reflectors only one candidate. Before each comparison, the
  driver checks that every announcement of both originators, with its
  AS_PATH, MED and LOCAL_PREF, is in each reflector's input: the originators'
  Adj-RIB-Out toward the incumbent and rustbgpd's Adj-RIB-In
  (`rbgp rib received`).

## Modes

`probe` boots the lab, waits for every session, announces the route set,
captures two minutes of BMP and reports the incumbent's message shapes: types,
per-peer O/L flags, OPENs in each Peer Up and End-of-RIB per family. It then
runs `rbgp diff snapshot from-bmp` on the incumbent capture.

`full` runs three comparisons, restarting only rustbgpd between them:

| Phase | rustbgpd change | Required result |
| --- | --- | --- |
| `equal` | none | Exit 0, every route matched |
| `cluster` | `cluster_id = "192.0.2.2"` | Exit 1, every route changed only in CLUSTER_LIST |
| `community` | export policy adds `65000:9999` toward the observer | Exit 1, every route changed only in communities |

Any other difference fails the phase; the driver keeps the diff for analysis.

`churn` starts from the equal configuration and compares the two BMP snapshots
after each churn state:

| Phase | Change | Required result |
| --- | --- | --- |
| `baseline` | none | Exit 0, 300 routes matched |
| `withdraw` | originator 1 withdraws 12 prefixes (6 IPv4, 6 IPv6), including 4 contested winners | Exit 0, 296 routes matched; 4 contested winners move to originator 2 |
| `churn-mark` | rustbgpd adds `65000:9999` to `198.18.2.0/24` only | Exit 1, exactly that one route attribute-changed |
| `withdrawn-after-control` | rustbgpd restarts with the equal configuration | Exit 0, 296 routes matched in the withdrawn state before re-announcing |
| `reannounce` | originator 1 re-announces the withdraw set | Exit 0, 300 routes matched with the original winners |
| `flip` | originator 1 raises LOCAL_PREF to 300 on 8 contested prefixes (4 IPv4, 4 IPv6) | Exit 0, all 300 routes matched with the 8 winners flipped |
| `reset-down` | originator 1 disables its sessions to both reflectors | Exit 0, 150 remaining routes matched, all won by originator 2 |
| `reset-up` | originator 1 re-enables both sessions | Exit 0, the 300-route flipped table is restored |

A phase is settled only when both converted BMP snapshots match the expected
state and then the active connections emit no new route-monitoring message for
`SETTLE_QUIET_POLLS` consecutive polls (`SETTLE_POLL_SECONDS`, default 3 at
1 s) within the overall `SETTLE_TIMEOUT` (default 120 s). Statistics messages
do not reset the quiet window. Each churn transition requires the expected
route count or winner counts to have changed from the previous state, so an
in-sync result on an unchanged table fails. The reconnect settle after the
negative control is the exception: it deliberately waits for the withdrawn
state to match again before re-announcing. The candidate check runs for every
settled comparison, including `churn-mark` in the withdrawn state. The
reset-down candidate check covers originator 2; the snapshots prove
originator 1's routes are gone from both reflectors.

## Prerequisites

- Linux amd64 with KVM. vJunos-router also needs nested virtualization and
  cannot run inside another VM. Budget 5 GiB RAM and 4 vCPUs for vJunos, or
  8 GiB and 4 vCPUs for cJunos Evolved, and about 2 GiB for the containers. Do not overlap timing-sensitive measurements.
- Docker, containerlab, grpcurl, jq and Python 3. The driver copies `rbgp`
  out of the rustbgpd image, so the host needs a Debian 12 compatible glibc.
- `gobgp:v4.10.0-m76` and `bmpsink:m81`, as in the other interop legs.
- A dev image built from this checkout under an owned alias, for example
  `docker build --target dev -t rustbgpd:rr-vjunos-<short-sha> .`. The driver
  compares its source ID with the checkout.
- For vJunos, an image built with [vrnetlab](https://github.com/srl-labs/vrnetlab)
  from Juniper's free vJunos-router qcow2. Supply its tag as `VJUNOS_IMAGE`.
- For cJunos Evolved, Juniper's container image, loaded with
  `docker load`. It needs no license. Supply its tag as `EVO_IMAGE` and set
  `INCUMBENT=evo`. Containerlab runs it as `juniper_cjunosevolved` in the
  PTX10002-36QDD (BX) mode; its first data port, `et-0/0/0`, is container
  interface `eth4`.

### AMD hosts

vJunos-router runs Junos as a nested VM, and its outer VM refuses to start
that VM on AMD processors: `/home/pfe/junos/start-junos.sh` counts only the
Intel `vmx` CPU flag, prints `Nested KVM (i.e. Nested VMX feature) is not
enabled, shutting down`, and powers off. Before building the vrnetlab image,
make the check also count `svm`, with libguestfs on a copy of the qcow2:

```bash
virt-edit -a vJunos-router-<version>.qcow2 /home/pfe/junos/start-junos.sh \
    -e 's/^CPU_FLAG=\$\(cat \/proc\/cpuinfo \| grep -ci vmx\)$/CPU_FLAG=\$(grep -ciE "vmx|svm" \/proc\/cpuinfo)/'
virt-cat -a vJunos-router-<version>.qcow2 /home/pfe/junos/start-junos.sh | grep '^CPU_FLAG='
```

The second command must print `CPU_FLAG=$(grep -ciE "vmx|svm" /proc/cpuinfo)`.
The host must have nested virtualization enabled (`kvm_amd nested=1`).
cJunos Evolved needs no such change: its image booted unmodified on the same
AMD host.

## Running

From the repository root:

```bash
export VJUNOS_IMAGE=<vrnetlab vJunos-router tag>
export RR_MAIN_IMAGE_ALIAS=rustbgpd:rr-<short-sha>
ARTIFACT_DIR=<new empty directory> bash tests/interop/scripts/test-rr-vjunos-bmp-trial.sh probe
ARTIFACT_DIR=<another new empty directory> bash tests/interop/scripts/test-rr-vjunos-bmp-trial.sh full
ARTIFACT_DIR=<a third new empty directory> bash tests/interop/scripts/test-rr-vjunos-bmp-trial.sh churn
```

For cJunos Evolved, also export `INCUMBENT=evo` and
`EVO_IMAGE=<cJunos Evolved tag>`; `VJUNOS_IMAGE` is then not needed.

The driver deploys the topology and destroys it on exit (`CLEANUP=0` keeps
it). It waits up to 20 minutes for the incumbent's BMP Initiation, which shows
that Junos booted, loaded its configuration and reached the data bridge.
`driver.exit` records the trial and `cleanup.exit` the teardown. The evidence
directory holds versions, configurations, daemon logs, the incumbent console,
raw BMP JSONL, reconstructed BMP streams, snapshots, observer views, the
candidate checks, and each comparison with its exit status.

Static checks:

```bash
bash -n tests/interop/scripts/test-rr-vjunos-bmp-trial.sh
shellcheck -x -P tests/interop/scripts tests/interop/scripts/test-rr-vjunos-bmp-trial.sh
python3 tests/interop/scripts/check-rr-vjunos-bmp-trial.py --self-test
python3 tests/interop/scripts/check-rr-upgrade-bmp-trial.py --self-test
```

## Scope

A passing run shows that one Junos release and rustbgpd main, given the same
settled iBGP input, advertise the same best path with the same attributes for
this route set, and that the comparison detects a one-attribute change on
every route. It does not cover other Junos releases or platforms, Add-Path,
ORR, VPN or EVPN families, scale, graceful restart, or non-client peers. Two
receipts record one passing steady-state run each:
[vJunos-router 25.4R1.12](../../../docs/artifacts/interop/rr-vjunos-bmp-20261205T210759Z/README.md)
and [cJunos Evolved 25.2R1.8-EVO](../../../docs/artifacts/interop/rr-evo-bmp-20261206T012938Z/README.md).
The [churn receipt](../../../docs/artifacts/interop/rr-vjunos-bmp-churn-20261219T220510Z/README.md)
records the churn transitions, reconnect settle and one single-row negative
control on vJunos-router 25.4R1.12.
