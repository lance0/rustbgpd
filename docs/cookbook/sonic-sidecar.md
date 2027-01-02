# Route injection beside FRR on a SONiC switch

> **Document class: CURRENT.**

Run the rustbgpd container on a SONiC switch as an API-driven injection speaker that peers with the switch's own FRR.

**When this is you:** A controller has to put routes into a SONiC switch, for
example to discard traffic to an attacked address, and you want a gRPC API
with leases for that. rustbgpd runs as one more container on the switch and
sends the routes over a local iBGP session. The switch's FRR still selects the
routes and programs them, and SONiC's own containers are unchanged.

**What was tested:** the
[`sonic` lab](../tutorials/operator-labs.md#sonic-an-rtbh-route-that-needs-a-discard-route)
and the measurements below ran on one SONiC **virtual switch**, not on
hardware:

| Item | Tested |
|------|--------|
| SONiC | `202605` branch, build `1314091` (commit `1c03dcf57`), `vs` platform, HwSKU `Force10-S6000`, device type `LeafRouter`, FRR configured by `bgpcfgd` (the default) |
| FRR in the `bgp` container | 10.5.4 |
| rustbgpd | `ghcr.io/lance0/rustbgpd:0.88.0` (`sha256:2b89d0e71678d4d951f3aeca89b5de1ade7b6eba7b631a6d257dcf8121376231`) |
| Routes | IPv4 unicast, one or two at a time |

The virtual switch has no forwarding chip. Its `ASIC_DB` shows what SONiC asks
the chip to do, not that a packet was dropped. Hardware, IPv6, FlowSpec, warm
reboot, multi-ASIC systems, VRFs and route scale were not tested, and this page
makes no claim about them. The peer-range template used here activates only the
IPv4 and IPv6 unicast families, so FlowSpec rules do not reach FRR this way.

## How a route travels

```text
rustbgpd ──iBGP──▶ bgpd ──▶ zebra ──FPM──▶ fpmsyncd ──▶ APPL_DB ──▶ orchagent ──▶ ASIC_DB ──▶ syncd
(container)        └────────── bgp container ─────────┘ (database)     (swss)     (database)
```

`bgpd`, `zebra` and `fpmsyncd` all run in the switch's `bgp` container, on the
host network. rustbgpd only speaks BGP to `bgpd`; it does not write to a SONiC
database or to the kernel.

## 1. Choose the port and address

FRR's `bgpd` listens on port 179 on every address, so nothing else can use that
port, even on a separate loopback address:

- If FRR is running, rustbgpd with `listen_port = 179` exits with `Address
  already in use`.
- If rustbgpd binds port 179 first, `bgpd` starts **without its IPv4
  listener**. The `bgp` container still reports `Up`, but the switch accepts no
  IPv4 session. Never configure port 179 here.

This recipe needs no new address on the switch:

| End | Address | Why |
|-----|---------|-----|
| rustbgpd | `127.0.0.2`, port 1179 | SONiC configures `127.0.0.1/16` on `lo`, so the address is already local. rustbgpd also uses it as the source when it connects |
| FRR | `10.1.0.1`, port 179 | The switch's `Loopback0`. FRR resets a session to `127.0.0.1` with `nexthop_set failed` |

rustbgpd opens the session, and FRR accepts it through a `BGP_PEER_RANGE`
entry. An ordinary `BGP_NEIGHBOR` for an address configured on the switch fails
with `Can not configure the local system as neighbor`.

Ports 1179 (BGP) and 9179 (metrics) were free on the tested image. Check yours
with `sudo ss -ltnp`.

## 2. Configure the switch

Two CONFIG_DB entries are needed. Replace `10.1.0.1` with the switch's
`Loopback0` address, `65100` with its ASN, and `192.0.2.1` with an unused
address. Save this as `switch.json`:

```json
[
  {
    "op": "add",
    "path": "/BGP_PEER_RANGE",
    "value": {
      "RUSTBGPD": {
        "name": "RUSTBGPD",
        "src_address": "10.1.0.1",
        "peer_asn": "65100",
        "ip_range": ["127.0.0.2/32"]
      }
    }
  },
  {
    "op": "add",
    "path": "/STATIC_ROUTE",
    "value": {
      "default|192.0.2.1/32": {
        "blackhole": "true",
        "advertise": "false"
      }
    }
  }
]
```

An `add` replaces a table that already exists. If the switch has a
`BGP_PEER_RANGE` or `STATIC_ROUTE` table, add only the entry, for example with
the path `/BGP_PEER_RANGE/RUSTBGPD` and the inner object as the value.

```bash
sudo config apply-patch switch.json
sudo config save -y
```

The peer range accepts every route rustbgpd sends (`FROM_BGP_SPEAKER`) and
sends nothing back (`TO_BGP_SPEAKER`). The static route is the discard target
for RTBH. `"advertise": "false"` matters: without it, the switch announced
`192.0.2.1/32` to its eBGP neighbors.

## 3. Configure and start rustbgpd

`/etc/rustbgpd/config.toml`:

```toml
[global]
asn = 65100
router_id = "10.1.0.10"
# FRR in the switch's bgp container owns port 179 on every address.
listen_port = 1179
listen_addresses = ["127.0.0.2"]
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[global.telemetry.grpc_uds]
path = "/var/lib/rustbgpd/grpc.sock"

# FRR, addressed by the switch's Loopback0.
[[neighbors]]
address = "10.1.0.1"
remote_asn = 65100
description = "switch-frr"
hold_time = 90
families = ["ipv4_unicast"]
# FRR holds a dynamic neighbor's slot for the whole restart time, and refuses
# the new session until it ends.
graceful_restart = false
```

`router_id` only has to be unique; it does not have to exist on the switch. Keep
`asn` equal to the switch's: the iBGP session is what lets `NO_EXPORT` work in
the next step.

Install the
[systemd-supervised host-network container](../how-to/deployment.md#systemd-supervised-host-network-container)
exactly as described there, including the `--check --strict` run. SONiC does not
set a limit on containers it does not manage, so add one to the installed copy
of the unit before starting it:

```bash
sudo sed -i 's/^  --network=host/  --network=host --memory=512m --cpus=1/' \
  /etc/systemd/system/rustbgpd-container.service
sudo systemctl daemon-reload
sudo systemctl enable --now rustbgpd-container
```

With one session and two routes the container used about 8 MiB. If it exceeds
the limit it is killed and systemd restarts it, so size the limit for your
routes.

```bash
docker exec rustbgpd rbgp neighbor
```

```text
Neighbor AS    State       Uptime   Rx Pfx Tx Pfx  Description
10.1.0.1 65100 Established 00:00:19      0      0  switch-frr
```

On the switch, `show ip bgp summary` lists the session as `127.0.0.2` with the
name `RUSTBGPD`.

## 4. Inject an RTBH route

```bash
docker exec rustbgpd rbgp rib add 203.0.113.7/32 --next-hop 192.0.2.1 \
  --communities BLACKHOLE,NO_EXPORT
```

Check each hop on the switch:

```bash
docker exec bgp vtysh -c 'show bgp ipv4 unicast 203.0.113.7/32'
docker exec bgp vtysh -c 'show ip route 203.0.113.7/32'
sonic-db-cli APPL_DB hgetall ROUTE_TABLE:203.0.113.7
sonic-db-cli ASIC_DB keys '*ROUTE_ENTRY*203.0.113.7/32*'
```

`APPL_DB` returned:

```text
{'protocol': 'bgp', 'blackhole': 'true'}
```

and the `ASIC_DB` entry held `SAI_PACKET_ACTION_DROP`. Withdraw the route with
`docker exec rustbgpd rbgp rib delete 203.0.113.7/32`; it leaves `bgpd`, the kernel and both
databases.

Two details decide whether this is safe:

- **The next hop must resolve to a discard route.** FRR does not discard a
  route because it carries the BLACKHOLE community. Before the static route
  existed, `192.0.2.1` resolved through the default route on the management
  port: the kernel sent traffic for the address to `eth0`, and `APPL_DB` had no
  entry.
- **Choose the community that keeps the route on this switch.** The default
  export policy announces injected routes to the switch's eBGP neighbors.
  `NO_EXPORT` stops that. `NO_ADVERTISE` does not work here: rustbgpd honors
  it and does not send the route to FRR at all.

A route with an ordinary next hop on a connected subnet reaches `APPL_DB` the
same way, with `nexthop` and `ifname` instead of `blackhole`.

## 5. Let the route expire with its controller

A route added with `rbgp rib add` stays until something deletes it. A controller
should use a [leased injection](../reference/api.md#leased-injection), so that
its routes are withdrawn if it stops renewing them. This example calls the API
from a container on the switch, over the daemon's Unix socket. It needs
`rustbgpd.proto` from the
[release you run](../reference/api.md#pinning-the-proto-to-a-release):

```bash
docker run --rm --network none --user 999:999 \
  -v /var/lib/rustbgpd:/var/lib/rustbgpd \
  -v "$PWD/rustbgpd.proto:/rustbgpd.proto:ro" \
  fullstorydev/grpcurl:v1.9.3 -plaintext -authority localhost \
  -import-path / -proto rustbgpd.proto \
  -d '{"path": {"prefix": "203.0.113.9", "prefix_length": 32,
                "next_hop": "192.0.2.1",
                "communities": [4294902426, 4294967041]},
       "lease": {"owner": "rtbh-demo", "lease_seconds": 20}}' \
  unix:///var/lib/rustbgpd/grpc.sock \
  rustbgpd.v1.InjectionService/AddLeasedPath
```

The two community values are BLACKHOLE and `NO_EXPORT`. With no renewal, the
route left `APPL_DB` and `ASIC_DB` within about a second of the 20-second
deadline, and the daemon logged `injection lease expired`.

## What restarts do to the routes

Each row is one observed run with the configuration above and one RTBH route.

| Event | Injected route on the switch | Recovery |
|-------|------------------------------|----------|
| `systemctl restart rustbgpd-container` | Withdrawn when the session closes | The session returns by itself. **The routes do not**: injected routes live in memory, so the controller has to add them again |
| rustbgpd killed | Withdrawn at once | systemd restarted it and the session was up 7 seconds later; routes as above |
| `systemctl restart bgp` | Stayed in `APPL_DB` and `ASIC_DB`; missing from the kernel for about 5 seconds | Automatic: rustbgpd kept the route and sent it again 8 seconds after the restart began |
| `config reload` | Rebuilt with the rest of the switch's routing state | Automatic, within about 40 seconds of the command |
| Switch reboot | Gone | The container started by itself, and its session was up 33 seconds after that, once FRR was running; the controller adds its routes again |

After the `bgp` container has been away for a while, rustbgpd's
[retry interval](../reference/operations.md) has grown, up to 300 seconds. To
connect immediately, run `docker exec rustbgpd rbgp neighbor 10.1.0.1 reset`.

With `graceful_restart` left at its default, a rustbgpd restart kept the route
as stale, but FRR refused the new session for the full 120 seconds and then
removed the route. The controller could not change anything on the switch in
that time, which is why this recipe turns it off.

## Upgrade the SONiC image

A SONiC image upgrade creates a new root file system and a new Docker store. In
the test, `sonic-installer install` carried over CONFIG_DB, including both
entries from step 2, but not the container image, `/etc/rustbgpd`,
`/var/lib/rustbgpd` or the systemd unit. `/host` is shared between images, so
keep a copy there:

```bash
sudo install -d -m 0700 /host/rustbgpd
sudo cp -a /etc/rustbgpd /etc/default/rustbgpd-container \
  /etc/systemd/system/rustbgpd-container.service /host/rustbgpd/
docker save ghcr.io/lance0/rustbgpd:0.88.0 | gzip | \
  sudo tee /host/rustbgpd/image.tgz >/dev/null
```

After booting the new image:

```bash
sudo cp -a /host/rustbgpd/rustbgpd /etc/
sudo cp /host/rustbgpd/rustbgpd-container /etc/default/
sudo cp /host/rustbgpd/rustbgpd-container.service /etc/systemd/system/
sudo install -d -o 999 -g 999 -m 0700 /var/lib/rustbgpd
sudo gzip -dc /host/rustbgpd/image.tgz | docker load
sudo systemctl daemon-reload
sudo systemctl enable --now rustbgpd-container
```

This was tested by installing build `1313257` of the same branch and booting it.
An ordinary reboot needs none of this, unless the switch keeps its Docker store
in memory. SONiC does that when `/proc/cmdline` contains `docker_inram=on` or
secure boot is enabled; the container image then has to be loaded after every
boot. That case was not tested.

## Failure modes

| Symptom | Check |
|---------|-------|
| Session stays `Active` or `Idle`, FRR sends `Finite State Machine Error` | `src_address` and the rustbgpd neighbor address must be the switch's `Loopback0`, not `127.0.0.1`. Look for `nexthop_set failed` in `/var/log/frr/bgpd.log` |
| Session stays `Active` after a rustbgpd restart | `graceful_restart = false` is missing. FRR logs `Received an open connection for a peering 127.0.0.2 that we have not fully closed down yet` with neighbor-event debugging on |
| Route is in `docker exec rustbgpd rbgp rib received 0.0.0.0` but not in `bgpd` | Run `docker exec rustbgpd rbgp rib --prefix 203.0.113.7/32 advertised 10.1.0.1 --explain`; `NO_ADVERTISE` withholds it |
| Route is in `bgpd` but not in `APPL_DB` | `show ip route 203.0.113.7/32` in `vtysh`: the next hop resolves through `eth0`, so the discard route is missing |
| The switch accepts no IPv4 BGP sessions | `sudo ss -ltnp \| grep ':179 '` must show `bgpd` on `0.0.0.0:179`. If another process holds the port, stop it and restart `bgp` |
| `config apply-patch` reports `there are still some parts not updated` soon after a boot | Other services were still writing to CONFIG_DB. Run it again when all containers are up |

## Run the lab

The lab boots the same virtual-switch image in a VM inside one container. It
needs `/dev/kvm`, about 7 GiB of memory and 20 GiB of disk, and changes nothing
in the host's network. Download `target/sonic-vs.img.gz` from a `vs` build of
the `202605` branch on the
[SONiC build page](https://sonic-build.azurewebsites.net/ui/sonic/pipelines).
Build `1314091` has the SHA-256
`47d779b38c47a1ac6d4dca0fba0a43da491cd68027e63eaec055f7c5d93a6ae1`; the build
page may not keep it. Then run
`SONIC_VS_IMAGE=/path/to/sonic-vs.img.gz just lab sonic up`, and continue with
the
[lab walkthrough](../tutorials/operator-labs.md#sonic-an-rtbh-route-that-needs-a-discard-route).

The lab defaults to the current release image, newer than the 0.88.0 image
tested above. To reproduce these measurements exactly, pin the tested image:

```bash
RUSTBGPD_IMAGE=ghcr.io/lance0/rustbgpd:0.88.0 \
    SONIC_VS_IMAGE=/path/to/sonic-vs.img.gz just lab sonic up
```
