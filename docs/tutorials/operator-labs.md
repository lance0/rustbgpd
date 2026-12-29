# Operator labs

> **Document class: CURRENT.**

Run a local BGP exercise, introduce a fault, and use the CLI to explain it.

## Quickstart: an established session with no accepted routes

This lab reuses the [Docker Compose demo](../../examples/docker-compose/README.md):
rustbgpd and an FRR peer announcing sample routes. You remove the import policy,
observe RFC 8212 rejecting the routes, and restore the policy. The commands run
from the repository root.

You need Linux, Bash, Python 3, `just`, and Docker with the Compose plugin and
BuildKit. Your user must be able to run Docker. The first `up` builds the daemon
from this checkout and pulls the pinned FRR image; build time depends on the
machine and cache. Later runs reuse cached build layers. The Compose and lab
services copy the repository's public test-only token to a daemon-owned 0600
file before starting the daemon, so the credential does not raise a file-mode
warning.

Stop the ordinary Compose demo before starting this lab: both use the same
address ranges and loopback ports 50051 and 9179. The lab uses its own fixed
Compose project, `rustbgpd-lab-quickstart`, with separate containers and state.
Run one instance of this lab at a time.

If another process on the host already uses loopback port 50051 or 9179, change
only the host port of those `ports:` entries in
`examples/docker-compose/docker-compose.yml`, for example to
`127.0.0.1:15051:50051`. Keep the `127.0.0.1:` part: without it, other machines
can reach the API, and the token of this lab is public. The commands in this
lab run inside the containers and still use 50051 and 9179.

```bash
just lab quickstart up
just lab quickstart verify
just lab quickstart break
just lab quickstart explain
```

`up` waits for daemon health, restores the demo import policy, and waits for FRR
to reach `Established` with `192.168.1.0/24` selected. `verify` checks that session
and route; it exits unsuccessfully if either is missing. After `break`, that
verification should fail even though the session remains established.

`explain` shows the retained rejected routes and the cached import decision.
Look for `policy_reject`, `rfc8212_missing_import_policy`, and `default-action
deny`. The missing-import-policy metric is `1`: the peer is connected, but no
explicit import policy permits its routes.

Restore the original policy and verify recovery:

```bash
just lab quickstart up
just lab quickstart verify
just lab quickstart down
```

`down` removes only this lab's Compose containers, network, and state volume.
It discards this lab's persisted configuration edits. It leaves the ordinary
Compose demo and cached images intact. Run it after a failed or interrupted
exercise too; repeating `down` is safe.

For the underlying commands, see the [manual exercise](../../examples/docker-compose/README.md#break-explain-restore).

## IXP: connected members with rejected routes

This lab runs one transparent route server, two FRR 10.7.1 members, and a
local StayRTR 0.6.4 cache. Member A (AS65002) announces `198.51.100.0/24`.
The cache authorizes that origin; member B (AS65003) receives the route with
AS_PATH `65002` and next hop `10.98.0.20`, preserved by the route server.
It uses the same host prerequisites as the quickstart lab.

The lab uses the dedicated Compose project `rustbgpd-lab-ixp` and subnet
`10.98.0.0/24`, with no published host ports. Run one instance at a time and
avoid an overlapping local Docker network.

```bash
just lab ixp up
just lab ixp verify
just lab ixp break
just lab ixp explain
```

`up` builds the development image from this checkout, starts the four
containers, restores member A's normal announcements, and waits for both
sessions, the VRP cache, and member B's received route. `verify` checks all
of these, including RPKI validity and transparent AS_PATH and next hop.

`break` adds AS65099 to the end of member A's outgoing AS_PATH, changing the
origin without changing the BGP session. The route is now RPKI-invalid and
the `reject-rpki-invalid` policy rejects it. The same phase announces
`203.0.113.0/25`, which has no covering VRP and is rejected independently by
`reject-long-prefixes`. It waits for both retained rejections and checks that
neither prefix is selected or present at member B. `verify` should now fail.

`explain` shows the connected members, retained rejections, the covering VRP
authorizing AS65002, and both import-policy decisions. The export explanation
stops at `best_route`: an import-rejected route cannot be advertised to member B.
Policy counters show which import terms matched.

Restore the legitimate origin and remove the extra /25:

```bash
just lab ixp up
just lab ixp verify
just lab ixp down
```

`down` removes its containers and network, including the temporary FRR changes;
repeating it is safe. Run it after a failed or interrupted exercise too.

The [configuration](../../labs/ixp/rustbgpd.toml) deliberately reduces IXP
policy to two teaching examples. The VRP file is a static, synthetic fixture
with expiry checking disabled in StayRTR; it is not a public RPKI validator.
For the production configuration shape, see the
[route-server example](../../examples/route-server/README.md).

## Route reflector: an unintended origin wins

This lab runs a route reflector and two FRR 10.7.1 clients in AS65001.
Client A is the intended sole origin of `198.51.100.0/24`; client B receives
its reflected route. It uses the same host prerequisites as the quickstart.

The lab uses the dedicated Compose project `rustbgpd-lab-rr` and subnet
`10.97.0.0/24`, with no published host ports. Run one instance at a time and
avoid overlapping local networks.

```bash
just lab rr up
just lab rr verify
just lab rr break
just lab rr explain
```

`verify` checks both client sessions, the selected source, and receipt at
client B with the original next hop and ORIGINATOR_ID. It also checks that
the reflector does not advertise the route back to its source.

`break` makes client B originate the same prefix. Its otherwise equal path
wins because B has the lower BGP Identifier. Both sessions remain
Established, but `verify` now fails because A is no longer the sole origin.
`explain` shows the winning source, the identifier tie-break, and the
`split_horizon` export stop toward that source.

Remove B's unintended announcement and verify recovery:

```bash
just lab rr up
just lab rr verify
just lab rr down
```

Repeating `up` restores the intended origin; repeating `down` safely removes the
lab's containers and network.

## Monitoring: BGP stays up while the collector is down

This lab runs rustbgpd, an FRR 10.7.1 peer, and a small Python BMP receiver.
The peer announces `198.51.100.0/24`. Explicit Loc-RIB monitoring lets the
collector receive a snapshot of selected routes when it connects, including
after an outage. It uses the same host prerequisites as the quickstart.

The lab uses the dedicated Compose project `rustbgpd-lab-monitoring` and subnet
`10.96.0.0/24`, with no published host ports. Run one instance at a time and
avoid overlapping local networks.

```bash
just lab monitoring up
just lab monitoring verify
just lab monitoring break
just lab monitoring explain
```

`up` preserves existing daemon and peer containers, waits for the session and
selected route, then creates a fresh receiver. After changing lab source or
configuration, run `down` before `up` to rebuild the whole topology.
`verify` checks BGP state and decodes the receiver's captured BMP messages:
the selected IPv4 prefix must appear before its End-of-RIB marker on the
newest collector connection. An old capture cannot certify a fresh start.

`break` stops the receiver. A temporary probe-route announcement and
withdrawal prompt BMP writes, while the example prefix and its BGP session
remain live. `verify` now fails because the receiver is unavailable.
`explain` shows the working BGP session and route alongside collector retry
logs and BMP metrics. Replay attempts count connections, not successful
delivery; a stopped receiver need not increment the drop counter.

`doctor` reports collector reachability from the CLI's vantage point. It
does not prove BMP delivery; the decoded snapshot check supplies that proof
for this exercise.

Restore the receiver and verify that the selected route is replayed:

```bash
just lab monitoring up
just lab monitoring verify
just lab monitoring down
```

`down` removes its containers, network, and temporary captures; repeating it is
safe. This is a focused collector exercise, without a Prometheus or Grafana
installation.

## SONiC: an RTBH route that needs a discard route

This lab boots a SONiC virtual switch in a VM and runs the released rustbgpd
container on it, next to the switch's own FRR. The switch's FRR receives a
blackhole route over a local iBGP session and programs it into SONiC's
`APPL_DB`. It is a virtual switch: it shows what SONiC would program, not what
hardware forwards.

Besides the quickstart prerequisites it needs `/dev/kvm`, about 7 GiB of memory,
20 GiB of disk, and a `sonic-vs.img.gz` file. The
[cookbook page](../cookbook/sonic-sidecar.md#run-the-lab) names the tested build
and where to download it.

```bash
SONIC_VS_IMAGE=/path/to/sonic-vs.img.gz just lab sonic up
just lab sonic verify
just lab sonic break
just lab sonic explain
```

`up` unpacks and boots the image, loads the rustbgpd image into the switch,
adds two entries to the switch's configuration, starts the container under
systemd, and injects `203.0.113.7/32` with next hop `192.0.2.1`. Expect a few
minutes for the first run. `verify` checks that the session is `Established`
and that `APPL_DB` holds a blackhole route for the prefix.

`break` removes the discard route for `192.0.2.1` from the switch. The BGP
session and the injected route stay as they were, but `verify` now fails.
`explain` follows the prefix through each stage: `bgpd` still has a valid route,
`zebra` resolves its next hop through the default route on the management port,
and `APPL_DB` has no entry. Traffic for the prefix is no longer discarded.

Restore the discard route and clean up:

```bash
SONIC_VS_IMAGE=/path/to/sonic-vs.img.gz just lab sonic up
just lab sonic verify
just lab sonic down
```

The lab uses the dedicated Compose project `rustbgpd-lab-sonic`, with no
published host ports. The VM's network is inside its container. `down` removes
the container, its network and the unpacked disk; repeating it is safe.

For complete deployment scenarios, use the [cookbook](../cookbook/README.md).
The [interop receipts](../receipts.md) describe the separate protocol validation
labs and their measured evidence.
