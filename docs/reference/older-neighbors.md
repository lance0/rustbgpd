# Older BGP neighbors

> **Document class: REFERENCE.**

These 28 releases exchanged IPv4 and IPv6 unicast routes as members of a
rustbgpd route server and as clients of a rustbgpd route reflector. Two manual
labs used Linux containers on one Ethernet segment: the first tested 22
releases on 2026-12-27, the second [six more](#second-lab-six-more-releases)
on 2026-12-29. They tested the control plane, not forwarding, scale or every
release in a series.

## Results by release

**Yes** means the OPENs allowed the feature in this configuration. **–** means
not offered here, not necessarily absent from the software. Refresh shows
basic or enhanced. Role means the member offered RS-Client to our RS.
Add-Path was bidirectional where offered. ENH means the peer offered an IPv6
next hop for IPv4 unicast. The last column reports route tests, not just OPENs;
"not run" means that only unicast was tested. Except for GoBGP, that column records reflection **on the wire**, not
acceptance. In particular, OpenBGPD portable 9.3 ignores received IPv4
and IPv6 FlowSpec rules. See also the [EVPN receiver limits](../cookbook/evpn-fabric-rr.md#failure-modes).

| Neighbor | Extended messages | Add-Path | Role | GR / long-lived GR | Refresh | ENH | Other families reflected |
|---|---|---|---|---|---|---|---|
| FRR 7.5 | – | Yes | – | Yes / – | Basic | – | VPN, EVPN, FlowSpec |
| FRR 8.1 | Yes | Yes | – | Yes / – | Enhanced | – | VPN, EVPN, FlowSpec |
| FRR 8.4, 9.1, 10.0, 10.7.1 | Yes | Yes | Yes | Yes / Yes | Enhanced | – | VPN, EVPN, FlowSpec |
| BIRD 1.6.8 | Yes | Yes | – | Yes / Yes | Enhanced | – | – |
| BIRD 2.0.8 | Yes | Yes | – | Yes / Yes | Enhanced | Yes | VPN, FlowSpec |
| BIRD 2.0.12, 2.13, 2.15, 2.20.1, 3.4.1 | Yes | Yes | Yes | Yes / Yes | Enhanced | Yes | VPN, FlowSpec |
| GoBGP 2.34.0, 3.0.0, 3.20.0 | – | – | – | Yes / Yes | Basic | Yes | VPN, EVPN, FlowSpec |
| GoBGP 4.12.0 | Yes | – | – | Yes / Yes | Basic | Yes | VPN, EVPN, FlowSpec |
| OpenBGPD portable 7.5 | – | – | Yes | Helper / – | Basic | – | VPN |
| OpenBGPD portable 8.1 | – | – | Yes | Helper / – | Basic | – | VPN, FlowSpec |
| OpenBGPD portable 9.3 | – | – | Yes | Helper / – | Basic | – | VPN, EVPN, FlowSpec |
| ExaBGP 4.2.25 | Yes | Yes | – | Yes / – | Limited | – | VPN, EVPN, FlowSpec |
| ExaBGP 5.0.9 | Yes | Yes | – | Yes / – | Enhanced | – | VPN, EVPN, FlowSpec |
| ExaBGP 5.0.15 | Yes | Yes | – | Yes / – | Enhanced | – | not run |
| Holo 0.9.0 | – | – | – | – / – | Basic | – | not run |
| bio-rd 0.1.10 | – | Yes | – | – / – | – | – | not run |
| freeRtr 23.10.11 | – | Yes | – | – / – | Basic | – | not run |
| YABGP 1.0.0 | – | – | – | – / – | Enhanced | – | not run |
| BNG Blaster 1.3.0 | – | – | – | – / – | – | – | not run |

All sessions agreed on 30 seconds and four-octet ASN support. The route
server used two-octet ASNs; the reflector used AS 4200000001 with AS_TRANS
in the OPEN. OpenBGPD offered GR without restart families. We checked the
OPENs and session state, not long-lived expiry, maximum message size,
multiple paths to one prefix or forwarding over an extended next hop.

## Second lab: six more releases

These checks ran on 2026-12-29 with a separate
[driver](../../tests/interop/other-speakers/README.md), which also repeated
ExaBGP 4.2.25. Each release ran as a route-server member, as a route-reflector
client and as an ordinary eBGP neighbor. Except for YABGP, which always opens
the session itself, each was tested with either side opening it.

| Release | How routes were tested | Features the release did not offer |
|---|---|---|
| ExaBGP 5.0.15 | IPv4 and IPv6 over an IPv4 session | Role |
| Holo 0.9.0 | IPv4 and IPv6 over an IPv4 session; IPv6 also over an IPv6 session to the reflector | Add-Path, extended messages, GR, role, enhanced refresh |
| bio-rd 0.1.10 | IPv4 over IPv4; IPv6 over an IPv6 session to the reflector | Route refresh, GR, extended messages, role |
| freeRtr 23.10.11 | IPv4 over IPv4; IPv6 over an IPv6 session to the reflector | Extended messages, GR, role, enhanced refresh |
| YABGP 1.0.0 | IPv4 over IPv4; IPv6 over an IPv6 session to the reflector | Extended messages, GR, role; it offered Add-Path, which was not tested |
| BNG Blaster 1.3.0 | IPv4 over IPv4; IPv6 over an IPv6 session to the reflector | Route refresh, Add-Path, extended messages, GR, role |

Holo 0.9.0 rejects eBGP routes whose first AS is not the neighbor's AS. It
therefore does not accept routes from a
[transparent route server](../adr/0039-transparent-route-server.md); the lab
compared the routes sent to it on the wire.

### Unusual messages from a test peer

A scripted peer sent rustbgpd messages that BGP neighbors rarely
send. rustbgpd:

- accepted repeated and unknown capabilities in the OPEN;
- relayed 1,000 standard, 100 large and 5 extended communities, a path of 100
  ASNs, a four-octet AGGREGATOR and an unknown transitive attribute;
- dropped an unknown non-transitive attribute and kept the route;
- accepted the extended-length flag on short attributes. It cleared the flag
  on attributes it knows and kept it on an unknown one;
- kept the first of two ORIGIN attributes and the route;
- treated a route as withdrawn when it carried an AS_SET, an empty COMMUNITIES
  attribute or an unknown well-known attribute;
- closed the session with NOTIFICATION 3/9 after an MP_UNREACH_NLRI for an
  unknown address family (RFC 4760 section 7, RFC 7606 section 5.3);
- accepted End-of-RIB markers without forwarding them, and relayed an IPv4
  route received in MP_REACH_NLRI as a classic IPv4 announcement.

## Defaults when replacing a speaker

Both labs set timers and capabilities explicitly; these are the defaults
for FRR 10.7.1 (traditional), BIRD 2.20.1 and 3.4.1, OpenBGPD portable 9.3
and GoBGP 4.12.0.

- rustbgpd offers a 90-second hold time like OpenBGPD and GoBGP; set
  `hold_time = 180` for FRR or `240` for BIRD.
- BIRD can expire the hold timer up to a quarter early, so the same
  negotiated value can take longer to detect a silent peer in rustbgpd.
- A Route Refresh request restarts the hold timer in rustbgpd but not in
  those five releases; keep sending KEEPALIVEs during a replay.
- On IPv6 transport rustbgpd offers both unicast families; set
  `families = ["ipv6_unicast"]` and `disable_ipv4_unicast = true` for
  the IPv6-only default of OpenBGPD and GoBGP.
- FRR and GoBGP send a hostname in OPEN and GoBGP also sends its software
  version on iBGP; use the neighbor address for inventory because rustbgpd
  sends neither.
- rustbgpd offers Extended Message even when BIRD or OpenBGPD would need
  it enabled explicitly; keep UPDATEs within 4,096 bytes unless the
  receiver offers it.
- Without a Graceful Restart offer from the peer, rustbgpd still sends
  initial End-of-RIB markers, unlike OpenBGPD and GoBGP in their default
  configurations.
- After a basic IPv4 unicast refresh without Graceful Restart, rustbgpd sends another
  End-of-RIB marker where these releases replay routes without one.
- Keep outgoing shutdown reasons within 128 UTF-8 bytes when moving from
  FRR, BIRD or OpenBGPD; rustbgpd accepts up to 255 bytes on receipt.

See the [migration guide](../cookbook/route-server-migration.md) for
route selection, policy and restart settings.

## Limits that affect configuration

- BIRD 1.6.8 uses separate IPv4 and IPv6 processes. OpenBGPD 7.5 and 8.1
  used separate transports on the route server and an explicit IPv6 next hop
  on the reflector. With automatic selection over IPv4, rustbgpd rejected a
  loopback IPv6 next hop. [OpenBGPD 8.3 changed interface selection](https://github.com/openbgpd-portable/openbgpd-openbsd/commit/c2fe5102928c).
- In the first lab, all route-server sessions used GTSM. TCP MD5 worked except
  in the tested OpenBGPD 7.5 and 8.1 images: TCP did not establish, so those
  runs omitted MD5. [Portable 8.5 changed MD5 detection on Alpine](https://github.com/openbgpd-portable/openbgpd-portable/commit/5d1c8b0c85).
- ExaBGP 4.2.25 reset the connection on enhanced refresh without a
  NOTIFICATION. We disabled refresh for that release and still checked
  export policy reload. [5.0.0 sends separate refresh markers](https://github.com/Exa-Networks/exabgp/blob/5.0.0/src/exabgp/rib/outgoing.py);
  5.0.9 stayed connected in the lab.
- Supply the origin AS when injecting a route into a [transparent route
  server](../adr/0039-transparent-route-server.md). It does not prepend its
  own AS. [GoBGP 4.12.0](https://github.com/osrg/gobgp/blob/v4.12.0/pkg/packet/bgp/validate.go)
  treated an empty eBGP AS path as a withdrawal.

## Repeat the lab

Use Linux x86-64, Docker with IPv6, Python 3.10 or newer and the debug
binaries. The first run downloads pinned images or builds upstream packages.
The second lab has [its own instructions](../../tests/interop/other-speakers/README.md).
The [driver](../../tests/interop/older-neighbors/run.py) runs outside CI.

```sh
cargo build --locked --bin rustbgpd --bin rbgp
python3 -B tests/interop/older-neighbors/run.py
python3 -B tests/interop/older-neighbors/run.py --full frr7.5
```

Use `frr`, `bird`, `gobgp`, `openbgp` or `exa` followed by the version above.
Use `frr10.7` for 10.7.1 and omit GoBGP's final `.0`. The default checks
BIRD 2.0.12 and FRR 8.4 through policy restoration in both roles.

Run `python3 -B tests/interop/older-neighbors/run.py --recipes` separately
with local `bird:v2.19.3-m104` and `gobgp:v4.12.0-m104` images and OpenBGPD
9.3. It checks reflector loopback sourcing with passive clients, the
incumbent-fed shadow, [route-server starter](../../examples/route-server/README.md),
EVPN Type 5 withdrawal, FlowSpec controller, IPv6 RTBH opt-in and
[hosting example](../../examples/hosting-provider/config.toml). It compares
advertisements against receiver tables before and after correcting first-AS
and next-hop settings, and checks BMP for a locally injected route. It uses
an isolated network without an RPKI cache, not a validation test.

For the version sweep:

One neighbor originates 200 prefixes with four MEDs. The other receives
through rustbgpd. A filter removes 50, the source gets a refresh request
when offered, and removing the filter restores all 200. `--full` disables
and enables the source, restarts it with one withdrawal and changed MEDs,
then restarts rustbgpd normally and with `prepare-restart`. Six 30-step
histories per role add, replace and delete locally injected routes (seeds
4711–4722). Each step compares expected prefixes with best, advertised and
received routes, and checks MED on best routes. ExaBGP's receive events
stand in for a table. Lowering the family limit to 50 checks the diagnostic
and Cease 6/1, including AFI, SAFI and limit, inside Hard Reset when negotiated.

For VPNv4, VPNv6, EVPN type 2 and IPv4 and IPv6 FlowSpec, the reflector
adds, changes and withdraws one route per listed family. With two GoBGP
clients the lab checks both directions in the receiving tables. For other
clients it compares the GoBGP input and reflected NLRI and community on the
wire and checks rustbgpd's table. That does not establish installation at
the receiver or extend the [stability contract](stability.md).
