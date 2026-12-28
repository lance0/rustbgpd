# Measure forwarding after an exit failure

Run from the repository root on Linux with Docker, Python 3.11 or newer and
`198.18.241.0/24` free. Use an empty output directory. The first run may
pull `quay.io/frrouting/frr:10.7.1` and `rust:1.99.1-trixie`.

```sh
cargo build --locked --bin rustbgpd --bin rbgp
out=$(mktemp -d)
python3 -B tests/interop/exit-failure/lab.py --output "$out"
```

The lab uses a fresh internal bridge per Add-Path setting. Two rustbgpd
reflectors share network namespaces with their OSPF routers. Two FRR exits
and one FRR client peer with both reflectors over loopbacks in AS 65000.
The script prints its `xg-` network name and removes the containers and
network on exit. It needs container network administration privileges.

Both exits advertise `100.64.0.1/32`. The lab proves delivery through B
(`10.239.0.12`, local preference 150) before starting A (`10.239.0.11`,
200). Before each fault the client must receive A from both reflectors and
deliver to A. With Add-Path it must also receive B from each reflector.
Only the reflectors' Add-Path send setting changes; FRR offers receive by
default. BFD and graceful restart are off. The BGP hold time is 9 seconds.
OSPF hello and dead intervals are 1 and 4 seconds.

- **Loopback:** withdraw A's loopback from OSPF for an 8-second observation.
  A TCP-only routing table on each reflector keeps BGP up without supplying
  a route in the main table. The lab checks that A's route disappeared on
  both reflectors and the client, then restores it before the crash.
- **Crash:** drop ingress and egress on A without a TCP reset. Observe for
  12 seconds, past the hold time. The B and client sessions must stay up.

`report.json` records the time without delivery, not the time without a
local route. The client sends a timestamp every 10 ms. A missing packet
counts from its send time to the next send or the end of the window.
A packet that arrives after the window is missing. Sends in the last 10 ms
are not scored, so every scored packet has time to arrive.
`censored` means the last probe was still missing. Inspect `off/` and `on/`
for configs, reflector logs, client RIBs and binary probe timestamps
(big-endian 64-bit nanoseconds; 13 logs each send time, 11 and 12 log the
send time and the receipt time of each packet).

To evaluate a next-hop check, look at the single-path loopback trial first.
Without that check the reflectors can hide B for the whole withdrawal.
With it, look for delivery through B **before** repair, without a BGP flap.
Compare with [Add-Path](../../../docs/cookbook/route-reflector.md#prepare-for-the-failure-of-an-exit).
This manual experiment reports what happened; it does not require a particular
outage duration or run in CI.
