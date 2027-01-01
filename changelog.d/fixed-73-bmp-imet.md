### Fixed

- BIRD snapshots accept blank and continued community lists and refuse a
  cut-off capture.
  BMP snapshots handle unicast alongside EVPN tunnels or VPN Add-Path,
  including global changes at shared instance addresses. `from-bmp` and
  `from-bgp` snapshots check mandatory attributes and hops. A lone link-local
  hop needs Link-Local Next Hop in both
  OPENs; IPv4 over IPv6 needs Extended Next Hop for IPv4 unicast. Malformed or
  unrelated capabilities do not count.
- MRT conversion stops on unknown or zero-length AS segments without a partial
  snapshot.
  An empty path remains valid. `--check-mrt` prints its report and an error,
  exiting 2 if all configured neighbors have `no_updates` or `not_evaluated`.
  Rejections and `partial` keep exit 0.
