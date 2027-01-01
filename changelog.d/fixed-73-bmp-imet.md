### Fixed

- BIRD snapshots accept continued and empty community lists but reject
  truncated captures. BMP handles mixed EVPN, VPN Add-Path and unicast. BMP
  and BGP snapshots check mandatory attributes, next hops and negotiated
  capabilities.
- MRT conversion rejects unknown or zero-length AS segments, not empty paths.
  `--check-mrt` exits 2 if all neighbors have `no_updates` or `not_evaluated`.
  Rejections and `partial` keep exit 0.
