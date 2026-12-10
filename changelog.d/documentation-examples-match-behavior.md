### Documentation

- Aligned the shipped examples, lab, and alert guidance with actual
  behavior: the systemd container unit bounds its best-effort image pull
  with `timeout 60` inside an explicit `TimeoutStartSec=2min` (a stalled
  registry previously failed the whole start under systemd's default
  timeout despite the `-` prefix); the deployment preflight shows the
  `--cap-add=NET_RAW` it needs when interface-only neighbor discovery is
  configured (its raw-socket probe exits 1 under `--cap-drop=ALL`
  otherwise); the `BgpMaxPrefixNearLimit` alert now states the
  consequence by the peer's configured max-prefix action (only Shutdown
  sends Cease; Block and Warning keep the session up); the `labs/rr`
  route-reflector config declares an explicit epoch-1 RFC 8212 posture
  so `--check --strict` exits 0; and the ddos-mitigation example comment
  no longer claims a next-hop match its import chain does not make.
