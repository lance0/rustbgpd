# Released v0.87.0 runtime-state samples

These files were emitted by the official Linux amd64
`ghcr.io/lance0/rustbgpd:0.87.0` image (`sha256:f8cd2208555d8bb1352a218e361a282e0a2af8a941c2b784d2b95938774ba9f5`),
then copied unchanged from isolated containers. They are reader-regression
samples for a named release, not a supported-minor window or upgrade/downgrade
promise. `capture.json` records bytes and SHA-256 for every archived file, and
repeats the image and binary digests.

- `config-history/v2-*.json`: fresh boot snapshot written by the daemon; v2
  payload with exact normalized TOML.
- `commit-confirm/`: v3 pending authority (`locator.json` is the config-adjacent
  locator, `commit-confirm-v3-metadata.json` and
  `commit-confirm-v3-prior.toml` are the runtime-state files) captured while a
  confirmed apply was pending. The metadata binds the capture host's raw-file
  device and inode, so boot recovery cannot be replayed from the copy; the
  reader tests decode, check linkage and digests, and supply the recorded
  identity to the raw check.
- `gr-restart.toml`: v3 marker from coordinated SIGTERM shutdown with an
  established GR-enabled peer; `checkpoint_generation` names the warm bundle.
- `warm-bundle-v1/`: shutdown warm checkpoint (`format_version = 2` manifest
  and its content-addressed MRT snapshot) with one IPv4 view and one route.
- `fib-owned.json`: general FIB ownership receipt (envelope version 5) with two
  installed routes under `[[fib_tables]] name = "edge"`, table 1000, metric 200.
- `blackhole-owned.json`: BLACKHOLE ownership receipt (`rustbgpd.blackhole-owned/v1`)
  for `203.0.113.66/32`.
- `crash/panic-*.toml`: panic report written by the release panic hook when
  the test-only lease-expiry fault hook panicked. Shape only: message,
  location, thread, version, timestamp.
- `mrt/*.mrt`: 83-byte MRT dump published by `rbgp mrt-dump` while a static
  peer advertised `203.0.113.0/24`.
- `config.toml`: the subject input config used for the FIB/BLACKHOLE capture,
  not a daemon-written artifact.
- `config-last-persist`: the fresh daemon's `<seconds>.<nanoseconds>` marker.
- `capture.json`: archive index and provenance.

## Capture

The released image ran in an isolated container; single-daemon scenarios used
an internal network only where a peer was needed. The warm/MRT/GR run used a
static eBGP peer and coordinated SIGTERM. The FIB/BLACKHOLE run needed
`CAP_NET_ADMIN` inside the container network namespace and persisted both
receipts from one injected peer. No host network or files were changed; all
capture containers and networks were removed.

Reused older rehearsal evidence: the upgrade rehearsals already exercised
downgrade to v0.87.0 with retained v4 history rows, config and history
rollback, and refused rows written by a newer format; this sample adds the
fresh v2 row and the other state files rather than repeating those histories.
The v0.87.0 release also passed the bounded `config-history` replay in those
rehearsals; its retained old-format behavior is unchanged.

## Reader scope

The frozen reader tests copy these bytes into owner-private temporary
directories and never modify the originals. They check the current reader's
result for history rows, pending authority, marker/bundle linkage, FIB and
BLACKHOLE receipts, panic report shape, MRT decoding, and config freshness.
Durable event history (`events.db`) was removed after v0.78.0 and these
binaries neither write nor read it. Injection leases, graceful-shutdown and
drain state are process-local and have no state file. The EVPN core-isolation
receipt and `fib-owned.json.stale` need a live EVPN/kernel scenario and are not
produced here; the EVPN lock is covered by the v0.75.0 fixture and current
damage tests. The retired v1/v2 locator-free journal is not written by this
release.
