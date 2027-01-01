### Added

- Alpine Linux and older glibc hosts can run the static musl builds of
  `rustbgpd`, `rbgp`, `rs-config-render` and `birdwatcher-adapter` without
  shared libraries. The daemon uses `jemalloc`. Download
  `rustbgpd-linux-amd64-musl.tar.gz` or `rustbgpd-linux-arm64-musl.tar.gz`
  and the matching `checksums-linux-{amd64,arm64}-musl.txt` file. See the
  [OpenRC service script](../examples/openrc/rustbgpd) and
  [installation instructions](../docs/how-to/deployment.md#alpine-linux-and-small-routers).
