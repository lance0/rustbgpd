### Added

- Static Linux musl builds and release archives
  (`rustbgpd-linux-amd64-musl.tar.gz` and `rustbgpd-linux-arm64-musl.tar.gz`,
  with matching `checksums-linux-{amd64,arm64}-musl.txt` manifests) built
  with `jemalloc` and no dynamic library dependencies, alongside an OpenRC
  service script ([`examples/openrc/rustbgpd`](../examples/openrc/rustbgpd))
  and Alpine Linux / small-router installation guidance in
  [`docs/how-to/deployment.md`](../docs/how-to/deployment.md#alpine-linux-and-small-routers).
  **Operator-visible:** Alpine Linux and other musl or older-glibc hosts can
  run pre-built `rustbgpd`, `rbgp`, `rs-config-render`, and
  `birdwatcher-adapter` binaries directly without matching a glibc 2.31+
  runtime.
