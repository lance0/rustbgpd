### Fixed

- Debian and RPM packages now declare the supported glibc minimum of 2.31.
  Both packages and the release tarball include `rustbgpd-unnumbered.conf`
  as an [opt-in systemd example](../docs/how-to/deployment.md#interface-only-neighbors-opt-in-privilege-drop-in).
  Installing a package does not grant `CAP_NET_RAW`.
