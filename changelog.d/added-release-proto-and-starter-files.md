### Added

- Release archives now include `share/proto/rustbgpd.proto` and the
  route-server starter files `share/examples/route-server/config.toml` and
  `share/examples/route-server/hygiene.rpol`, plus the route-reflector starter
  config at `share/examples/route-reflector/config.toml`. Debian and RPM
  packages install the schema at `/usr/share/rustbgpd/proto/rustbgpd.proto`
  and the starter files under `/usr/share/doc/rustbgpd/examples/`, so the
  controller and cookbook examples work without a source checkout.
