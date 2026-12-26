### Changed

- The `.deb` and `.rpm` packages install the route-server and route-reflector
  starter files under `/usr/share/rustbgpd/examples/`. Minimal container
  images leave out `/usr/share/doc`, where they were before.
  **Operator-visible:** the old paths under
  `/usr/share/doc/rustbgpd/examples/` are now links to the new ones.
- `install.sh --tag` accepts a version without the leading `v`, as image tags
  have it, for example `--tag 0.90.3`.
