### Upgrade notes

- On Linux, `rustbgpd --check` now exits 1 for an unsafe local gRPC socket
  directory or ancestor. For private directories, remove group and world
  write access with `chmod go-w`. An ownership mismatch or inaccessible path
  produces a note. Unsafe modes fail the check regardless of owner.
  The check inspects local directories. Unsafe permissions on a build
  machine can therefore fail the check even if the target host is configured
  correctly. Recheck on the target host as the daemon user.
