### Upgrade notes

- On Linux, `rustbgpd --check` now exits 1 for an unsafe local gRPC socket
  directory or ancestor. For private directories, remove group and world
  write access with `chmod go-w`. A different owner or an inaccessible path
  produces a note, not a failure. Recheck as the daemon user on the target host.
