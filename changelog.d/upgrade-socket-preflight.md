### Upgrade notes

- On Linux, `rustbgpd --check` now exits 1 for an unsafe local gRPC socket
  directory or ancestor. For private directories, remove group and world
  write access with `chmod go-w`. A different owner or an inaccessible path
  produces a note, not a failure. The check inspects directories on the machine
  running it. Unsafe permissions on a build machine can therefore fail the
  check even if the target host is configured correctly. Recheck on the target
  host as the daemon user.
