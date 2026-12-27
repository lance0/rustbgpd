### Fixed

- A SIGHUP reload could give `[[fib_tables]]` the kernel table of an
  `[[evpn_ip_vrfs]]` entry that kept running because the EVPN change needs a
  restart. The daemon now refuses such a reload and says to make both changes
  with a restart. The same holds for `discard_path_attributes = [8]` while
  `honor_blackhole = true` runs until a restart. `rustbgpd --diff` and
  `rbgp config plan` show the conflict before you reload.
- A reload no longer refuses a file that changes a gRPC listener together with
  its `[security.grpc.roles]`. Both wait for a restart, and the rest of the
  file is applied.
