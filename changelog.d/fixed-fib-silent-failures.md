### Fixed

- A daemon with `[[fib_tables]]` but without `CAP_NET_ADMIN` looked healthy
  while Linux refused all its routes. It now logs an error at startup that names
  the capability and the packaged drop-in, also if it has no routes yet.
  `rbgp doctor` fails, and `rbgp health` shows that the kernel tables do not
  work. `/readyz` still describes BGP only.
- When another program changes a route of rustbgpd in Linux, the daemon now
  logs one warning with both next hops. `rbgp doctor` warns while the BGP route
  is missing.
- The shipped alert rules now cover BGP routes that are missing from Linux:
  `BgpFibKernelFailures` and `BgpFibRoutesRejected`.
  [Read the alerts](../docs/reference/operations.md#general-unicast-fib).
