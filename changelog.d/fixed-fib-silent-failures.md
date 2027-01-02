### Fixed

- A daemon with `[[fib_tables]]` but without `CAP_NET_ADMIN` logs a startup
  error naming the capability and packaged drop-in, also with no routes.
  `rbgp doctor` fails, `rbgp health` shows the kernel tables do not work, and
  `/readyz` still describes BGP only.
- When another program changes a rustbgpd route in Linux, the daemon logs one
  warning with both next hops and `rbgp doctor` warns while the BGP route is
  missing.
- The shipped alert rules now cover BGP routes missing from Linux:
  `BgpFibKernelFailures` and `BgpFibRoutesRejected`.
  [Read the alerts](../docs/reference/operations.md#general-unicast-fib).
