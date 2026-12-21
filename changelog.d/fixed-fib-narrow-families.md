### Fixed

- Narrowing `[[fib_tables]].families` during a runtime table edit or reload
  could leave daemon-owned routes in the removed family out of kernel checks
  and delete a foreign route that had replaced one, and concurrent peer-group
  changes could bring the removed rows back. Rustbgpd now keeps those routes
  in its kernel checks; if it finds a foreign BGP route where it had replaced
  one of its own in the removed family, it leaves the foreign route in place
  and stops claiming it instead of deleting it.
  **Operator-visible:** if withdrawing a route in a removed family fails, the
  table edit is rolled back and SIGHUP is refused as known divergence until
  the kernel withdrawal failure is resolved and rustbgpd is restarted; the
  edit is no longer accepted while leaving the route to be stranded at
  shutdown.
