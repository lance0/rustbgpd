### Fixed

- After a short link failure, IPv4 `[[fib_tables]]` routes return about
  200 ms after link recovery, even if BGP stayed up and Linux silently
  removed the routes.
