### Fixed

- IPv4 routes in `[[fib_tables]]` return to the kernel about 200 ms after
  their interface comes back. They could be missing for up to 30 seconds after
  a short link failure that no BGP session noticed, while status showed them
  as installed, because Linux removes them without a notification.
