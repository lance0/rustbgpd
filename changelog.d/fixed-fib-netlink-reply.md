### Fixed

- The Linux `[[fib_tables]]` worker no longer waits indefinitely for a kernel
  reply or reports an unacknowledged route change as successful. It checks
  the kernel table on a new connection before retrying.
