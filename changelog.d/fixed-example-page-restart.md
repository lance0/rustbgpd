### Fixed

- The Go and Python examples restart a paged listing when a restarted
  daemon rejects the previous page token with `INVALID_ARGUMENT`. They still
  report that error on the first page.
