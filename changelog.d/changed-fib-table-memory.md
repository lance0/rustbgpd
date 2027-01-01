### Changed

- `[[fib_tables]]` uses less memory to reconcile large tables and serve paged
  route listings. The owned-state file format and route listing order are
  unchanged. The first page after a change can take longer because it prepares
  the listing order on demand. Each page still reads the latest published snapshot; changes
  between requests can cause rows to repeat or be skipped.
