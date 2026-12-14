### Changed

- The Linux FIB installer writes `fib-owned.json` without indentation to
  reduce the cost of saving large route tables. The file stays at version 5.
  Both old and new readers accept either layout. Use a JSON parser rather
  than matching lines when checking the file.
