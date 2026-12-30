### Fixed

- Spaces around the commas in `RUST_LOG` no longer make the daemon reject
  or misread the next directive. A space before a non-ASCII character could
  also stop the daemon at startup.
