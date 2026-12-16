### Changed

- A small batch of Linux route installs no longer requires copying the
  whole ownership table before writing to the kernel. The daemon still
  records the intended routes on disk before sending them.
