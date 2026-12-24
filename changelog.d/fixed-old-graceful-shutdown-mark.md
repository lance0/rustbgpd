### Fixed

- A dynamic neighbor no longer comes back in graceful shutdown because of a
  mark from before a static neighbor used its address. Deleting the static
  neighbor now drops the saved mark. Without a static neighbor in between, the
  mark is kept as before.
