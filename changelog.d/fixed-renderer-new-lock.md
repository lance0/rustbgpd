### Fixed

- `rs-config-render` refuses a new lock without mode `0600` before writing a
  host fence. A restrictive umask could leave a failed activation requiring
  recovery.
