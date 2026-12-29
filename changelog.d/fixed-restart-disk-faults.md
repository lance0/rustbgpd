### Fixed

- `rbgp prepare-restart` now fails when the state directory is full, read-only
  or not writable for the daemon, or when its disk does not answer within
  5 seconds. Before, it reported success, and the stop then sent every neighbor
  a Cease because the daemon could not write its restart marker. A start with a
  read-only state directory says that the directory is not writable, and why,
  instead of `failed to remove socket` or a hint about `/proc/self/fd`.
  **Operator-visible:** `rbgp prepare-restart && systemctl restart rustbgpd`
  keeps the daemon running on such a disk. Fix the disk first; see
  [Full or read-only disk](../docs/how-to/deployment.md#full-or-read-only-disk).
