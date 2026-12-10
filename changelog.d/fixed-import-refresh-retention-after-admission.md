### Fixed

- After an import policy change commits, a disconnect no longer keeps routes
  under GR or LLGR if the peer still owes a replay under the new policy. This
  includes a refresh queued but not yet completed, and one deferred after a
  state query timed out. See the [reload matrix](../docs/reference/reload-matrix.md)
  for the difference between basic and Enhanced Route Refresh.
