### Fixed

- **Neighbor reads keep being answered under frequent polling while a policy
  change waits on sessions**: between two steps of such a change rustbgpd now
  skips reads whose client has already given up, instead of spending its turn on
  them and leaving newer reads to time out as well.
