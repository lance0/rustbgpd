### Fixed

- EVPN BUM flood-flag and single-active AC-gate bridge-port netlink writes no
  longer wait indefinitely for a kernel reply: an unanswered write times out
  after 2 seconds and a closed netlink connection fails at once, keeping the
  port unconfirmed until a subsequent complete link dump settles its observed
  state (guarded by interface name and index), and logging failed or incomplete
  shutdown restores at `WARN` instead of treating them as clean. Also fixed a
  bug where a failed or unconfirmed AC-gate unblock could leave a managed CE
  port disabled on shutdown.
