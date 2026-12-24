### Fixed

- After a reload or `SetPeerGroup` restores the previous settings, rustbgpd
  requests a restart for a neighbor stopped solely by a tighter inbound
  prefix limit. The disconnect still occurs. Dynamic neighbors must
  reconnect. Static neighbors still wait for BFD if it signaled a failure
  before rustbgpd handled the prefix-limit notice. The rejection reply lists
  the neighbors for which a restart was requested and those that remain
  disabled (including after a policy-only change), with the scope, count,
  limit and enable command for disabled neighbors, and the number of omitted
  entries. A failed restart request preserves the scheduled restart.
