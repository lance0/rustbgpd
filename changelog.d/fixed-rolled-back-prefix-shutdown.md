### Fixed

- After a reload or `SetPeerGroup` restores the previous settings, rustbgpd
  requests a restart for a neighbor stopped solely by a tighter inbound
  prefix limit. The disconnect still occurs. Dynamic neighbors must
  reconnect. Static neighbors still wait for BFD if it signaled a failure
  before rustbgpd handled the prefix-limit notice. The rejection lists restarts and
  neighbors that remain disabled, even after a policy-only change. It
  shows the scope, count, limit and enable command for those still down
  and counts omitted entries. A failed restart request preserves the
  scheduled restart.
