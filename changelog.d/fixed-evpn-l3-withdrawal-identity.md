### Fixed

- Linux EVPN L3 cleanup remembers which IP-VRF installed a neighbor after
  the last route using it is withdrawn. Retries and shutdown leave a
  replacement row alone rather than deleting it using the old address or
  interface index. Moving a VRF to a new route table no longer makes
  forwarding wait for cleanup of the old table. If the daemon cannot
  verify the original device, it leaves the rows untouched, including
  at shutdown. A complete link inventory that confirms the device is gone
  retires its receipts without sending deletes. Editing a VRF's router
  MAC or local VTEP no longer strands cleanup of rows installed under the
  previous values: the delete is authorized by the device's unchanged
  table, VNI and VRF association, while readiness still reports the
  mismatch until the kernel is reprogrammed.

- Withdrawing an all-active route leaves its L3 nexthop group in place
  while the route still depends on it. Cleanup checks the observed group
  ID before removing an FDB row and leaves replacement rows alone.
