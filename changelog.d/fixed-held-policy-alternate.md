### Fixed

- On batched unicast policy changes and rollbacks during planned restart,
  a route-server client with a complete list of admitted routes keeps its
  ordinary advertisements until selection resumes. Other families and
  permitted hold-exempt routes can update immediately. On release, the
  client gets obsolete path withdrawals and current route attributes before
  any owed End-of-RIB. A successful reload does not mean all clients have
  converged. The configured restart window is usually 120 seconds; a slow
  writer can finish later. Do not rely on a reload to withdraw a frozen
  route immediately. This change covers grouped unicast clients; clients
  receiving multiple paths use a separate export path.
  If two live sessions overlap, a returning session withdraws its own
  obsolete routes before its marker. Its saved list stays within the same
  peer and daemon memory limits; the other session cannot use it.
- A rollback without a saved list keeps its existing behavior. If memory
  runs out at capture, on an admitted write, or during release, only that
  client returns to its existing recovery path. Check
  `bgp_update_group_recovery_fallback_total{cause}` for the memory limit
  or allocation failure; an absent list alone is not a memory failure.
- With 700 clients and 400,400 prefixes, a repair page serves one client
  and examines at most 1,024 route positions. Shared-table bit changes move
  no stored identities. A 4,004-key private overlay can shift 128,128 bytes
  per bulk edit; removing the first of 399,828 private keys can shift
  12,794,464 bytes. With 4,004 more keys, a private list can shift 12.93 MB
  for an edit (12.95 MB if the client receives all prefixes). A page that
  both withdraws and inserts can shift the list twice; growing the buffer
  may copy it once more. The 512 MiB daemon limit permits 38 such full
  private lists alongside one shared pool **before** growth, not 700.
  These are data-movement estimates, not measured pauses. In a 10,000-key
  private list, removing two low keys shifted 319,936 bytes; inserting two
  low keys shifted the same amount. In a separate eight-client release,
  each client grew from 1,027 to 1,154 IPv4 routes. Saved-list memory
  peaked at 105,980 bytes with all eight lists funded.
