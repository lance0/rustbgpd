### Upgrade notes

- When every client moving to an export-policy group has an outbound
  prefix limit, the first mover can build the destination in one RIB turn.
  An unlimited client can still be in the original group. Emptying that
  group can free its table in one turn. Updates for unrelated peers can
  wait through either operation during a change or rollback. Each limited
  client also incurs its own resync and regroup bookkeeping.
  During startup, summary capture can revisit family waiters for each client.
