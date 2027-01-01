### Fixed

- Keep taking routes while a BMP collector with the `loc_rib` view gets its
  table. For every 256 rows the daemon searched the whole Loc-RIB, and
  incoming routes waited meanwhile. If a collector connected while two
  neighbors sent a million routes each, routes waited for several seconds,
  and a configuration apply, abort or timer rollback could fail with
  `RIB update-group snapshot timed out`. Each route is now read once.
- End the Loc-RIB table of a BMP collector while routes keep changing.
  Changes waited for the whole table, and after 8,192 of them the daemon
  closed the connection and the table started again. They now go out between
  the parts of the table.
  **Operator-visible:** a collector can get changes before the End-of-RIB
  markers, including withdrawals of routes that it does not have yet, and the
  rows are no longer in prefix order. See
  [Loc-RIB monitoring](../docs/reference/configuration.md#rfc-9069-loc-rib-monitoring).
