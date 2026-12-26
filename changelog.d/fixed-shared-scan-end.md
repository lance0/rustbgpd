### Fixed

- Clients that join a shared routing-table scan after it starts no longer
  have to wait for route changes to pause to receive End-of-RIB. Previously,
  clients that had seen the whole table could keep the scan busy with
  changes while later clients still needed part of the table.
