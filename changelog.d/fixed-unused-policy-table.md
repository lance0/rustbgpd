### Fixed

- A client that connects with an export policy no other client uses no longer
  waits forever for its first table, with the RIB task using a full CPU core,
  after a policy reload or rollback ended without using a table that it had
  waited for. This could happen when the clients in that change went away or
  the change was rolled back before they moved to the table.
