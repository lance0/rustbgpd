### Fixed

- A clean export-policy reload now reconciles changed unicast routes against
  the prepared announcement list by key. A single change during preparation
  no longer makes the RIB inspect the entire list while ordinary UPDATEs wait.
