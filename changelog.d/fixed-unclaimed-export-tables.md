### Fixed

- The RIB now frees an unused shared export table when its last waiting
  client disconnects or changes policy. Previously the table could stay in
  memory and receive updates until another client registered.
