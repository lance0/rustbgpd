### Fixed

- A reset, stop, or BFD failure now also removes the routes kept from a
  peer's previous session if its new session is still registering. Before,
  they could stay until the graceful restart timer ended.
