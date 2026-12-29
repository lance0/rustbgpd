### Fixed

- Legacy unpaged FlowSpec route listings render each row's peer address and
  interface from the RIB reply's own peer snapshot. A scoped neighbor that
  learned a new address after the RIB answered could otherwise be listed
  under the new address.
