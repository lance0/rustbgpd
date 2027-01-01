### Fixed

- Small unicast FIB updates now share the table name and status reason
  instead of keeping two extra allocations per changed route.
