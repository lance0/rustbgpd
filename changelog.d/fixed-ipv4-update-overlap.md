### Fixed

- A neighbor can now replace an IPv4 route after you lower a `block` limit
  below the current count, even if the same UPDATE both withdraws and
  announces the route in its classic IPv4 fields. With Add-Path, only the
  withdrawal with the same prefix and path ID is ignored.
