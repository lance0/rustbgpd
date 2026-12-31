### Fixed

- A MULTI_PROTOCOL capability with an unrecognized AFI/SAFI decoded as
  `Capability::Unknown` now keeps the received reserved octet, so re-encoding
  returns the original capability bytes and equality distinguishes the octet.
  Before, the reserved octet was replaced with zero.
