### Fixed

- A peer that advertises Multiprotocol only for families rustbgpd does not
  support no longer gets IPv4 unicast by default. Its OPEN is refused with
  Unsupported Capability, as for any other family mismatch.
