### Fixed

- Oversized BGP message errors report the encoded byte count without
  claiming a 4,096-byte limit when the encoder allows extended messages.
