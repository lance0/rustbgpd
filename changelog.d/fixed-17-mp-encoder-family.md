### Fixed

- Without classic IPv4 announcements, a bad `NEXT_HOP` such as `0.0.0.0` no
  longer withdraws MP routes or resets withdrawal-only sessions ([RFC
  4760](../docs/reference/rfc-notes.md#3--mp_reach_nlri-type-14)).
- Reset notifications include the whole bad MP_REACH next-hop attribute or
  PMSI Tunnel attribute. PMSI reports Attribute Length Error or Optional
  Attribute Error, not Malformed Attribute List.
