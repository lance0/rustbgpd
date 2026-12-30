### Fixed

- Post-removal BFD `AdminDown` repetition (RFC 5880 §6.8.16) is now capped at
  five minutes. This covers `DetectMult = 255` at the 1-second slow rate
  but can be shorter than the peer's detection time. Retries stop when
  the next one would reach or exceed the deadline. Previously,
  a peer advertising a large `RequiredMinRx` (up to `u32::MAX` ≈ 71.58 minutes)
  could pin removed-peer linger entries and timer heap nodes for up to 12.67
  days.
