### Fixed

- Reject policy chains whose combined static loops over named ASN sets
  exceed the 1,000,000-step evaluation fuel limit at config load, reload,
  test, and API validation time. Previously, each `.rpol` policy was
  checked on its own, so repeating loop-heavy policies in a chain loaded
  and then ran out of fuel at runtime, denying routes that fell through.
