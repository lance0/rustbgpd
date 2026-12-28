### Fixed

- The BIRD snapshot converter identifies empty community lists on refusal.
  The [migration guide](../docs/cookbook/route-server-migration.md) shows how
  to check those captures and interpret a displayed local preference of 100
  when the eBGP route carries no such attribute.
