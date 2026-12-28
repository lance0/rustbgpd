### Fixed

- The BIRD snapshot converter accepts blank community lists, which BIRD
  prints when filters removed every value, and keeps the values of long
  community lists that BIRD continues on further lines; it dropped those
  without a message. It refuses a capture whose last line was cut off. The
  [migration guide](../docs/cookbook/route-server-migration.md) shows how to
  interpret a displayed local preference of 100 when the eBGP route carries
  no such attribute.
