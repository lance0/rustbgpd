### Changed

- Grouped single-best unicast peers can now use the paced reload path
  when an export policy changes attributes but still denies the same
  routes. The comparison can cover up to 14,336 denials in an ordinary
  hash table, up from 56. A change in which routes are denied still takes
  the authoritative path.
