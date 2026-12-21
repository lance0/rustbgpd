### Fixed

- While a new client was receiving its first table, a burst of route changes
  could delay its setup and End-of-RIB because rustbgpd processed one queued
  change per turn. Initial replay now handles queued changes in batches up to
  the existing per-turn limit, so a large update in the middle of replay no
  longer delays the client's table and End-of-RIB. Repeated changes to one
  prefix still take one turn each, and clients with an outbound prefix limit
  still process one change at a time to preserve admission order.
