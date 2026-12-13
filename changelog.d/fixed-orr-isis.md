### Fixed

- ORR ignores the two reserved bits of one-byte IS-IS metrics. When several
  nodes advertise the same link address, the lowest canonical node key wins
  regardless of arrival order.
