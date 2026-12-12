### Changed

- Outbound slice encoding now reads each phase window directly from the pending
  `OutboundRouteUpdate` in place instead of cloning up to 2,048 rows and
  aligned side columns into a temporary update per slice.
