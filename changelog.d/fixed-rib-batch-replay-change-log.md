### Fixed

- Initial member replay now batches queued ordered-log changes per writer turn
  up to the shared registration page budget, so a large mid-replay publication
  no longer holds discovery and End-of-RIB for one writer turn per logged
  change. Repeated changes to one prefix still take one turn each, and clients
  with an outbound prefix limit drain singly to preserve admission order.
