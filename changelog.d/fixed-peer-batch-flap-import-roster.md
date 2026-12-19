### Fixed

- Peer manager now batches import-roster publications across each ordinary
  session-notification cohort (publishing before retirement waits so concurrent
  import-policy stats reads never see an exited session) and across consecutive
  queued inbound connection accepts (up to 64 per batch, ending before any
  other command or shutdown), avoiding quadratic roster rebuilds and sorts
  during mass dynamic peer flaps and reconnects.
