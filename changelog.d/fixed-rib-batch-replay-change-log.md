### Fixed

- Initial member replay now batches queued ordered-log changes per writer turn
  up to the shared registration page budget (stopping before any repeated
  prefix to preserve per-key wire order), so a large mid-replay publication no
  longer holds discovery and End-of-RIB for one writer turn per logged change.
