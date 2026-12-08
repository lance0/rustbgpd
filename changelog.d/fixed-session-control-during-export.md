### Fixed

- Sessions check for queued control commands between batches of outbound
  updates. Import-policy explanations and rejected-route queries no longer
  have to wait for an entire shared export encode before they can be answered.
