### Fixed

- A returning client that finishes its initial table during a paged export
  policy reload can now receive just the shared policy changes. Previously
  the RIB could pause other clients while it rebuilt and resent the whole
  table for that client. An unfinished replay still takes a separate step.
