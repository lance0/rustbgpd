### Fixed

- When one update group held clients with more than eight different export
  settings, a policy reload re-checked every later client from scratch instead
  of reusing earlier results. Clean and authoritative policy reloads now keep
  up to 128 export-setting profiles per payload variant (256 per group), so
  repeated settings are reused without raising per-row memory. Ordinary
  distribution and initial replay keep their 8-per-variant / 16-per-group cap
  independently.
