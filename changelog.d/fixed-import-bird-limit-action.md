### Fixed

- **`rbgp config import` max-prefix actions**: BIRD `import limit` actions
  `block` and `warn` now translate to `max_prefix_action = "block"` and
  `"warning"` instead of silently falling back to latched shutdown. BIRD
  `action restart`, unrecognized trailing limit tokens, FRR `maximum-prefix`
  options outside `warning-only`, and dropped BIRD `local`/`neighbor` port
  options now emit warnings and exit 2.
