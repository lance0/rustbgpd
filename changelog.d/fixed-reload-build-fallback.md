### Fixed

- `bgp_rib_paced_fallback_total{job="reload_build"}` no longer counts an
  export-policy reload that reuses a destination table or defers all members
  without building one. A batch that builds several tables in one turn still
  counts once.
