### Fixed

- `rbgp rib --prefix PREFIX advertised PEER --explain` now reports
  `exact_export_rejected` when the session cannot encode the selected
  Add-Path route, even without a source selector.
