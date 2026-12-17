### Added

- `bgp_rib_export_attr_sets` counts live export-modified attribute sets. A set
  shared by many routes counts once. Separate copies with identical attributes
  count separately. Compare this diagnostic gauge after updates settle.
