### Fixed

- A rolled-back change that had replaced a max-prefix latched neighbor now
  puts back that neighbor's automatic restart countdown, with its original
  deadline. This covers a multi-neighbor change that fails on a later
  neighbor, a config transaction that fails after its sessions were
  replaced, and a reload that fails after its replacements. Previously the
  neighbor stayed down until an explicit enable while the change reported
  that it had been undone. An enable, disable or new max-prefix incident
  between the change and its rollback still wins.
- A reload that replaces a max-prefix latched neighbor now cancels the old
  incident's restart countdown, as a runtime neighbor change already did;
  the neighbor stays down until an explicit enable.
