### Fixed

- A route-server policy reload that missed preparation could start sending to
  just one client while the others waited, even on a table without control
  communities. When the new policy can change communities and no source
  carries any, the first client can now start alongside its peers without
  scanning the whole table.
