### Fixed

- A reload that applies changes one step at a time now keeps `.rpol` import
  roots, the graph size limit and the test requirement with the accepted policy
  files. `rbgp config effective` can resolve the imports after one reload, and
  `rbgp config diff` no longer shows the same change again.
