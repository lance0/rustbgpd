### Fixed

- Passing `--prefix` or `--longer` before `rib vpn` or `rib labeled` now
  says to put them after `vpn` or `labeled`, instead of suggesting the
  unfiltered `rbgp rib vpn` or `rbgp rib labeled` read. Diagnostic text only;
  the parser and accepted spellings are unchanged.
