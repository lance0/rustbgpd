### Fixed

- `rbgp flowspec` lists numeric operators once (`port==80`, `proto>=6`), and
  every listed match pastes back into `--match`. A quoted range such as
  `--match "port>=1024 & <=65535"` is one component, not four.
