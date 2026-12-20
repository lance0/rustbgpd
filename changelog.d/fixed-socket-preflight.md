### Fixed

- `rustbgpd --check` now catches unsafe local gRPC socket directories before
  startup. `rbgp doctor` warns when rustbgpd bound only one wildcard family,
  even if another process answers on the other port. `GetGlobal` now lists
  the BGP socket addresses bound at startup in `bound_listeners`.
