### Fixed

- After a policy reload, the advertised count (`prefixes_sent`) of a client
  that uses route-server control communities could be too high. This affected
  clients with `per_client_best` whose own route was best for a prefix: the
  count could include another client's route that a control community withholds
  from them. The routes sent were right.
