### Fixed

- A neighbor or peer group that is deleted over the API and then added again
  no longer keeps its old outbound prefix limit. Before, prefixes above that
  limit were still not sent, and only a restart or a change of the limit in
  the configuration file cleared it.
