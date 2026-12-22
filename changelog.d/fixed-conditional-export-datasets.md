### Fixed

- During a dataset reload, a neighbor's conditional advertisements and
  export policy now read the same dataset contents for each unicast export
  decision. Previously, moving a prefix between two lists could briefly
  announce a route that both configurations blocked.
