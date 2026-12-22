### Fixed

- A policy that reads several datasets now sees their contents together
  during reload and rollback. Previously, a mix of old and new lists could
  briefly admit or advertise a route that both configurations rejected.
