### Fixed

- When code that the RPKI table manager notifies panics, such as a metrics
  update, the daemon logs
  `VRP manager observer panicked; keeping the applied state`. Before, the log
  said that the manager continued with its state as before the message, although
  the cache's update was already in use. An alert that matches the old text no
  longer sees these panics; `bgp_rpki_task_restarts_total{task="vrp_manager"}`
  still counts them.
