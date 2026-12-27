### Upgrade notes

- One forwarder now carries both the VRP and the ASPA tables.
  `bgp_rpki_task_restarts_total{task="aspa_forwarder"}` is gone, and
  `task="vrp_forwarder"` counts panics of the shared forwarder. The fatal
  RPKI log no longer reports `task=AspaForwarder`. Update alerts and
  dashboards that select either name; the shipped alert rules match every
  `task` and need no change.
