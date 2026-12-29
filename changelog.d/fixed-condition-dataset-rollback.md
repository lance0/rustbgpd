### Fixed

- After a rejected reload, a neighbor's conditional advertisement now follows
  the restored configuration. Before, a reload that changed only a dataset read
  by a `condition_policy` could be refused and rolled back while a route change
  for the condition arrived. The condition could then keep the decision it had
  made with the refused contents: the neighbor kept a route it should not have,
  or missed one, until the condition's routes changed again. A route refresh did
  not repair it. A `settle_time` that was already running could also start over.
  **Operator-visible:** a rejected reload no longer undoes the decisions of
  conditional advertisements whose definition and condition datasets it left
  alone.
