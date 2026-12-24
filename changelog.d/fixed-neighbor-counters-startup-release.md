### Fixed

- `rbgp neighbor` shows how many routes each neighbor has been sent while
  rustbgpd sends the first tables after a planned restart. Before, this count
  could be unknown (`?`, or `rib_status: timeout` in JSON) until every table was
  sent. The more routes and different export policies, the longer that took. The
  count now grows as the routes go out.
