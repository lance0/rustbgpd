### Fixed

- `rbgp neighbor` shows route counters while rustbgpd sends the first tables
  after a planned restart. Before, they stayed unknown (`?`, or
  `rib_status: timeout` in JSON) until every table was sent, which took about
  a minute with 400,000 routes and 100 clients that each had their own export
  policy. The sent count now grows as the routes go out.
