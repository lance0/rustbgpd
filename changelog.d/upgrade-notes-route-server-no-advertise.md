### Upgrade notes

- On a route server, clients can now receive routes that rustbgpd withheld
  before: those that another client sent with `NO_ADVERTISE`. This includes
  blackhole requests: a route with `BLACKHOLE` and `NO_ADVERTISE` now reaches
  the other clients, unless `honor_blackhole` is on. To keep withholding these
  routes, set `interpret_rfc1997 = true` on the clients or their peer group,
  which also withholds `NO_EXPORT` routes. Changing the setting resets the
  sessions of those clients, so plan it for a maintenance window or set it
  before the upgrade; earlier releases accept it too. To withhold only the
  routes with `NO_ADVERTISE`, or only blackhole requests, deny them in the
  clients' export policy.
