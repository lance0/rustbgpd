### Fixed

- An RPKI or ASPA update that found a neighbor's session busy for more than
  100 ms (500 ms with `[rpki] local_revalidation`) was not applied to the
  routes already received from that neighbor until the next update or policy
  change. A route that had become invalid could stay accepted, and one that had
  become valid could stay rejected. The session now applies the update as soon
  as it has time again, once however many updates found it busy. If an earlier
  policy or dataset change still owes that neighbor a Route Refresh, the session
  then sends it too, also with `[rpki] local_revalidation`.
