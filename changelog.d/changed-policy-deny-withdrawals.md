### Changed

- A policy reload that denies many routes blocks the RIB for a shorter time
  when many clients share the policy. To find out which clients had a withdrawn
  route, the RIB searched its table once for every client. Now it searches once
  for all of them. Clients with route-server control communities still search
  for each route with a community that can suppress it.
