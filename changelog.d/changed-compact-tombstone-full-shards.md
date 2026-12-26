### Changed

- Route tables that stay the same size while their routes keep changing no
  longer double their memory over time. Deleted entries used to fill up a part
  of a table until that part doubled; now it is rebuilt at its current size,
  which takes less time than doubling it. A part that is more than about 7/8
  full of live routes still doubles, once. With 150 EVPN clients and 37,250
  routes, memory grew by 5 MB instead of 30 MB during 300 rounds of changes. A
  table of a million unicast routes can have a step of 11 to 13 ms when more
  than 60,000 new prefixes have replaced old ones; doubling took 18 to 25 ms.
