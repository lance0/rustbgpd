### Changed

- The first unicast table of a client without an update group, which goes
  out in small steps from 10,000 routes, now needs fewer UPDATE messages.
  The routes of each step were packed alone: 2.6 times as many messages as
  for the whole table at once in a test with 400,000 IPv4 routes and 300
  sets of path attributes, and twice as many with Add-Path. The routes of
  steps that run together are now packed together, and the client gets 3 to
  9 percent more messages than for the whole table at once. An export-policy
  change to such a client is packed in the same way.
