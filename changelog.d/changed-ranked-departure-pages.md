### Changed

- Route servers send fewer small withdrawals after a neighbor disconnects
  when all receivers of the family belong to update groups and at least one
  group uses `per_client_best`. With no other UPDATE waiting, rustbgpd sends
  larger batches. An unrelated UPDATE arriving during a batch can wait
  longer for that batch to finish.
