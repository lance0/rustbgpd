### Changed

- While the RIB retires a group table after a policy reload, an established
  source's unicast UPDATE can start its first route chunk in its admission
  turn when the next queued message closes the distribution window. The
  existing chunk budget and FIFO order still apply.
