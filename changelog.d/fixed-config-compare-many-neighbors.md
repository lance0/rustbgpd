### Fixed

- Startup, SIGHUP and config transactions are much faster with thousands of
  neighbors. With no route-reflector client and no explicit `cluster_id`, the
  daemon searched the whole neighbor list once for each neighbor to derive the
  cluster ID, then discarded the result. With 5,000 neighbors, comparing two
  configs took about 1.2 s inside the peer manager and now takes about 40 ms;
  a SIGHUP without changes went from about 2.2 s to 0.2 s. A SIGHUP that changes TCP-AO keys or outbound prefix maximums had
  the same kind of search in two more places, which is gone. A reload that has
  to update many neighbors one by one still searches the list for each.
