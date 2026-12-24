### Upgrade notes

- Update alerts that match log text. These messages are gone:

  ```text
  forced outbound refreshes complete
  daemon-owned BLACKHOLE discard route disappeared from kernel; reinstalling
  daemon-owned BLACKHOLE discard route was replaced by a foreign kernel route
  preserving foreign kernel route; releasing BLACKHOLE ownership without delete
  BLACKHOLE discard route already absent in kernel; releasing ownership
  preserving foreign general FIB route during shutdown drain
  ```

  Match these instead:

  ```text
  forced outbound refreshes accepted
  daemon-owned BLACKHOLE discard route is missing from the kernel dump; reinstalling
  BLACKHOLE discard route is gone from the kernel; releasing ownership without delete
  kernel read before the shutdown drain does not show every general FIB route; keeping the missing ones in the owned state
  ```

  Two EVPN messages have a new ending. Match only their beginnings:

  ```text
  dataplane op failed permanently
  L3 op failed permanently
  ```

  The refresh message no longer means that everything was sent: large tables
  can still be on their way to the neighbor.
