### Fixed

- **EVPN dataplane timeout when the kernel stops answering**: when the kernel
  stops answering on the netlink socket during a pre-write target or
  foreign-entry check, the EVPN dataplane now waits once and stops writing for
  that round (and stops shutdown cleanup after the first wait). Before, it
  waited up to 30 seconds for every remaining MAC. An ordinary error for one
  MAC, such as a missing device, still does not stop other VNIs or MACs. The
  next round retries the skipped MACs, VNIs without a failure first, so one
  silent device no longer holds back the MACs of the others.
