### Fixed

- After a bridge with a VXLAN device is deleted and recreated, EVPN now
  removes the flood entry of a VTEP that was withdrawn in the meantime and
  repeats remote-MAC changes that failed while the device was missing.
  Before, such an entry stayed in the kernel until a restart, and broadcast
  and unknown-unicast traffic kept going to the old VTEP. The same now holds
  for entries taken over after a daemon restart. A device that stays missing
  still causes one attempt and one warning.
