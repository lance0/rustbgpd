### Added

- The daemon now warns when the kernel's link list stays incomplete and it
  therefore cannot apply or check blocking on Ethernet Segment ports that must
  not flood. The warning names these ports, or the bridge for a segment without
  an `interface`, and repeats at most every ten minutes. A log line says when
  the list is complete again. The EVPN troubleshooting guide explains what to
  check.
