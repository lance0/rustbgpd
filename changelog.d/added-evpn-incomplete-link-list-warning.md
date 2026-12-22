### Added

- The daemon now warns when the kernel's link list stays incomplete and lacks a
  port that must not flood. The warning names the ports, repeats at most every
  ten minutes, and a log line says when it is over. The EVPN troubleshooting
  guide explains what to check.
