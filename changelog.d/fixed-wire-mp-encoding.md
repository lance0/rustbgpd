### Fixed

- `rustbgpd-wire` now rejects unsupported MP reachability and withdrawal
  families instead of encoding them as another family. A second IPv6 next
  hop outside `fe80::/10` now returns an encoding error instead of panicking
  in debug builds or emitting an invalid next hop in release builds.
  Use `UpdateMessage::try_build` for unchecked attributes.
