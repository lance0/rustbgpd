### Fixed

- Re-enabling a BFD-coupled peer advances its BFD membership revision so a delayed local `AdminDown` from the prior disable can no longer stop and hold the re-enabled non-strict BGP session, or leak into a strict peer's new session.
