### Fixed

- Re-enabling a BFD-coupled peer advances its BFD membership revision so a delayed local `AdminDown` from the prior disable can no longer stop and hold the re-enabled non-strict BGP session (including at a reload policy-walk seam), or leak into a strict peer's new session. Because disabling and re-enabling (even rapidly) now restarts the BFD session under the new revision, strict BFD peers wait for the restarted BFD session to reach `Up` before re-establishing BGP.
