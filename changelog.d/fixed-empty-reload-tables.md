### Fixed

- Adding or removing an empty `[bmp]`, `[rpki]`, or `[gnmi_dialout]` table
  no longer requests a restart, reapplies dial-out targets, or adds a
  history entry on reload. Nondefault settings still count as changes.
