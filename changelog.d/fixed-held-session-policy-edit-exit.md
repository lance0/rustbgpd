### Fixed

- When a session was already waiting on a full RIB mailbox and refused a
  policy, peer-group or neighbor edit, or a reload, the daemon exited with
  status 70 although the session had changed nothing. An import-policy or
  prefix-limit change that such a session refuses is now rejected, and any peer
  already changed gets its earlier policy back; retry it once the RIB catches
  up. A lost or late reply from a session can still end in a recovery fence,
  because the outcome is then not proven.
