### Fixed

- When a session was already waiting on a full RIB mailbox and refused a
  policy, peer-group or neighbor edit, or a reload, the daemon exited with
  status 70 although the session had changed nothing. Such an edit is now
  rejected, and any peer already changed gets its earlier policy back; retry
  it once the RIB catches up. A full mailbox can still end in a recovery fence
  when the outcome is not proven: a lost or late reply, a neighbor edit that
  took effect in part, or a session that already runs the new policy and
  refuses to give it up.
