### Documentation

- [Known issues](../docs/reference/known-issues.md#open-issues) now
  states that a receiver resynced inside a post-restart EVPN selection
  hold continues to have later resyncs, operator soft refreshes and peer
  route refreshes served for its other families while its EVPN rebuild
  waits for the release; only a receiver evicted by the owed-row cap or
  cursor overflow stays unserved for every family for the rest of the
  hold.
