### Fixed

- Reflectors keep eligible Ethernet A-D per ES routes with Partial on the ESI
  Label attribute. Re-added `auto-lacp` bonds await a fresh probe before
  advertising Type 1/4. Flood repairs keep known unicast blocked on inactive
  single-active segments. Type 5 gateways switch to the single-active backup
  on loss of segment reachability.
- Coalesced carrier loss and recovery still drain for the full delay. After
  rebinding, stale events cannot set or clear the replacement's drain. A
  returning interface gets a fresh carrier check and any missed drain or
  recovery.
- Live edits cannot even briefly assign two segments to a VNI or leave a
  gateway overlay without its L2VNI. EVPN route changes get five seconds total
  for RIB admission and reply.
