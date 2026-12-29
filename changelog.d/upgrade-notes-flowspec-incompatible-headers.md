### Upgrade notes

- Omit rules with incompatible headers when replaying saved FlowSpec intent.
  Plain, leased and guarded adds now return `INVALID_ARGUMENT` for ICMP
  with ports or TCP flags and for conflicting protocol or fragment tests.
  You can still delete an old rule by its saved key. Splitting it into
  separate rules can make previously inactive filters match traffic.
  This check does not apply to routes learned from neighbors.
