### Upgrade notes

- The daemon now refuses some wrong values that it loaded before. Correct them
  before you upgrade. `rustbgpd --check FILE` with the new binary names the
  first one it finds:
  - an interface name that Linux does not allow, for example with `/` or `:`,
    in `[[ethernet_segments]].interface`, in `[evpn_core_isolation].uplinks` or
    as the `interface` of an interface-only neighbor. The last one also has the
    limit of 15 bytes now;
  - `originator_ip = "0.0.0.0"` or `"::"` in `[[ethernet_segments]]`;
  - `local_vtep_ip = "255.255.255.255"` in `[[evpn_instances]]`;
  - an `.rpol` policy that adds a FlowSpec traffic rate as a raw extended
    community with a negative rate or NaN. Use the rate 0 to discard traffic.
- Failed `.rpol` tests fail `rustbgpd --check`. They block daemon startup
  and reload only with `require_passing_tests = true`. For tests of raw
  route target removal, see the note on `rbgp policy check`.
