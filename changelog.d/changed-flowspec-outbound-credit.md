### Changed

- Large FlowSpec and VPN FlowSpec announcements and withdrawals now spend
  more outbound credit. At 150 peers, a peer can queue about 18,500 rules
  with 16 ports and eight packet-length ranges instead of 111,000. Compare
  `bgp_rib_outbound_credit_units` with `bgp_rib_outbound_credit_rows` to
  see the weighted charge and the raw queue size in rows.
