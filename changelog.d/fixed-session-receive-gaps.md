### Fixed
- A peer's large NOTIFICATION is accepted as soon as our OPEN is sent, so a
  legal 5000-octet Cease in OpenSent/OpenConfirm is not answered with 1/2.
- Inbound ROUTE-REFRESH is authorized by our advertised Route Refresh
  capability, not the peer's, so ORF-only and enhanced-only peers can refresh.
- An administrative Hard Reset keeps the prior actionable error instead of
  replacing it with a generic Hard Reset message.
