### Upgrade notes

- Check BGP-LS producers before upgrading. In each Local and Remote Node
  Descriptor, sub-TLVs must be complete and their type codes must increase
  strictly, including unknown types. A violation now drops the affected
  NLRI on SAFI 71 or 72 and increments `bgp_bgpls_nlri_discarded_total`.
  Fix the producer and refresh the routes if this counter rises.
