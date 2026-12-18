### Upgrade notes

- Routes learned from eBGP no longer carry RFC 8097 Origin Validation State
  Extended Communities into import policy or the RIB by default. Operators
  whose iBGP/route-reflector policy reads OV state relayed from an eBGP peer
  lose that state after upgrading; set `accept_origin_validation_state = true`
  on the neighbor or peer-group for an adjacent AS under common administration
  whose validation state is trusted.
