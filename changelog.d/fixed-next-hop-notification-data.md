### Fixed

- A session reset caused by an invalid MP_REACH next hop now sends the received
  attribute as the NOTIFICATION data, as RFC 4271 requires, instead of only the
  address octets.
