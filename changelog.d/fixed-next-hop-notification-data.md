### Fixed

- An UPDATE with an invalid NEXT_HOP that must reset the session now sends the
  received NEXT_HOP attribute as the NOTIFICATION data, as RFC 4271 requires,
  instead of only its four address octets. The same applies to a session reset
  caused by an invalid MP_REACH next hop.
