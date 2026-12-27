### Fixed

- An ignored attribute no longer turns an IPv4 UPDATE into a premature
  End-of-RIB marker. Fatal attribute errors now include the route diagnostic.
- Prefix filters validate lengths on removal. A deferred request containing
  only ignored filter types no longer starts a refresh.
- Labeled routes ignore reserved label bits and send them as zero. A stray
  Partial bit on the BGP-LS Attribute no longer withdraws valid reachability,
  and unrelated route families no longer carry the attribute.
- The RPKI cache client uses TCP keepalives, checks expiry before its first
  query, and continues requesting a full table after No Data. A conflicting
  session ID in an unsolicited response or duplicate Cache Response now
  closes the connection and clears that cache's data.
