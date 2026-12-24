### Changed

- rustbgpd uses less memory to keep EVPN routes for a neighbor. In a test
  with one private Adj-RIB-Out and 200,000 distinct MAC addresses under one
  route distinguisher, the route table and its index used 31.26 MB instead
  of 46.99 MB. At one million MAC addresses they used 163.39 MB instead of
  289.22 MB. These figures exclude shared attributes and other daemon memory.
