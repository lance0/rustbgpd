### Fixed

- Frequent client restarts no longer make the daemon's thread count and
  resident memory (RSS) grow. When a neighbor leaves, the daemon frees its
  routes in pages, and each page moved the work to another thread. In a lab
  with 150 EVPN clients and 300 restarts, the daemon now has 17 to 19 threads
  instead of 60 to 97, and its RSS is about 11% lower.
