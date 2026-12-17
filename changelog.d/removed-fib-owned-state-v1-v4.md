### Removed

- The general FIB installer now reads only v5 `fib-owned.json` receipts.
  It sets aside other versions as `fib-owned.json.stale` and starts without
  claiming any of the routes in them.
