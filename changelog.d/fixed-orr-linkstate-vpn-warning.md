### Fixed

- A configuration with `orr_vantage` and only `linkstate_vpn` peers no longer
  warns that the ORR topology feed is empty or fails `--check --strict`.
  Either BGP-LS family now counts as a topology feed.
