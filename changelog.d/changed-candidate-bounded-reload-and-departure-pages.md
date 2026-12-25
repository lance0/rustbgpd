### Changed

- Policy reloads with `per_client_best` clients, peer departures and graceful
  restarts work in batches of up to 1,024 prefixes or paths. A batch now also
  ends at about 16,384 candidate paths, so that prefixes with many paths no
  longer make it longer. A reload batch that repairs routes changed since the
  reload began keeps only the limit of 1,024 prefixes.
