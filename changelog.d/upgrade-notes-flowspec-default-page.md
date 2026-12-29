### Upgrade notes

- `ListFlowSpecRoutes` now returns the first 100 rows at most when you omit
  `page_size` or send zero, so follow `next_page_token` until it is empty.
