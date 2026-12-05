### Upgrade notes

- A large FlowSpec rule set can exceed a client's default 4 MiB gRPC message
  limit when `ListFlowSpecRoutes` returns it whole; set `page_size` and
  follow `next_page_token`. A daemon that predates paging ignores
  `page_size` and answers whole with an empty token, so a paging client
  works against it.
