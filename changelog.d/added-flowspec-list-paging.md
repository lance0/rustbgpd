### Added

- `RibService.ListFlowSpecRoutes` pages its selected, received and advertised
  views. `page_size > 0` returns at most that many rules (clamped to 1000) in
  AFI, RD, rule, source and path order, with `next_page_token`,
  `total_count` and `page_version`; the signed token refuses a changed view
  or family with `INVALID_ARGUMENT` and any rule change between pages with
  `ABORTED`, as the family route pages do. FlowSpec walks keep their own
  versions: unicast churn does not end them, and FlowSpec churn does not
  end unicast or family walks. `page_size = 0` keeps the whole-view answer;
  no default page applies. `rbgp flowspec` now fetches every page. See
  [Paging FlowSpec listings](../docs/reference/api.md#paging-flowspec-listings).
