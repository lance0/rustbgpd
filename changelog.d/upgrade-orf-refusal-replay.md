### Upgrade notes

- Clients whose first IMMEDIATE ORF exceeds 4096 entries now get End-of-RIB instead of the unfiltered table. To receive routes, send a plain ROUTE-REFRESH or an IMMEDIATE filter within the limit.
