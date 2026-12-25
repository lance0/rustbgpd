### Changed

- Paged `per_client_best` export-policy reloads, detached source-departure input pages, and Graceful Restart retention pages now share a 16,384-candidate page budget in addition to their 1,024-prefix/slot cap, keeping multi-path turns bounded at prefix boundaries while always advancing at least one prefix per page.
