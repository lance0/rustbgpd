# Common tasks

Find the procedure for an exchange member, a route reflector client, or a FlowSpec rule.

> **Document class: CURRENT.**

## Exchange members

- [Stage a disabled session or activate it](../reference/configuration.md#administrative-down-admin_down), [add a member](../cookbook/route-server.md#verify), or [remove a session](../reference/operations.md#remove-a-peer).
- [Change a description or prefix limit without a reset](../reference/reload-matrix.md#neighbors), [add IPv6](../reference/configuration.md#ipv6-only-peering-disable_ipv4_unicast), and [check negotiated families](../reference/operations.md#check-session-status).
- [Diagnose an ASN, password, or timer mismatch](../reference/operations.md#debugging-a-session-that-wont-establish), [recover from a low prefix limit](../cookbook/peer-flap-triage.md#3-match-the-teardown-reason), or [trace a flap or cutover](../cookbook/peer-flap-triage.md#2-read-the-session-event-history).
- [Start, check, or undo a drain](../reference/operations.md#rfc-8326-graceful-shutdown-community-planned-maintenance), [suspend or resume a session](../reference/operations.md#enable--disable-a-peer), or [move or renumber a member](../cookbook/route-server.md#move-or-renumber-a-member).
- [Verify path and next-hop transparency](../cookbook/route-server.md#verify), [check received routes and page through results](../reference/operations.md#view-received-routes-from-a-peer), or [resend exports](../reference/operations.md#refresh-outbound-re-send-a-peers-adj-rib-out).

## Exchange filters and routes

- [Refresh an AS-SET or prefix list](../cookbook/ixp-filter-pipeline.md#1-generate-the-resolved-member-data), [check a dataset reload](../reference/rpol-language.md#refresh-failure-and-observability), or [revert a bad filter](../cookbook/ixp-filter-pipeline.md#3-validate-swap-reload).
- [Reject more-specifics](../reference/configuration.md#prefix-length-matching), [limit a leaking member's imports](../reference/configuration.md#per-neighbor-policy), or [check an unregistered prefix or a deny-all filter](explain.md#the-support-ticket-workflow).
- [Suppress or prepend toward one member](../cookbook/route-server.md#member-set-control-communities), [change a live policy chain](../reference/operations.md#manage-policies-peer-groups-and-neighbor-sets), or [check the export decision](explain.md#export-explain).
- [Check a policy file](../reference/rpol-language.md#tests), [dry-run imports](../reference/rpol-language.md#live-rib-policy-dry-runs), [preview export changes](../reference/rpol-language.md#comparing-a-candidate-with-the-installed-export-chain), or [check term hits](../reference/rpol-language.md#live-per-term-policy-counters).
- [Look up an address or filter by path and community](../reference/operations.md#find-the-route-covering-an-address-or-prefix), [explain the winner](explain.md#best-path-explain), [follow withdrawals](../reference/operations.md#watch-live-events), or [roll back a config change](../reference/operations.md#the-transactional-quartet-check-compare-commit-confirmed-rollback).

## Route reflector clients

- [Add a static client or widen a range](../cookbook/rr-pair-day2.md#adding-a-client), [manage dynamic neighbors](../reference/operations.md#manage-dynamic-neighbor-ranges-at-runtime), or [delete a client](../reference/operations.md#remove-a-peer).
- [Check reflected attributes](../cookbook/route-reflector.md#verify), [distinguish clients from non-clients](../reference/configuration.md#route-reflector-rfc-4456), [diagnose a reflection loop](explain.md#filtered-routes), or [send multiple paths](../reference/configuration.md#add-path-rfc-7911).
- [Refresh a source](../reference/operations.md#refresh-inbound-re-evaluate-import-policy), [reject or tag routes per client](../reference/configuration.md#per-neighbor-policy), [trace an import](explain.md#import-explain), or [find a missing export or a split update group](../cookbook/route-reflector.md#failure-modes).
- [Preview a family, password, or description change](../cookbook/rr-pair-day2.md#config-edits-hot-vs-session-reset), [confirm or abort an edit](../cookbook/rr-pair-day2.md#risky-edits-commit-confirm), or [diagnose a failed session](../reference/operations.md#debugging-a-session-that-wont-establish).
- [Check restart capabilities](../cookbook/rr-pair-day2.md#gr-settings-sanity), [stop and restore one client](../reference/operations.md#enable--disable-a-peer), [recover a prefix-limit shutdown](../reference/operations.md#peer-max-prefix-exceeded), or [take one reflector out of a pair](../cookbook/rr-pair-day2.md#draining-an-rr-for-maintenance).

## FlowSpec rules

- [Add or withdraw a rule](migrate-gobgp-grpc-clients.md#check-the-same-operations-with-rbgp), [combine matches or switch between drop and rate limiting](../../crates/cli/README.md#routes-policy-and-dataplane), or [fix component order, prefix length, or an incomplete delete key](../reference/api.md#withdraw-a-flowspec-rule).
- [Replace, restore, or retry a rule and handle an absent key](../reference/api.md#flowspec-injection-contract), [list IPv4 and IPv6 rules](../reference/api.md#list-flowspec-routes), or [check whether policy, family, or message size blocked an export](../reference/api.md#flowspec-read-back).
- [Set an expiry or delete with the right owner](../reference/api.md#leased-injection) or [check the admission revision before deleting](../reference/api.md#guarded-flowspec-mutations).
