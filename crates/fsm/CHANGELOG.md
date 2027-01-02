# Changelog

This changelog covers the independently published `rustbgpd-fsm` crate. Daemon
and workspace changes remain in the repository-level `CHANGELOG.md`.

## 0.18.0 - Unreleased

- **Breaking:** `Event` and `Action` now carry wire 0.31 messages. Upgrade
  direct `rustbgpd-wire` dependencies to 0.31, and `rustbgpd-rpki` to 0.13
  if you share wire types with it. See the wire changelog for the decode and
  encode changes.
- Added `NegotiatedSession::add_path_receive_args(&self)` returning
  `(add_path_ipv4, Vec<(Afi, Safi)>)` ready for `UpdateMessage::parse` and
  `UpdateMessage::parse_revised`, and derived `PartialOrd, Ord` on `TimerType`.
- If an OPEN repeats the Long-Lived Graceful Restart capability,
  `validate_open` uses the last instance, as it does for Graceful Restart.
  Before, it used the first one.
- Added `LocalAsnMode`, `PeerConfig::global_asn` and
  `PeerConfig::local_asn_mode` for sessions whose local ASN differs from the
  speaker's global ASN. Set them with `PeerConfig::with_local_asn` and
  `PeerConfig::with_local_asn_mode`. With `remote_asn_external`,
  `validate_open` then refuses a peer that uses either ASN. The defaults keep
  the previous behavior.
- Added `PeerConfig::passive`. A passive session goes from Idle to Active on
  `ManualStart`, asks for no connection and starts no connect-retry timer. The
  default `false` keeps the previous behavior.

## 0.17.0 - 2026-12-20

- **Breaking:** `Event` and `Action` now carry wire 0.30 messages. Upgrade
  direct `rustbgpd-wire` dependencies to 0.30 and `rustbgpd-rpki` to 0.12
  if you share wire types with it.

- `PeerConfig::new` now initializes `families` to
  `vec![(Afi::Ipv4, Safi::Unicast)]`, matching its documentation for an
  IPv4-unicast eBGP peer. If you previously appended families to an empty
  list, replace `config.families` instead to avoid duplicating IPv4 unicast
  or enabling it unintentionally. `PeerConfig::default` still leaves the
  list empty; populate it before opening a session.

## 0.16.0 - 2026-12-11

- **Breaking:** `Event` and `Action` now carry wire 0.29 messages. Upgrade
  direct `rustbgpd-wire` dependencies to 0.29 to keep those types compatible.

- `validate_open` no longer negotiates implicit IPv4 unicast when the peer
  advertises Multiprotocol only for unsupported families. It returns OPEN
  Message Error / Unsupported Capability, as for any other empty family
  intersection. Peers that omit Multiprotocol are unaffected.

- A structurally malformed ORF capability value (RFC 5291 §5) and
  any non-empty value in a capability that defines a zero-length one
  (Route Refresh RFC 2918, Enhanced Route Refresh RFC 7313, Extended
  Messages RFC 8654, Link-Local Next Hop
  draft-ietf-idr-linklocal-capability-06) are rejected with OPEN
  Message Error / Unspecific, instead of being silently skipped while
  the peer believes they were negotiated. A well-formed ORF value
  naming only unmodeled families stays accepted. No public API
  changes.

## 0.15.1 - 2026-11-15

- A `ConnectRetryTimerExpires` in Connect, a dial that got no answer, now
  increments the connect-retry counter, so the next `ConnectRetry` interval
  doubles from `connect_retry_secs` up to the 300 s cap instead of repeating
  the base interval. RFC 4271 §8.2.2 does not count this event; refused
  dials already backed off. `ManualStart` still resets the counter. No
  public API changes.

## 0.15.0 - 2026-11-08

- Unexpected BGP messages in OpenSent, OpenConfirm and Established now
  produce FSM Error subcodes 1, 2 and 3 with the unexpected message type
  in the one-octet data field (RFC 6608 §4). UPDATE decode or validation
  errors before Established also produce the matching FSM Error, rather
  than an UPDATE Message Error. Header and OPEN decode errors retain their
  existing codes. Internal events without a BGP message keep subcode 0.
- Move to wire `0.28.0` for IPv4/IPv6 VPN FlowSpec (`Safi::FlowSpecVpn`). A
  configured `(Afi::Ipv4, Safi::FlowSpecVpn)` or
  `(Afi::Ipv6, Safi::FlowSpecVpn)` family is advertised and
  negotiated like any other; Add-Path is never advertised for it, and
  `graceful_restart_preserves_family` includes it, so it joins the Graceful
  Restart and LLGR capability families. This family change alters no FSM
  transition. Upgrade wire 0.28, FSM 0.15 and RPKI 0.10 together.
- `Event::ManualStart` outside `Idle` is now ignored and yields no actions, as
  RFC 4271 §8.2.2 specifies for start events in Connect, Active, OpenSent,
  OpenConfirm and Established. Previously it hit each state's catch-all: an
  FSM Error NOTIFICATION, a transition to Idle and, from Established,
  `Action::SessionDown`. The public API is unchanged.
- `TcpConnectionFails` in OpenConfirm or Established now emits
  `StopTimer(ConnectRetry)` instead of `StartTimer(ConnectRetry)` before
  entering Idle, as RFC 4271 §8.2.2 sets the timer to zero. A ConnectRetry
  left armed fired later in Idle as a stale tick.
- `validate_open` refuses an OPEN carrying a recognized per-family capability
  whose value is not a whole number of its tuples (Multiprotocol, Graceful
  Restart, LLGR, Add-Path, Extended Next Hop, Paths-Limit), or a Four-Octet AS
  capability that is not 4 octets, with OPEN Message Error / Unspecific
  (2/0), per RFC 4271 §6.2. Earlier releases ignored it.

## 0.14.0 - 2026-11-01

- Move to wire `0.27.0` for the direct target-IP FlowSpec actions and typed,
  lossless IPv6 extended communities (attribute 25). There is no independent
  FSM state-machine change. Upgrade crates exchanging public wire types together:
  wire 0.27, FSM 0.14 and RPKI 0.9.

## 0.13.1 - 2026-10-24

- Add `PeerConfig::remote_asn_external`. When set, `validate_open` accepts any
  peer ASN in OPEN except `local_asn` and refuses the local ASN with
  NOTIFICATION OPEN Message Error / Bad Peer AS; `remote_asn` is not compared
  while it is set. This is a check of its own, because the `remote_asn = 0`
  accept-any sentinel also admits an iBGP peer. The field defaults to
  `false`, which keeps the existing check. `PeerConfig` is
  `#[non_exhaustive]`, so callers building it with `PeerConfig::new` or
  `Default` need no change.
- Warn on undocumented public items (`#![warn(missing_docs)]`).

## 0.13.0 - 2026-10-18

- Move the public wire dependency to 0.26. Upgrade crates exchanging public
  wire types together. The paired wire release changes EVPN Type 5 UPDATE
  validation behavior only; no FSM API or session-state-machine behavior
  changes.

## 0.12.0 - 2026-10-12

- Move the public wire dependency to 0.25. Upgrade crates exchanging public
  wire types together. The paired wire release changes EVPN decode and
  validation behavior only; no FSM API or session-state-machine behavior
  changes.

## 0.11.0 - 2026-10-11

- Move the public wire dependency to 0.24. Upgrade crates exchanging public
  wire types together. The paired wire release is breaking:
  `UpdateValidationOptions` is now `#[non_exhaustive]` and gains
  `link_local_next_hop`, so construct it with
  `UpdateValidationOptions::default()` and assign fields.

- Add opt-in Link-Local Next Hop capability advertisement and bilateral
  negotiation for draft-ietf-idr-linklocal-capability-06. Embedders are
  responsible for directly attached peer interface scope.

## 0.10.0 - 2026-10-03

- Move the public wire dependency to 0.23 for typed Type 6 SMET support.
  Upgrade crates exchanging public wire types together. No additional
  session-state-machine behavior changes.

## 0.9.0 - 2026-09-27

- Move the public wire dependency to 0.22. Public wire types must be
  upgraded together by embedders.

- **Breaking:** make the `action`, `config`, `event`, `session`, and `state`
  modules private. Their types remain available from the crate root, so
  `rustbgpd_fsm::PeerConfig` and the other root re-exports are unchanged;
  module paths such as `rustbgpd_fsm::config::PeerConfig` no longer resolve.
  `config::MIN_DEFAULT_SEND_HOLD_TIME`, which had no root re-export, is no
  longer public. The internal `PeerConfig` OPEN helpers `local_capabilities`,
  `add_path_capabilities`, `paths_limit_capabilities`, `orf_capabilities`,
  `extended_nexthop_capabilities`, and `open_my_as`, and the negotiation
  helpers `negotiate_hold_time`, `negotiate_add_path`, and
  `negotiate_extended_nexthop`, are no longer public.
  `negotiation::validate_open`, `error::FsmError`, and
  `PeerConfig::effective_families` stay public. OPEN contents and negotiation
  results are unchanged.

- Negotiate RFC 8538 Notification GR from the two advertised N bits,
  independently of peer GR/LLGR route-retention families. Helper-only peers
  with an empty GR family list now receive Hard Reset for protective
  teardown, encapsulating the original NOTIFICATION reason and data.

- OPEN negotiation now treats a received BGP Role capability with an
  unassigned value (5-255) or a length other than 1 as a Role that matches no
  RFC 9234 Table 2 pair. With `PeerConfig::local_role` set, `validate_open`
  returns a Role Mismatch NOTIFICATION (2/11) whether or not `strict_role` is
  set; previously such a capability was ignored and the OPEN was accepted as
  though the peer sent no Role. Its raw bytes also take part in the
  multiple-Role check, so `[Customer, 7]` is rejected with 2/11 with or
  without a local Role. Without a local Role, a single unassigned or
  malformed Role capability is still accepted and `remote_role` is `None`.
  `Action::RoleMismatchObserved` reports the first assigned Role value as
  `remote_role`.

- **Breaking:** `Action::RoleMismatchObserved::remote_role` is now the new
  `#[non_exhaustive]` enum `ReceivedRole` instead of `Option<BgpRole>`, so it
  can tell a missing Role capability (`Absent`) from Role capabilities that
  carry only unassigned or wrong-length values (`Unrecognized`, holding the
  first capability's raw value bytes). `Assigned(role)` reports the first
  assigned Role value, including in a mixed OPEN such as `[Customer, 7]`.

## 0.8.2 - 2026-09-20

- Documented that the FSM does not validate local timer settings, so the
  embedding application owns their ranges. `PeerConfig::hold_time` is sent in
  OPEN exactly as configured, including a value RFC 4271 section 4.2 does not
  permit. A non-zero `PeerConfig::send_hold_time` must exceed `hold_time`
  (RFC 9687 section 4.4); the previous wording attributed that check to
  "config validation", which belongs to the embedding application rather than
  to this crate. `PeerConfig::connect_retry_secs` expects a positive value and
  defaults to 120 seconds (RFC 4271 section 10), normal exponential backoff is
  capped at 300 seconds, and zero yields zero-second timer actions rather than
  disabling retries. No public item or runtime behavior changed.

## 0.8.1 - 2026-09-18

- `validate_open` now limits `NegotiatedSession::negotiated_orf_recv` to the
  address families in the negotiated MultiProtocol intersection, matching the
  Add-Path, Extended Next Hop, and Graceful Restart handling. A peer that
  advertises ORF Send for a family it did not negotiate no longer produces an
  ORF receive entry for that family.

## 0.8.0 - 2026-09-13

- Prepared the wire dependency move to `0.21.0`. Public signatures expose
  wire types, so embedders exchanging those types must upgrade to the
  corresponding compatibility line together. No direct FSM API or
  runtime behavior changes in this release.

## 0.7.0 - 2026-09-07

- Prepared the wire dependency move to `0.20.0`. Public signatures expose
  wire types, so embedders sharing them must upgrade both dependencies to the
  corresponding compatibility line.

- `PeerConfig::local_capabilities` and `extended_nexthop_capabilities` now
  advertise RFC 8950 tuple 1/128/2 whenever VPNv4 is configured, without
  requiring IPv6 unicast or VPNv6. `validate_open` records the peer's matching
  receive capability only when VPNv4 is in the negotiated MP intersection.
  Existing signatures and IPv4-unicast capability rules are unchanged.

- `validate_open` now limits `NegotiatedSession::add_path_families` and
  `NegotiatedSession::extended_nexthop_families` to the address families in
  the negotiated MultiProtocol intersection, matching the existing Graceful
  Restart and Long-Lived Graceful Restart handling. A peer that advertises
  Add-Path or Extended Next Hop Encoding for a family it did not advertise
  MultiProtocol for no longer leaves that family in either map.
  `negotiate_add_path` and `negotiate_extended_nexthop` are unchanged.

## 0.6.0 - 2026-08-30

- **Additive FSM API:** Added `Event::AdministrativeReset`, which sends
  Cease/Administrative Reset before authoritative `SessionDown` when a BGP
  session exists and emits `SessionDown` in every earlier state. The daemon
  transport may wrap that notification as RFC 8538 Hard Reset when Notification
  GR was negotiated; the pure FSM event itself emits Cease/4.

## 0.5.0 - 2026-08-26

- **Additive FSM API:** Added `Event::BfdDown`. A BFD-triggered teardown in
  `OpenSent`, `OpenConfirm`, or `Established` emits the typed Cease notification
  and authoritative session-down cleanup; earlier connection states return to
  `Idle` without a notification.
- **Adoption example:** Added a socket-free walkthrough that uses only public
  APIs to drive `Idle` through `Established`, print returned `Action` values,
  and verify the negotiated peer identity, hold time, and address family.

## 0.4.1 - 2026-08-19

- **Additive FSM API:** Added `Session::negotiated_shared`, which returns shared
  ownership of the negotiated session parameters. The existing borrowed
  `Session::negotiated` accessor is unchanged.
- Updated the dependency boundary to `rustbgpd-wire` 0.17.1 without removing or
  changing an existing direct FSM API.

## 0.4.0 - 2026-08-08

- **Dependency-only breaking change:** Updated the public wire-type boundary
  from `rustbgpd-wire` 0.16 to 0.17. The incompatible 0.x dependency update
  changes the identity of the wire types exposed through the FSM API; the FSM
  itself made no direct API change in this release.
- The paired `rustbgpd-wire` 0.17 release separately made
  `encode_evpn_nlri` fallible. Direct wire callers must handle its `Result`;
  that encoder change is not what changes the FSM's exposed type identities.

## 0.3.1 - 2026-07-27

- **Additive FSM API:** Added `PeerConfig::min_hold_time` and
  `PeerConfig::required_families` behind the existing `#[non_exhaustive]`
  construction boundary.
- Negotiation now honors the last duplicate Graceful Restart capability and
  rejects invalid OPEN identities, including AS 0 and a local router ID reused
  by an iBGP peer.
- Updated the dependency boundary to `rustbgpd-wire` 0.16 without removing or
  changing an existing direct FSM API.

## 0.3.0 - 2026-07-18

- **Direct FSM match-boundary change:** Marked `TimerType` and `FsmError`
  `#[non_exhaustive]`; downstream matches must include a wildcard arm.
- Added experimental family-local Paths-Limit negotiation state and the
  `graceful_restart_preserves_family` helper.
- **Dependency breaking change:** Updated the exposed wire-type boundary to the
  incompatible `rustbgpd-wire` 0.15 line.

## 0.2.0 - 2026-07-06

- **Direct breaking FSM API:** Added a `hold_time` argument to
  `default_send_hold_time`; `PeerConfig` gained `send_hold_time`.
- **Dependency breaking change:** Updated the exposed wire-type boundary from
  `rustbgpd-wire` 0.13 to 0.14.

## 0.1.0 - 2026-06-30

- Initial independent crate release of the six-state RFC 4271 FSM, with timers
  modeled as input `Event` values and output `Action` values and with OPEN
  validation and capability negotiation.
- Established the forward-compatible construction and matching boundary:
  `PeerConfig`, `Event`, `Action`, and `NegotiatedSession` are
  `#[non_exhaustive]`; `PeerConfig::new` and `Default` construct configurations;
  the fixed six-state `SessionState` remains exhaustively matchable.
