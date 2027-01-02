# shellcheck shell=bash
# SID path phase of lab-srv6-vpn-edge-frr.sh. Linux looks up the SID of a
# forwarded packet in the VRF table first. Show with packets on both sides
# that an import is installed only while the underlay answers that lookup,
# and that the two rules from the how-to guide make this independent of the
# VRF table, also for an imported default route.

VRF_UNREACHABLE="unreachable default metric 4278198272"

sid_rules() { # add|del
  # shellcheck disable=SC2016 # expanded inside the rustbgpd container
  rb sh -ec '
    ip -6 rule "$1" from "$2" lookup main pref 900
    ip -6 rule "$1" from "$2" unreachable pref 901
  ' sh "$1" "$RB_LOOP" || fail "could not $1 the SRv6 source rules"
}

# Send five packets with each command and count those that leave the router
# with the red SID as destination, toward the customer and the underlay.
count_sid_packets() { # label command...
  local label=$1 dev
  shift
  # shellcheck disable=SC2016 # expanded inside the rustbgpd container
  rb sh -c '
    label=$1 sid=$2
    shift 2
    for dev in pe-r eth0; do
      timeout 8 tcpdump -Z root -Q out -i "$dev" --immediate-mode -n -U \
        -w "/artifacts/sid-$label-$dev.pcap" "ip6 dst $sid" 2>/dev/null &
    done
    sleep 1
    for send in "$@"; do
      $send -c 5 -i 0.1 -W 1 >/dev/null 2>&1
    done
    wait
  ' sh "$label" "$FRR_RED_SID" "$@"
  for dev in pe-r eth0; do
    rb tcpdump -nr "/artifacts/sid-$label-$dev.pcap" \
      >"$ARTIFACT_DIR/sid-$label-$dev.txt" 2>/dev/null \
      || fail "$label: no capture on $dev"
  done
  SID_CUSTOMER=$(wc -l <"$ARTIFACT_DIR/sid-$label-pe-r.txt")
  SID_UNDERLAY=$(wc -l <"$ARTIFACT_DIR/sid-$label-eth0.txt")
  printf '%s customer=%s underlay=%s\n' "$label" "$SID_CUSTOMER" "$SID_UNDERLAY" \
    | tee -a "$ARTIFACT_DIR/sid-path.txt"
}

FROM_CUSTOMER="ip netns exec red-host ping"

assert_sid_packets() { # label customer underlay command...
  local label=$1 customer=$2 underlay=$3
  shift 3
  count_sid_packets "$label" "$@"
  [ "$SID_CUSTOMER" -eq "$customer" ] && [ "$SID_UNDERLAY" -eq "$underlay" ] \
    || fail "$label: wanted customer=$customer underlay=$underlay"
}

vrf_imports_are() { # name installed waiting-reasons
  rbgp_cli vrf --json 2>/dev/null | jq -e --arg name "$1" \
    --argjson installed "$2" --argjson waiting "$3" '
    any(.[]; .name == $name and .ready == true and
        .installed_routes == $installed and .waiting_reasons == $waiting)
  ' >/dev/null 2>&1
}

red_waits() { vrf_imports_are red 0 '{"sid_hidden_by_vrf":2}'; }
both_wait() { red_waits && vrf_imports_are blue 0 '{"sid_hidden_by_vrf":2}'; }
red_waits3() { vrf_imports_are red 0 '{"sid_hidden_by_vrf":3}'; }
default_waits() { vrf_imports_are red 2 '{"sid_hidden_by_vrf":1}'; }
default_installed() {
  vrf_imports_are red 3 '{}' &&
  rb_import_route_ok v6 10 default "$FRR_RED_SID" encap.red
}

# FRR can keep the routes for its restart time, so look only at this router.
rb_rows_gone() {
  rb_sid_route_absent "$SID_RED_DT46" &&
  rb_sid_route_absent "$SID_BLUE_DT4" &&
  rb_sid_route_absent "$SID_BLUE_DT6" &&
  rb_imported_routes_absent
}

# The daemon checks once per second. Leave room for a busy host.
sid_path_settles() { # label predicate...
  local label=$1 start
  shift
  start=$(now_ms)
  timed_wait 8000 "$label" "$@"
  record_timing "sid-path-$label" "ms=$(( $(now_ms) - start ))"
}

frr_has_our_routes() {
  both_wait && baseline_frr_vpn_present && baseline_frr_routes_present
}

sid_path_phase() {
  local both=("$FROM_CUSTOMER -4 10.20.20.1" "$FROM_CUSTOMER -6 fd10:20::1")
  local native=("$FROM_CUSTOMER -6 $FRR_RED_SID")
  printf -- '--- SID path phase ---\n'

  # The normal setup: unreachable defaults in the VRF and both rules.
  assert_sid_packets rules-imports 0 10 "${both[@]}"
  assert_sid_packets rules-native 0 0 "${native[@]}"
  pass "SID path: imports work with an unreachable default, customers cannot reach the SID"

  sid_rules del
  sid_path_settles rules-removed both_wait
  rb_imported_routes_absent || fail "imports remain after the rules were removed"
  assert_sid_packets no-rules-imports 0 0 "${both[@]}"
  sid_rules add
  sid_path_settles rules-added baseline_state_ok encap.red
  assert_sid_packets rules-again 0 10 "${both[@]}"
  pass "SID path: removing the rules withdraws imports, adding them installs them again"

  # The rules change while the daemon is down, after a crash and a stop.
  signal_daemon KILL
  assert_rb_imported_routes sid-path-crash encap.red
  sid_rules del
  start_daemon "$RB_CONFIG"
  timed_wait 45000 "crash: imports without rules wait" both_wait
  rb_imported_routes_absent || fail "a crash left imports that the VRF hides"
  signal_daemon KILL
  sid_rules add
  start_daemon "$RB_CONFIG"
  timed_wait 45000 "crash: imports return with the rules" baseline_state_ok encap.red
  signal_daemon TERM
  timed_wait 30000 "clean stop with installed imports" rb_rows_gone
  sid_rules del
  start_daemon "$RB_CONFIG"
  timed_wait 45000 "stop: imports without rules wait" both_wait
  signal_daemon TERM
  timed_wait 30000 "clean stop with waiting imports" rb_rows_gone
  sid_rules add
  start_daemon "$RB_CONFIG"
  timed_wait 45000 "stop: imports return with the rules" baseline_state_ok encap.red
  pass "SID path: a rule change is found after a crash and after a clean stop"

  # Without rules, the VRF table decides.
  sid_rules del
  sid_path_settles rules-removed-again both_wait
  # FRR 10.7.1 can keep a VRF's copy of a stale VPN route after the crashes above.
  frr /usr/lib/frr/frrinit.sh stop || fail "FRR did not stop"
  start_frr
  timed_wait 45000 "FRR learns our routes again" frr_has_our_routes
  install_rb_config "$CFG_PARTS/pre-srv6.toml" "$CFG_PARTS/srv6.toml" "$CFG_PARTS/red.toml"
  reload_expect sid-path-remove-waiting 30 complete
  wait_for 30 "waiting blue VRF removed" blue_assets_absent
  status_matches 'length == 1' || fail "blue is still listed after its removal"
  install_rb_config_file "$RB_BASE_CONFIG"
  reload_expect sid-path-add-waiting 45 complete
  timed_wait 30000 "blue waits again" both_wait
  pass "SID path: a VRF is removed and added while its imports wait"

  # shellcheck disable=SC2086 # a list of route arguments
  rb ip -6 route del $VRF_UNREACHABLE table 10
  sid_path_settles no-vrf-route vrf_imports_are red 2 '{}'
  assert_sid_packets no-vrf-route-imports 0 10 "${both[@]}"
  local route
  for route in "default via fd10:10::1 dev pe-r" \
    "blackhole $FRR_RED_SID/128 proto static metric $SID_METRIC"; do
    # shellcheck disable=SC2086 # a list of route arguments
    rb ip -6 route add $route table 10
    sid_path_settles "${route%% *}-added" red_waits
    assert_sid_packets "${route%% *}-imports" 0 0 "${both[@]}"
    # shellcheck disable=SC2086 # a list of route arguments
    rb ip -6 route del $route table 10 || fail "the VRF route '$route' is gone"
    sid_path_settles "${route%% *}-removed" vrf_imports_are red 2 '{}'
  done
  assert_sid_packets vrf-routes-removed 0 10 "${both[@]}"
  pass "SID path: imports follow VRF routes that hide the SID, and leave them alone"

  # An internet VPN: FRR sends ::/0. Its own table then needs a rule too.
  frr sh -ec '
    ip -6 rule add to fd00:1:1::/48 lookup main pref 900
    ip netns exec red-host ip -6 addr add 2001:db8:99::1/128 dev lo nodad
    ip -6 route add default via fd10:20::1 dev pe-r table 10
  '
  frr vtysh -c 'configure terminal' -c 'router bgp 65001 vrf red' \
    -c 'address-family ipv6 unicast' -c 'network ::/0' || fail "FRR rejected ::/0"
  timed_wait 30000 "imported default waits without rules" default_waits
  timeout 4 docker exec "$RB" timeout 3 ip -6 monitor route \
    >"$ARTIFACT_DIR/sid-path-monitor.txt" 2>&1 || true
  grep -q '^\(Deleted \)\?default.*proto 197' "$ARTIFACT_DIR/sid-path-monitor.txt" \
    && fail "an imported default without rules comes and goes"
  default_waits || fail "the other imports do not stay while the default waits"
  # As in the how-to guide: the unreachable default stays next to the import.
  # shellcheck disable=SC2086 # a list of route arguments
  rb ip -6 route add $VRF_UNREACHABLE table 10
  sid_path_settles unreachable-and-default red_waits3
  sid_rules add
  sid_path_settles default-with-rules default_installed
  assert_sid_packets imported-default 0 15 "${both[@]}" \
    "$FROM_CUSTOMER -6 2001:db8:99::1"
  rb ip netns exec red-host ping -6 -c 1 -W 2 2001:db8:99::1 >/dev/null \
    || fail "no answer from behind the imported default"
  pass "SID path: an imported default route carries traffic with the rules"

  # The second rule keeps the lookup out of the VRF when the underlay fails.
  rb ip -6 route del fd00:2:2::/48 via "$FRR_UNDERLAY"
  sid_path_settles underlay-lost vrf_imports_are red 0 '{"sid_unreachable":3}'
  rb ip -6 route add fd00:2:2::/48 via "$FRR_UNDERLAY"
  sid_path_settles underlay-back default_installed
  # shellcheck disable=SC2086 # a list of route arguments
  rb ip -6 route del $VRF_UNREACHABLE table 10
  sid_rules del
  sid_path_settles default-rules-removed default_waits
  assert_sid_packets imported-default-waits 0 10 "${both[@]}"

  frr vtysh -c 'configure terminal' -c 'router bgp 65001 vrf red' \
    -c 'address-family ipv6 unicast' -c 'no network ::/0' || fail "FRR kept ::/0"
  frr sh -ec '
    ip -6 route del default via fd10:20::1 dev pe-r table 10
    ip netns exec red-host ip -6 addr del 2001:db8:99::1/128 dev lo
    ip -6 rule del to fd00:1:1::/48 lookup main pref 900
  '
  # shellcheck disable=SC2086 # a list of route arguments
  rb ip -6 route add $VRF_UNREACHABLE table 10
  sid_rules add
  timed_wait 20000 "baseline after the SID path phase" baseline_state_ok encap.red
  wait_for 15 "pings after the SID path phase" ping_baseline
  pass "SID path: baseline restored"
}
