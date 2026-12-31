#!/usr/bin/env python3
"""Fail closed when the cargo-fuzz target inventory drifts."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EXPECTED_TARGETS: dict[str, tuple[str, ...]] = {
    "crates/bfd": ("bfd_session", "decode_bfd_control"),
    "crates/cli": (
        "api_ingress",
        "commit_confirm_and_receipts",
        "config_diff",
        "config_load",
        "gnmi_path",
        "gnmi_rpc",
        "gobgp_bridge",
        "import_bird",
        "import_frr",
        "import_gobgp",
        "mcp_jsonrpc",
        "metrics_http",
        "netlink_kernel",
        "ra_packet",
        "read_buffer_framing",
        "render_exchange",
        "ribdiff_snapshot",
        "ribsnap_convert",
        "session_capture",
        "state_file",
        "tls_token_log",
    ),
    "crates/evpn": ("parse_rt",),
    "crates/fsm": ("open_negotiation",),
    "crates/mrt": ("mrt_compressed", "snapshot_reader_drain", "warm_bundle_manifest"),
    "crates/policy": (
        "compile_chain",
        "dataset_parse",
        "explain_walk",
        "rpol_compile",
        "rpol_format",
        "rpol_graph",
    ),
    "crates/rpki": ("decode_rtr_pdu", "rtr_transaction"),
    "crates/wire": (
        "decode_bgpls",
        "decode_evpn",
        "decode_flowspec",
        "decode_labeled",
        "decode_message",
        "decode_open",
        "decode_route_refresh",
        "decode_rtc",
        "decode_update",
        "decode_vpn",
        "encode_evpn",
        "encode_update",
        "parse_rd",
    ),
}
WIRE_NIGHTLY_MAX_LENS = {
    "decode_bgpls": 4_096,
    "decode_evpn": 4_096,
    "decode_flowspec": 4_096,
    "decode_labeled": 4_096,
    "decode_message": 65_535,
    "decode_open": 4_077,
    "decode_route_refresh": 65_516,
    "decode_rtc": 4_096,
    "decode_update": 65_516,
    "decode_vpn": 4_096,
    "encode_evpn": 4_096,
    "encode_update": 4_096,
    "parse_rd": 4_096,
}
WIRE_HOSTED_CONTRACTS = {
    "decode_message": (
        65_535,
        "decode_message(&mut buf, rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN)",
    ),
    "decode_open": (
        4_077,
        "if data.len()\n"
        "        > usize::from(rustbgpd_wire::MAX_MESSAGE_LEN) - rustbgpd_wire::constants::HEADER_LEN\n"
        "    {\n"
        "        return;\n"
        "    }",
    ),
    "decode_route_refresh": (
        65_516,
        "if data.len()\n"
        "        > usize::from(rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN)\n"
        "            - rustbgpd_wire::constants::HEADER_LEN\n"
        "    {\n"
        "        return;\n"
        "    }",
    ),
    "decode_update": (
        65_516,
        "if data.len()\n"
        "        > usize::from(rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN)\n"
        "            - rustbgpd_wire::constants::HEADER_LEN\n"
        "    {\n"
        "        return;\n"
        "    }",
    ),
    "encode_update": (
        4_096,
        "if data.len() > 4_096 {\n        return;\n    }",
    ),
}
CAMPAIGN_BOUNDS: dict[str, tuple[str, int]] = {
    "crates/bfd": ("decode_bfd_control", 256),
    "crates/cli": ("ribsnap_convert", 65_536),
    "crates/rpki": ("decode_rtr_pdu", 65_535),
}
# Every nightly campaign enumerates its crate's targets, fails on an empty
# list, and fuzzes each one inside the loop. These must appear in this order on
# uncommented lines.
NIGHTLY_TARGET_LOOP = (
    "targets=$(cargo fuzz list)",
    'if [ -z "$targets" ]; then',
    "for t in $targets; do",
    'cargo fuzz run "$t"',
    "done",
)
WIRE_DICTIONARY_TARGETS = tuple(
    target for target in EXPECTED_TARGETS["crates/wire"] if target != "parse_rd"
)
EXPECTED_WIRE_DICTIONARY = b"""# BGP marker, message types, common path-attribute types, and AFI/SAFI tokens.
marker="\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff"
open="\\x01"
update="\\x02"
notification="\\x03"
keepalive="\\x04"
route_refresh="\\x05"
origin="\\x01"
as_path="\\x02"
next_hop="\\x03"
med="\\x04"
local_pref="\\x05"
community="\\x08"
mp_reach="\\x0e"
mp_unreach="\\x0f"
as4_path="\\x11"
large_community="\\x20"
afi_ipv4="\\x00\\x01"
afi_ipv6="\\x00\\x02"
safi_unicast="\\x01"
safi_labeled="\\x04"
safi_vpn="\\x80"
safi_evpn="\\x46"
"""
EXPECTED_WIRE_SEED_PATHS = (
    "crates/wire/fuzz/seeds/decode_bgpls/known_node",
    "crates/wire/fuzz/seeds/decode_bgpls/link_ipv6_descriptor",
    "crates/wire/fuzz/seeds/decode_evpn/imet_v4",
    "crates/wire/fuzz/seeds/decode_evpn/smet_extra_flags",
    "crates/wire/fuzz/seeds/decode_evpn/smet_invalid_flags",
    "crates/wire/fuzz/seeds/decode_evpn/smet_missing_flags",
    "crates/wire/fuzz/seeds/decode_evpn/smet_v4_star",
    "crates/wire/fuzz/seeds/decode_evpn/smet_v6_sg",
    "crates/wire/fuzz/seeds/decode_evpn/smet_wildcard_v6_origin",
    "crates/wire/fuzz/seeds/decode_flowspec/ipv4_tcp_80",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_fragment_reserved",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_fragment_wide",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_invalid_offset",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_length239",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_length240",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_offset_flow_label",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_offset_padding",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_rd0_dst_udp",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_rd2_extended_len",
    "crates/wire/fuzz/seeds/decode_labeled/announce_two_labels",
    "crates/wire/fuzz/seeds/decode_labeled/announce_v4",
    "crates/wire/fuzz/seeds/decode_labeled/withdraw_compat_v4",
    "crates/wire/fuzz/seeds/decode_message/admin_shutdown",
    "crates/wire/fuzz/seeds/decode_message/hard_reset",
    "crates/wire/fuzz/seeds/decode_message/keepalive",
    "crates/wire/fuzz/seeds/decode_open/open_caps",
    "crates/wire/fuzz/seeds/decode_route_refresh/borr",
    "crates/wire/fuzz/seeds/decode_route_refresh/extmsg-oversized-orf-roundtrip",
    "crates/wire/fuzz/seeds/decode_route_refresh/orf",
    "crates/wire/fuzz/seeds/decode_route_refresh/plain",
    "crates/wire/fuzz/seeds/decode_rtc/default",
    "crates/wire/fuzz/seeds/decode_rtc/full",
    "crates/wire/fuzz/seeds/decode_update/atomic_aggregate_with_aggregator",
    "crates/wire/fuzz/seeds/decode_update/end_of_rib_vpnv4",
    "crates/wire/fuzz/seeds/decode_update/malformed_next_hop_length",
    "crates/wire/fuzz/seeds/decode_update/smet_extra_flags",
    "crates/wire/fuzz/seeds/decode_update/smet_invalid_flags",
    "crates/wire/fuzz/seeds/decode_update/smet_missing_flags",
    "crates/wire/fuzz/seeds/decode_update/smet_v4_star",
    "crates/wire/fuzz/seeds/decode_update/smet_v6_sg",
    "crates/wire/fuzz/seeds/decode_update/smet_wildcard_v6_origin",
    "crates/wire/fuzz/seeds/decode_update/srv6_after_generic_error",
    "crates/wire/fuzz/seeds/decode_update/srv6_l2_short_sid",
    "crates/wire/fuzz/seeds/decode_update/srv6_l3_valid",
    "crates/wire/fuzz/seeds/decode_update/srv6_structure_short",
    "crates/wire/fuzz/seeds/decode_vpn/vpnv4_single_label",
    "crates/wire/fuzz/seeds/encode_evpn/imet_v4_constructor",
    "crates/wire/fuzz/seeds/encode_evpn/smet_v6_sg",
    "crates/wire/fuzz/seeds/encode_update/canonical_update_constructor",
    "crates/wire/fuzz/seeds/parse_rd/type0",
)
EXPECTED_SEEDS: dict[str, bytes] = {
    "crates/bfd/fuzz/seeds/decode_bfd_control/valid_down": bytes.fromhex(
        "204001180000000100000000000f4240000f424000000000"
    ),
    "crates/rpki/fuzz/seeds/decode_rtr_pdu/reset_query_v1": bytes.fromhex(
        "0102000000000008"
    ),
    "crates/wire/fuzz/seeds/decode_update/malformed_next_hop_length": bytes.fromhex(
        "00000006400303010203"
    ),
    # Generated from the public BGP-LS node constructor in bgpls.rs.
    "crates/wire/fuzz/seeds/decode_bgpls/known_node": bytes.fromhex(
        "0001001902000000000000002a010000040000fde80203000403000001"
    ),
    # Generated from the EVPN IMET round-trip fixture in evpn.rs.
    "crates/wire/fuzz/seeds/decode_evpn/imet_v4": bytes.fromhex(
        "03110000fde80000006400000064200a000001"
    ),
    # Generated from the IPv4 TCP/80 FlowSpec round-trip fixture in flowspec.rs.
    "crates/wire/fuzz/seeds/decode_flowspec/ipv4_tcp_80": bytes.fromhex(
        "0b01180a0000038106058150"
    ),
    # The type-0 RD golden vector in tests/flowspec_vpn.rs (SAFI 134).
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_rd0_dst_udp": bytes.fromhex(
        "110000fbf400000028" "0120cb00710a038111"
    ),
    # Canonical production KEEPALIVE encoding from keepalive.rs/message.rs.
    "crates/wire/fuzz/seeds/decode_message/keepalive": bytes.fromhex(
        "ffffffffffffffffffffffffffffffff001304"
    ),
    # Generated from the single-label VPNv4 round-trip fixture in vpn.rs.
    "crates/wire/fuzz/seeds/decode_vpn/vpnv4_single_label": bytes.fromhex(
        "70000c810000fde9000000640a0001"
    ),
    # Exact input grammar consumed by fuzz_targets/encode_evpn.rs for IMET.
    "crates/wire/fuzz/seeds/encode_evpn/imet_v4_constructor": bytes.fromhex(
        "030000fde80000006400000064010a000001"
    ),
    # Exact successful type-0 RD input from evpn.rs; deliberately no newline.
    "crates/wire/fuzz/seeds/parse_rd/type0": b"65000:100",
}
EXPECTED_SEED_SHA256 = {
    "crates/bfd/fuzz/seeds/decode_bfd_control/valid_down": "8d957e98d56df1f958c656f227080d6292b08650f28282a86efebc8c19f0ef1a",
    "crates/cli/fuzz/seeds/ribsnap_convert/bmp_golden_capture": "e37ecbeb7572f44e3513c0f6836f9fb6a4f8531db3148528956e85c81662fe24",
    "crates/cli/fuzz/seeds/ribsnap_convert/mrt_sample_dump": "ef0fbd5ef7c5e2493ca2861e63376677317063eab33840446f430d08f781f4a7",
    "crates/cli/fuzz/seeds/session_capture/evpn": "6b6474239cf6ff48877673fac02997312f60c887534219fa49739597ca34bf8f",
    "crates/cli/fuzz/seeds/session_capture/reflector.tsv": "7ff962067052f00b6266b9aa9b5d147b256ded744b67ab5cc5316f42b544af5b",
    "crates/cli/fuzz/seeds/session_capture/signed-hex-digit.tsv": "d596c9c45c340ce9d771a2f70c03fe173d49ab59a7de7def8a20dc6ecfc6b2a9",
    "crates/cli/fuzz/seeds/session_capture/vpnv4": "b770919d7543caa6690d654d256054d376e45661ef5ee49a6e3bdf480fcaf85a",
    "crates/cli/fuzz/seeds/session_capture/vpnv4-add-path": "119e674a70e15507b50138012333cbeb02a320b82ab5670aff3400d1a25da220",
    "crates/cli/fuzz/seeds/session_capture/vpnv6": "eb49ac7259504404b20a9e0ce00e72ab942eee22db78d371e5d71c47c8588f42",
    "crates/cli/fuzz/seeds/ribdiff_snapshot/bird-m83.ndjson": "cd0000d48fe267a1443feb0c65a47f724d7e7eda2624734275e90d9c72e483c9",
    "crates/cli/fuzz/seeds/ribdiff_snapshot/empty.ndjson": "60f98dc7f63aa4a661953465d49ff83e6df96bbb47a5478fe116a15deaf16422",
    "crates/cli/fuzz/seeds/ribdiff_snapshot/from-bmp.ndjson": "efbc63af252b74be9fa90fc8ae99f752a568f2004ba3003af8f7841292da47ff",
    "crates/cli/fuzz/seeds/ribdiff_snapshot/from-mrt.ndjson": "aeda872918d9795196f1fed502cc84058e296cf942c6b42b971e4db7afa79a81",
    "crates/cli/fuzz/seeds/ribdiff_snapshot/many-routes.ndjson": "1f0504af6b3272cd564613616bac8a986a6de80d964c04bc76da9b8e797b0735",
    "crates/cli/fuzz/seeds/ribdiff_snapshot/rr-from-bmp.ndjson": "f8d96fafe1dde98cf3b511bf2beaf9404ca5468da238becdf42ac43e9355f25a",
    "crates/cli/fuzz/seeds/ribdiff_snapshot/session-evpn.ndjson": "7c6607ba963390432e2d8ecee224b89573a5a65bb89745b7cc3f76c29f33a46e",
    "crates/cli/fuzz/seeds/ribdiff_snapshot/session-vpnv4.ndjson": "e51f083d3d5d8186c550786f564d9e6d86f9aa13a901c0ea1a41777bc4ba4988",
    "crates/cli/fuzz/seeds/ribdiff_snapshot/v1-minimal.ndjson": "eff15ed3743ce79f84087edd0055492c325da9e6d8181251c09f853c8607f28b",
    "crates/cli/fuzz/seeds/gnmi_path/concrete-session-state": "5e8a3ea53a5d90146c1c48674d2f21aac64ecf3390db780de861bf681d37110f",
    "crates/cli/fuzz/seeds/gnmi_path/global-as": "04e10cc3c592c349f4cac2b07ced265d196324ca30a7b466b5e4e0b9f4ad3ad4",
    "crates/cli/fuzz/seeds/gnmi_path/malformed-unterminated": "3bbfd61964ddc93c0358b2a5f507b798d50764bf153cf5f78d9d60301162e59e",
    "crates/cli/fuzz/seeds/gnmi_path/session-state": "ba9f086be5baa1d69ca4b158160b82b0c20ebe4c34962515e70e430ec739bb79",
    "crates/cli/fuzz/seeds/gnmi_path/slash-in-key": "a95744c006495035d83ad68623159bee1c5b0a85dab155a233ed8a98363fb28c",
    "crates/cli/fuzz/seeds/import_bird/bird.conf": "5c5f67dac1a5f31d029f8f95c35e4667618645fdb85d144dc3b547b3a5507ddf",
    "crates/cli/fuzz/seeds/import_bird/long.conf": "218d7f6ead414e399ab04d8f763b3b12e02e50c7e8b1ede5654ea2cf1f071e4a",
    "crates/cli/fuzz/seeds/import_bird/reflector.conf": "3afa08420dceee6f529b81f7b1fa14bf5271517103acbd68aa9e13b98c6718a0",
    "crates/cli/fuzz/seeds/import_frr/frr.conf": "06946af3d6cbe4db53601bb1cdea783407a1b6f90ef8efdbc25ad8718a717099",
    "crates/cli/fuzz/seeds/import_frr/long.conf": "932a2ca5ba0e2666692f7eea27f29acb3a0e3b162572ee62a4d413aa48fc8d90",
    "crates/cli/fuzz/seeds/import_frr/mapped.conf": "82b1c09957d18689c34ae8d434f9c9edaaf88ae7c45fb8c3023fcc2b027c830c",
    "crates/cli/fuzz/seeds/import_frr/reflector.conf": "12ae0bd093e1931585317ee4b9e0b65adb8d61e408bdba5091a71f62edebf97a",
    "crates/cli/fuzz/seeds/import_frr/sibling-af.conf": "30046d4682e94088d7acf37f3205c341cd512631245fed4b077084ccb3a4d16e",
    "crates/cli/fuzz/seeds/import_frr/vrf-scope.conf": "323296d697de886637531b2a6dda04723e4f72179d807361063bbcf2de0b90d3",
    "crates/cli/fuzz/seeds/import_gobgp/gobgp.toml": "e417106b776a37e1bb8a41f78dab0676013f6858b43ce374333b9da08aaf2449",
    "crates/cli/fuzz/seeds/import_gobgp/long.toml": "5f09a43f70705f393bfb3ed0c4a12358d818c5a71833bf4f18ab2b97c0f10f13",
    "crates/cli/fuzz/seeds/import_gobgp/mapped.toml": "a31f04187fd71f1fdd481570c439534c8580988153d7e2f2c954e2b39ebaf6d9",
    "crates/cli/fuzz/seeds/import_gobgp/reflector.toml": "8ec0ad488adf8fd687bfa03cc0874d7cf078c79aa020d8b7f1c0405ab9c1a977",
    "crates/cli/fuzz/seeds/config_load/ddos-mitigation.toml": "a651208270ce65ee60d85314935598d1ba35041e981a6a6abc7f26958a02e982",
    "crates/cli/fuzz/seeds/config_load/evpn-vtep-leaf.toml": "4add0d76dfc4f7fca2e7f622c96c607ed070819e56f14e1f7d1566b7d939a2c5",
    "crates/cli/fuzz/seeds/config_load/flowspec-controller.toml": "d9dac79a16ca3163559aa674c9a4ce52d8aefa2a8b091fd7cc474f7c217ab048",
    "crates/cli/fuzz/seeds/config_load/hosting-provider.toml": "ed3c398c9bf45d0da0a8ec0c067fa4ea55c0ac61d28ee353d16507f9f588db03",
    "crates/cli/fuzz/seeds/config_load/linux-edge-fib.toml": "c46921d11dd3794793a71415a073fd066381bae86fa8e71faab46d5a702c3a77",
    "crates/cli/fuzz/seeds/config_load/minimal.toml": "bdeac6cd5a47366352495f1e07044ef43405c2d5ca988acf6d21e66a2b244e95",
    "crates/cli/fuzz/seeds/config_load/inert-settings.toml": "bc002386ca4f2ee80bed091b8c662dac960cdcddbaff1abd56d30c939d3adb67",
    "crates/cli/fuzz/seeds/config_load/reflector-evpn.toml": "348d33b587567e90329d39af484dbc2e4d182809af7d55262e8c9bd8b686f90f",
    "crates/cli/fuzz/seeds/config_load/reflector-unicast.toml": "44a472497c4dc9e9874dcee25c429305ad1f0284e99d9ad240e70beb871f0514",
    "crates/cli/fuzz/seeds/config_load/route-collector.toml": "bb743e4d7314da8e8db8fe2ef0c084489e00829aac65460f020c032177850cfb",
    "crates/cli/fuzz/seeds/config_load/route-reflector.toml": "1fe96ab05378ce4949c1fcb2c55bfe7bd9a688a92d883a474613055336bbf104",
    "crates/cli/fuzz/seeds/config_load/rr-evpn-fabric.toml": "e1d4fea852f17b10e99d6cc5c669dccf6dffb1608d28e9d783b5cb687891b806",
    "crates/cli/fuzz/seeds/config_load/use-case-ddos-mitigation.toml": "f47cd6b2104bf0b7117517b9d3018ad8629df082219857d055c992e276f5af7c",
    "crates/cli/fuzz/seeds/config_load/use-case-hosting-provider.toml": "7643f556ab1eb95036c2e90e8117455d2076ecf3949effd9941c03ecc8ff263e",
    "crates/cli/fuzz/seeds/config_load/use-case-route-collector.toml": "aed9232bbf588d706211de7857682e0ae0f272b9e9e9c8aa9da5f88ebe43d963",
    "crates/cli/fuzz/seeds/config_diff/evpn-pair.toml": "5064e51c2dbe15b599b271521b7e14a5ac13035ae31f51f72ba3226d5ffd0831",
    "crates/cli/fuzz/seeds/config_diff/evpn-vtep-leaf.toml": "4add0d76dfc4f7fca2e7f622c96c607ed070819e56f14e1f7d1566b7d939a2c5",
    "crates/cli/fuzz/seeds/config_diff/fib-pair.toml": "24d2436f68022e10fd55e3afc80a4deb4ccdddf00216d6849ef43355064b3440",
    "crates/cli/fuzz/seeds/config_diff/linux-edge-fib.toml": "c46921d11dd3794793a71415a073fd066381bae86fa8e71faab46d5a702c3a77",
    "crates/cli/fuzz/seeds/config_diff/minimal-pair.toml": "65f46a5a6c1bde38a2652ceece8e8ed950b5e3ddf7d460f59eadce3d30ac53c7",
    "crates/cli/fuzz/seeds/config_diff/minimal.toml": "bdeac6cd5a47366352495f1e07044ef43405c2d5ca988acf6d21e66a2b244e95",
    "crates/cli/fuzz/seeds/config_diff/one-setting-pair.toml": "b5a924d693a29007c2878804b40e91fd71bdc7472873fa6e90d7a63152b6510d",
    "crates/cli/fuzz/seeds/config_diff/same-settings-pair.toml": "7da06994a68e93b36acfbb83451fbd028517ae01c67c44c4da8f09a73b1acac5",
    # Structured recipes over checked-in fixtures; each file carries a short
    # deterministic mutation program after the shared magic prefix.
    "crates/cli/fuzz/seeds/config_diff/structured-pair-0-0": "db95470ac4d6b2f6d56b9570869d2b37204f58bbaae1ab3eda0619d153a0e3a1",
    "crates/cli/fuzz/seeds/config_diff/structured-pair-0-1": "b9b7cc064b74ac3428e646042b092f3f14776e45d3a02752cf43f387935fa556",
    "crates/cli/fuzz/seeds/config_diff/structured-pair-2-2": "4f7a7b15aedd41e06bfce39338dcf4bb191fff7a16a158b127c4798bf2f3ff62",
    "crates/cli/fuzz/seeds/config_diff/structured-pair-3-7": "17c67dea9a87c1af1a1e5de14dbe4e058b6bfc7edaa2a9fd85d04e27319f1dec",
    "crates/cli/fuzz/seeds/config_diff/structured-pair-4-9": "78cdb1c1ed50e1f2769bfa470ef3b20481cbacaabc20d852519577791ff6ee0b",
    "crates/cli/fuzz/seeds/config_diff/structured-pair-5-10": "bff785b7c5f4b4cab8137816e6b31ba1caaaf24687606ab53d64840631da3064",
    "crates/cli/fuzz/seeds/config_diff/structured-pair-8-1": "2bbfc6415a837d6987e32baa80defffd3c520130b1e8fe3a594f977f67c3ebbf",
    "crates/cli/fuzz/seeds/config_diff/structured-pair-9-11": "90d67bde3090aecdae95b0f8e4c5f46562651a324f655d51e73cef7e156a2917",
    "crates/cli/fuzz/seeds/config_load/structured-base-00": "1ac6784bcd1e542c79ba53bbe39b25b6d40cc811458727c746b5cdd41404a781",
    "crates/cli/fuzz/seeds/config_load/structured-base-01": "d367b04b62733e34dc00690ea2e0742129eeb2f8d0e4db6292c77d6812099a88",
    "crates/cli/fuzz/seeds/config_load/structured-base-02": "0fc82a79186af07400db9c0478ddba3923cc5597c38be5498ce59a9faf9b4bc8",
    "crates/cli/fuzz/seeds/config_load/structured-base-03": "f8403611e5c6743612ee04ec5a6f729063c5aeddc7be7129115cbf9450bf6199",
    "crates/cli/fuzz/seeds/config_load/structured-base-04": "ce415c9ce3ecd914f39cbb7cc67a644610ded60b1ce47aeffb1730a1085ed53b",
    "crates/cli/fuzz/seeds/config_load/structured-base-05": "20346670b126b9014dad32aab965c71cedf3935e7bddb7b2184fe208eead135a",
    "crates/cli/fuzz/seeds/config_load/structured-base-06": "e4c2972d0c4ced1e59765e298a000a112cbaf8f7e0d5569a1de5a61adc64586d",
    "crates/cli/fuzz/seeds/config_load/structured-base-07": "a2f4ba9f32a495e1cc77c67a30f8adaad7cad5a1e05b6dcb9bf783b01ea22c54",
    "crates/cli/fuzz/seeds/config_load/structured-base-08": "c4b260929ee9b8500c6be572517e7080bf4cdd6a1c74b0cb958475d02ea05713",
    "crates/cli/fuzz/seeds/config_load/structured-base-09": "a7a1259091893a2846009f4a72601caa5f813f7849b797a9c40d73a97ab70983",
    "crates/cli/fuzz/seeds/config_load/structured-base-10": "d71f93ba83ad8ffe89014257ec7009902c61975b0fe061917243da642e2473aa",
    "crates/cli/fuzz/seeds/config_load/structured-base-11": "eae2acc6793f61abbde5f44c265935b879b1000d0a5ffb0bf78e487f95ddffca",
    "crates/cli/fuzz/seeds/import_bird/structured-base-0": "1ac6784bcd1e542c79ba53bbe39b25b6d40cc811458727c746b5cdd41404a781",
    "crates/cli/fuzz/seeds/import_bird/structured-base-1": "d367b04b62733e34dc00690ea2e0742129eeb2f8d0e4db6292c77d6812099a88",
    "crates/cli/fuzz/seeds/import_bird/structured-base-2": "0fc82a79186af07400db9c0478ddba3923cc5597c38be5498ce59a9faf9b4bc8",
    "crates/cli/fuzz/seeds/import_bird/structured-base-3": "f8403611e5c6743612ee04ec5a6f729063c5aeddc7be7129115cbf9450bf6199",
    "crates/cli/fuzz/seeds/import_bird/structured-base-4": "ce415c9ce3ecd914f39cbb7cc67a644610ded60b1ce47aeffb1730a1085ed53b",
    "crates/cli/fuzz/seeds/import_bird/structured-base-5": "20346670b126b9014dad32aab965c71cedf3935e7bddb7b2184fe208eead135a",
    "crates/cli/fuzz/seeds/import_frr/structured-base-0": "1ac6784bcd1e542c79ba53bbe39b25b6d40cc811458727c746b5cdd41404a781",
    "crates/cli/fuzz/seeds/import_frr/structured-base-1": "d367b04b62733e34dc00690ea2e0742129eeb2f8d0e4db6292c77d6812099a88",
    "crates/cli/fuzz/seeds/import_frr/structured-base-2": "0fc82a79186af07400db9c0478ddba3923cc5597c38be5498ce59a9faf9b4bc8",
    "crates/cli/fuzz/seeds/import_frr/structured-base-3": "f8403611e5c6743612ee04ec5a6f729063c5aeddc7be7129115cbf9450bf6199",
    "crates/cli/fuzz/seeds/import_frr/structured-base-4": "ce415c9ce3ecd914f39cbb7cc67a644610ded60b1ce47aeffb1730a1085ed53b",
    "crates/cli/fuzz/seeds/import_gobgp/structured-base-0": "1ac6784bcd1e542c79ba53bbe39b25b6d40cc811458727c746b5cdd41404a781",
    "crates/cli/fuzz/seeds/import_gobgp/structured-base-1": "d367b04b62733e34dc00690ea2e0742129eeb2f8d0e4db6292c77d6812099a88",
    "crates/cli/fuzz/seeds/import_gobgp/structured-base-2": "0fc82a79186af07400db9c0478ddba3923cc5597c38be5498ce59a9faf9b4bc8",
    "crates/cli/fuzz/seeds/import_gobgp/structured-base-3": "f8403611e5c6743612ee04ec5a6f729063c5aeddc7be7129115cbf9450bf6199",
    "crates/cli/fuzz/seeds/import_gobgp/structured-base-4": "ce415c9ce3ecd914f39cbb7cc67a644610ded60b1ce47aeffb1730a1085ed53b",
    "crates/cli/fuzz/seeds/render_exchange/del-in-password-config": "7acb378c59b5f681b7ba6570ef23fbcaf2d90d836933898b53823de1295ba1be",
    "crates/cli/fuzz/seeds/render_exchange/raw-context-healthy.yml": "be47abaf21d8b1508ecd9596d00472fd1ee48100bd5769104f28d20854546fdb",
    "crates/cli/fuzz/seeds/render_exchange/raw-ixp-v1.json": "6c92a57ed7ddbaee0e397ec455048d09c76f6eab37c1f5efd70d05f69f720519",
    "crates/cli/fuzz/seeds/render_exchange/raw-ixp-v2-ui-filters.json": "eed8edcad3eb1a46e33c08b7b36f5f15c48d85d0cd6c748e15e6807f3d09a419",
    "crates/cli/fuzz/seeds/render_exchange/raw-ixp-v2.json": "76f72c25af1d33df8de4039a5e16f97bad3692646f18df6e9e416e4aa8bda50b",
    "crates/cli/fuzz/seeds/render_exchange/struct-context-0.bin": "8f84cb224384d2c0700adc8cc5ca512a5ccbd62572d6bbce815ff4eae9b24243",
    "crates/cli/fuzz/seeds/render_exchange/struct-context-1.bin": "08359f0cc847f06744aed35e52efc9d41b7dffb242f1ca76e19000ab35089dee",
    "crates/cli/fuzz/seeds/render_exchange/struct-context-2.bin": "735b0b7a8b026d37315ff2dfd2ee181d5a660264e6a0056a404d79101d72f62e",
    "crates/cli/fuzz/seeds/render_exchange/struct-context-3.bin": "11c90d61605ca52b74e6d26b02e1fb6d00026ac2222df804d55d0caf79e634a6",
    "crates/cli/fuzz/seeds/render_exchange/struct-context-4.bin": "85d793aefb21b55688bfebd90fac6e337dc72f0fc8bd378a916c99695ea7a909",
    "crates/cli/fuzz/seeds/render_exchange/struct-context-5.bin": "369da93fd5279004ffc5ee312b0f1cbbf0d67ab38abb721f1ade9966a21fad1f",
    "crates/cli/fuzz/seeds/render_exchange/struct-context-6.bin": "6a3bb92cb84fcfee65688db8347eb712f70bc598af0d4172da28986f18485f1e",
    "crates/cli/fuzz/seeds/render_exchange/struct-context-7.bin": "f3f0b2e03da92575015a784a1637424480758474cd153eb7721e085837d85c1f",
    "crates/cli/fuzz/seeds/render_exchange/struct-context-ops.bin": "a98027d6e1790e9d77422cdf21c23975aae23bd28def24238d64a30edc7bcfdf",
    "crates/cli/fuzz/seeds/render_exchange/struct-ixp-0.bin": "3f7560a27512006fb95b60526990f9f03c30ffee4e1ca18f6499c880b2b527cc",
    "crates/cli/fuzz/seeds/render_exchange/struct-ixp-1.bin": "3280b6c4806fa155783e984a185a64e51d90b7af62be432bb6afb201c8d67f66",
    "crates/cli/fuzz/seeds/render_exchange/struct-ixp-2.bin": "99534619a11b28aab2127930332e65dbb4a637baf44b5ae8a15728d02257c33e",
    "crates/cli/fuzz/seeds/state_file/blackhole_owned": "94799cf312b048323194714372d087804dad64678ea8e6eba82ab62d74278e49",
    "crates/cli/fuzz/seeds/state_file/commit_locator": "22b50e60a1481d36feee387a932f02db07d14cf408cfc9f83cae5c62514952b6",
    "crates/cli/fuzz/seeds/state_file/commit_metadata": "40b04d67b9294c16b2e37b57b9f15065426ed558193d06fa1841a24095eb7115",
    "crates/cli/fuzz/seeds/state_file/fib_owned": "1dde912223225fdecaefda80da70c4c87e03bbd46567ab0036cc243782d7fd58",
    "crates/cli/fuzz/seeds/state_file/gr_restart": "223016b282abd59d00af44a5951342768007d6c9a707eb9e3665902be7469f6c",
    "crates/cli/fuzz/seeds/state_file/gr_restart-no-checkpoint": "84fa3101408e2f055c01ab0fba409d8f1eafd24140613ad72abbc21c68be214c",
    "crates/rpki/fuzz/seeds/decode_rtr_pdu/reset_query_v1": "3f33bec1b1e4e0e57201c2ff1b686e818650c8fc291d24d3076e571ae73b309c",
    "crates/wire/fuzz/seeds/decode_bgpls/known_node": "de440b029fb1601647c130a36a9deb92c1d9cf47d65541264baa1ec2d4ac3a18",
    "crates/wire/fuzz/seeds/decode_evpn/imet_v4": "02eaa7c86172f117702c97ae2bcdc9fe093a99309fd327d77941aa2c321ffb77",
    "crates/wire/fuzz/seeds/decode_evpn/smet_extra_flags": "00e086ff21f1f1975a17edab570533e0ea85f454feac2b370b06d721750e0c3b",
    "crates/wire/fuzz/seeds/decode_evpn/smet_invalid_flags": "f76f224816bcd16a566fc47a476daaf2f38c79df3b921c706341389e5f323b63",
    "crates/wire/fuzz/seeds/decode_evpn/smet_missing_flags": "02e5cc7c2327b323cc824d9088adac9f4125ace4ecfc7f023b3b10a3c95eaf7a",
    "crates/wire/fuzz/seeds/decode_evpn/smet_v4_star": "efb04d2a4cff95ea9d7f974540c33d6f1848b29b01e4ce2e1b0c22ca686365d9",
    "crates/wire/fuzz/seeds/decode_evpn/smet_v6_sg": "e209070a69839f76894e831f21d321ed0ed3f142ed5395281258828b20af1b24",
    "crates/wire/fuzz/seeds/decode_evpn/smet_wildcard_v6_origin": "23e89e400c65ede6052152a62bf31fa5160e9354002951916d6153b896113cd4",
    "crates/wire/fuzz/seeds/decode_flowspec/ipv4_tcp_80": "1cd834ffac49aca73ad096cdd34621e6678e05b7c16803db98a3002929629495",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_fragment_reserved": "6dae9b173e53f6c621a549317928152bdf00b3e33ff08e1bd187c45a01595402",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_fragment_wide": "140407c02d03b6cd097b20404f3bdc3c901ec9b5d4e3c476dcd77edee71c71da",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_invalid_offset": "e9e39d1a56bf7f5bf1c73dd0437a69dd6dd467f09afcb25f00ea4a26f1d561d3",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_length239": "95cdffe3198600b8fb8ff2087eee25008dd1f0b48cc8d12aa6bd3c8c21fcfc36",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_length240": "fc533e197dba98fa79a59240a134d1c48fcaab02aab93a56b2d2cc19b2b2f344",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_offset_flow_label": "87d9ea7cce4f7be1c3be52b31a9029b11b2f8f7481387eda98887907ad1b2cbb",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_ipv6_offset_padding": "1f23fe916a834a5662664ff8b1660c66bc1cfa8d75aa93a8ae95093c1cb35f97",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_rd0_dst_udp": "c71e93f73fa46e6b61d03b12d07dcf7282a02800430494cc51e971fbde2818cb",
    "crates/wire/fuzz/seeds/decode_flowspec/vpn_rd2_extended_len": "810882dd143a29accde0f239ef5e310f0de128614aeb316c003e20d01ac126a6",
    "crates/wire/fuzz/seeds/decode_labeled/announce_two_labels": "e798f0a78d309eb0bf8d92c71a629c7cf48c3dc8b8a05903fd5d481449ebdb5c",
    "crates/wire/fuzz/seeds/decode_labeled/announce_v4": "9c83a82a45560c32507bedd06f86a80eb745b4de18186b79e13c827c2e930474",
    "crates/wire/fuzz/seeds/decode_labeled/withdraw_compat_v4": "0e452a4cd801a768a575a49f269bf370a442e6c7e5aa731f69f87cd590d6dc84",
    "crates/wire/fuzz/seeds/decode_message/keepalive": "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
    "crates/wire/fuzz/seeds/decode_open/open_caps": "4d7f31b821201e08e9d68cee39a61bc247b88f533c87a2d20a681793cd872b6f",
    "crates/wire/fuzz/seeds/decode_route_refresh/borr": "cbd95ae5ef8810691e3fc7efb7c39ef9ffb661135d858aa0ccc81fc74a0160ae",
    "crates/wire/fuzz/seeds/decode_route_refresh/extmsg-oversized-orf-roundtrip": "7bb0934aa79f55b57a63723edbaadd2f80f957f6285e7803d3840bf9858b5178",
    "crates/wire/fuzz/seeds/decode_route_refresh/orf": "02263e81c0556c1dbf0631dface945f40e0138eee76bb743e92038f78b3e4942",
    "crates/wire/fuzz/seeds/decode_route_refresh/plain": "76cc5805dab9b4eacefdb477f498020fd82bccdbc9c6a2d9ce10586ac85512b4",
    "crates/wire/fuzz/seeds/decode_rtc/default": "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "crates/wire/fuzz/seeds/decode_rtc/full": "c4748e06a968344ffd94f7227f9f1ac8c5665ac3fd589d2e067775b892a5f19e",
    "crates/wire/fuzz/seeds/decode_update/atomic_aggregate_with_aggregator": "80c288de430d77b93eebaa32dafe70aca9f8419b7dd1b0f76980badafa6bf330",
    "crates/wire/fuzz/seeds/decode_update/end_of_rib_vpnv4": "8dd02f2fc08679c9424716758efac618fddafe19a64b8c67c75f322c3f6cb0db",
    "crates/wire/fuzz/seeds/decode_update/malformed_next_hop_length": "2dba0dd0f3cfa2b63cb9406db9298b1bb6b0008419aa6591cf213b522263ff70",
    "crates/wire/fuzz/seeds/decode_update/smet_extra_flags": "ef76da1584eb617adc8b7e85b7cb5c8ac76c2816f206d28d7d352c698baa2a5f",
    "crates/wire/fuzz/seeds/decode_update/smet_invalid_flags": "1a7e4020fbf92e8caa66ba99ce7b3ba1d392ae28649e9919c16a294c923d8b38",
    "crates/wire/fuzz/seeds/decode_update/smet_missing_flags": "700c16249ac3da298a737ccd3d4e497dfafbd2aabfbab839164fb3e7f4da6d02",
    "crates/wire/fuzz/seeds/decode_update/smet_v4_star": "e63980b647fdfb6802fb34e59223da6a52a5affa25c0ea1cfe51d1388d37b368",
    "crates/wire/fuzz/seeds/decode_update/smet_v6_sg": "aa77d29ccfa120f6dc47d8b22e5c13d571ae7421e6920a771ca3d711a5124114",
    "crates/wire/fuzz/seeds/decode_update/smet_wildcard_v6_origin": "41bfe361c4fc07d13382895257e1d37b23d9dc24b7440b21343e12189693411d",
    "crates/wire/fuzz/seeds/decode_update/srv6_after_generic_error": "99f63868f832358510a3f683f6c1e0f599ef1d5af5721b52be9966301796cf47",
    "crates/wire/fuzz/seeds/decode_update/srv6_l2_short_sid": "5d88dba563a21b4bc6dbc483cd3bb39eaf5ca909751f2fcb4367bd3457c6db4d",
    "crates/wire/fuzz/seeds/decode_update/srv6_l3_valid": "5e35da44ad7d6faf0e84efa5ea9a6dc0acdc5f307977b2810b30949b78946287",
    "crates/wire/fuzz/seeds/decode_update/srv6_structure_short": "40f76583edb99f6c87155f7d5268e1780bd1e709bd69c6c5ddbcd2ec9b950866",
    "crates/wire/fuzz/seeds/decode_vpn/vpnv4_single_label": "c0c5cea7a721e0e1e7348b62d5d079968beec6c739f72e2fd80c7ca0a2efec2b",
    "crates/wire/fuzz/seeds/encode_evpn/imet_v4_constructor": "46c8256c29f509d9aef3209750fcdf935cd0cbb2936692b65a5f85bf2897cf20",
    "crates/wire/fuzz/seeds/encode_evpn/smet_v6_sg": "67f5eba9605c95e9708762ee3a1e525dc290ad48a9acf3e8b993d71cbb32c16b",
    "crates/wire/fuzz/seeds/encode_update/canonical_update_constructor": "befd0d99b0d5dd5847cb1af164c8ff004472ac8631727ae268fb4fd60887fbd4",
    "crates/wire/fuzz/seeds/parse_rd/type0": "32d1dcb763d1b36497a4993e088047e25be3dedb9068ec718a531f397bd2372d",
    "crates/bfd/fuzz/seeds/bfd_session/local-admin-down": "35775adb544c9c82a55ce55e72bdbfbe94f7744a9bdd9f4944e9785c5ded23d5",
    "crates/bfd/fuzz/seeds/bfd_session/peer-goes-down": "be0c12a4b42bd5d1ae0d77f951af7b8f7651da57baad906f7362bfe3257d3289",
    "crates/bfd/fuzz/seeds/bfd_session/poll-and-timeout": "08e175558573eacd8b6ef00b4125a7f76474bf5a1d06ced73659e9295ececc88",
    "crates/cli/fuzz/seeds/api_ingress/add-flowspec": "80947e20bb8ad3cd98687a0acfc0c10ba0f3c0edca18de85aa2a2e4bbc242d01",
    "crates/cli/fuzz/seeds/api_ingress/add-flowspec-vpn": "03f8be4582b67def13e77081007619e3f94082723497aec0d7a4112aa2523129",
    "crates/cli/fuzz/seeds/api_ingress/add-neighbor": "e6ebcf37fe4451e6238c06055881a0d3ca1a5bf08b039dc57371930c11b3d05f",
    "crates/cli/fuzz/seeds/api_ingress/add-path": "ac89fb5852c18a2ee904e5ef4a1c9ba7a414c4f4e35f99823058da9d5fc40a8a",
    "crates/cli/fuzz/seeds/api_ingress/bgp-event-json": "4d28fc60b8e4792c24ec8c900557d66b183c7a6619357cf84cec17d5afcc8ca3",
    "crates/cli/fuzz/seeds/api_ingress/evpn-events": "cfca22b479bfa3b41316d9b992921c960daaf914623640414460836636a85a0a",
    "crates/cli/fuzz/seeds/api_ingress/gnmi-empty": "67586e98fad27da0b9968bc039a1ef34c939b9b8e523a8bef89d478608c5ecf6",
    "crates/cli/fuzz/seeds/api_ingress/gnmi-subscribe": "1a7a56d54ed8ec7ea93083a554191c0da2c993fc79f2af280f1342651b7dc88d",
    "crates/cli/fuzz/seeds/api_ingress/list-fib-routes": "d0be4a685e6faaa4806204210a53c91f8f0be37c24b784a63e3c61e62dd07805",
    "crates/cli/fuzz/seeds/api_ingress/list-routes": "4a710ba657053c572b899092eb3499013287900435aa83d5102ab78f6ef38861",
    "crates/cli/fuzz/seeds/api_ingress/policy-definition": "70f6f5228f53e043886d6520172f2f1bd2d499b3868f4e06432c492ae16ad423",
    "crates/cli/fuzz/seeds/api_ingress/policy-events": "dbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986",
    "crates/cli/fuzz/seeds/api_ingress/rd-ipv4": "4bb5fe88321548bf43c27888ead1cb19e85933c7ab83b27df0e288505684a6aa",
    "crates/cli/fuzz/seeds/api_ingress/rd-text": "1d46403f06fb151217c0f58307870d9c4c23a762092f1647f110ae37b79065a7",
    "crates/cli/fuzz/seeds/api_ingress/session-events": "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
    "crates/cli/fuzz/seeds/api_ingress/soft-reset-in": "07b2b1f5d9ca486647f6b55da984217cf032aa73ea221db0e75c75bbdce8920e",
    "crates/cli/fuzz/seeds/api_ingress/watch-events": "b1cbeb7540ea6a372282d1b6e21f48dc115011f75592c3bf85471608407a74e8",
    "crates/fsm/fuzz/seeds/open_negotiation/all-capabilities": "22390f398689c4d6d2a9db245b87bad32a42d6c8b0686720cd7099d322057462",
    "crates/fsm/fuzz/seeds/open_negotiation/no-capabilities": "dbd2338bbd1612bcb29be1122cc72ee443bb367b5d11639b7bd6202dbacf7819",
    "crates/fsm/fuzz/seeds/open_negotiation/required-family-missing": "0609121f401598af8f9e42bc3280ccf7132f9cdb16047d9a0bc685a741672c64",
    "crates/fsm/fuzz/seeds/open_negotiation/role-mismatch": "2a26d6036b4db44fa22c3888cc1d26c94387b8cfb708f7ee526c2c2eab077161",
    "crates/rpki/fuzz/seeds/rtr_transaction/arbitrary-pdus": "f6d69009845bcf12ecb1e68603401363f2060c120425da411c4833ed862842f4",
    "crates/rpki/fuzz/seeds/rtr_transaction/broken-answers": "764298ffe06d2f3b5d236eaa5eb58e8ceb5777a9d942d539d0eaa8720d72070c",
    "crates/rpki/fuzz/seeds/rtr_transaction/full-then-deltas": "cdb475c3a625e601ca9e7427749c5fb52bcfab37488cbefdcaff18d71ff088a5",
    "crates/rpki/fuzz/seeds/rtr_transaction/restarted-cache": "27709827b7e7ef443ec31d9a8ee621958f892921211dabcb8e1bc967870e8ef1",
    "crates/rpki/fuzz/seeds/rtr_transaction/version-1-fallback": "2cd2f51ea854e4ab721524d70bd38c8b3b88fc035bb42f0b011fc99f0437b72d",
    "crates/cli/fuzz/seeds/state_file/config_history_v2": "ccfe6670f089e41e4f5e7cca55ba31296feb4f748bba1303a72a7f5be85d4039",
    "crates/cli/fuzz/seeds/state_file/config_history_v3": "543950d643a6a7a2cc51472285b53704c4a6594f49641062c846d74a588fc81e",
    "crates/cli/fuzz/seeds/config_diff/neighbor-set-orr-pair.toml": "65baf4907dc02b01def8b7acdbc86cadf78ee59f0c9001e87a698c5a6153d3a3",
    "crates/cli/fuzz/seeds/config_load/neighbor-set-orr.toml": "f4030d1a76c97154b55cc61cf0fe774bd26c21d97841d5c123e75cf1fe2a3e89",
    "crates/wire/fuzz/seeds/decode_bgpls/link_ipv6_descriptor": "694c47005613828fad387e8814dec18b1944eb8d8ffe261b8e0474602d895bb8",
    "crates/wire/fuzz/seeds/decode_message/admin_shutdown": "b53c362bf2b271764d0b9f19bc1626b68ecefcb649c686e816c5cc8854657f9a",
    "crates/wire/fuzz/seeds/decode_message/hard_reset": "5794075ee1679de403a308baa74be8d7f9094575e6b94f2a42ee9263df7f5232",
    "crates/cli/fuzz/seeds/ra_packet/valid_ra": "06d12723b0b52595a4fb3832054f4f8538bf5629d157d963112679a39e0211b3",
    "crates/cli/fuzz/seeds/ra_packet/valid_rs": "696e9f510d645d2599e52fd5ef1e89955e77ff80adddd8f6439ebf5bc9f3b44f",
    "crates/cli/fuzz/seeds/gobgp_bridge/add_path_ipv4": "5cb1eff5753c693b4e31aca9bfb4d7f99356cb31c8b9568e7c6934f440277b37",
    "crates/cli/fuzz/seeds/read_buffer_framing/coalesced_keepalive_shutdown": "e8a9a1533be6d320fff32bba223985efc284ef3d6f9dd6080a3bd63ed9829b76",
    "crates/cli/fuzz/seeds/read_buffer_framing/extended_notification": "2dc257ff1a2f2e45439cab69f7ee10cdba3299366e788733c41174de1daa8e1e",
    "crates/cli/fuzz/seeds/read_buffer_framing/hard_reset_with_tail": "1916fe6890b42d3de5c178fd0143e08935ff864acc110d40ba822ddb9438e012",
    "crates/cli/fuzz/seeds/read_buffer_framing/keepalive_then_bad_marker": "20e079fa66dfa5ca10ed167d51f3a301bc53f66459ed1936c8087a1d78a4f547",
    "crates/cli/fuzz/seeds/gnmi_rpc/set_add_then_delete_seq": "94c6d3c834d05c437ce87d2c30de656296ec4fae0966af5bcb43fc08eaa92328",
    "crates/cli/fuzz/seeds/gnmi_rpc/set_multi_op_refusal": "6cf67c3c84712a281f784df2a88ce2cc5559f21a7916d4ad0c17c8fea4724f18",
    "crates/cli/fuzz/seeds/gnmi_rpc/set_neighbor_desc": "097542d1b8e68487a75da000dc161afd269c63c3b61b8f0b2af72cb3fb4c76c5",
    "crates/cli/fuzz/seeds/gnmi_rpc/subscribe_once_global_as": "cc03e4153384091abb1e4a678846528601f73c8643ffc1885c0886d992b4d2ff",
    "crates/cli/fuzz/seeds/gnmi_rpc/subscribe_poll_sequence": "bf571ade41b46424611848451299d47c1b5ad98ce97b3b352f460e342a6a5295",
    "crates/cli/fuzz/seeds/gnmi_rpc/subscribe_stream_on_change": "a6235ed71bda8d0ce4ed0698047df2d4a2c9efc179eada71106a6798f515d183",
    "crates/cli/fuzz/seeds/metrics_http/get_dp_readyz": "5c18bea728b251956dd2bfba692df5995fffa9f5a4cd9749bfa3ef500d160b15",
    "crates/cli/fuzz/seeds/metrics_http/get_livez_pipelined": "549580df955ae217332f0b0d580f73464997c20df14b21bfcd6a4ab134a18a8c",
    "crates/cli/fuzz/seeds/metrics_http/get_metrics": "8706c5a6f158daa7d20f4e36743980e0ebbbbd152483593ee3ea571965d2fce2",
    "crates/cli/fuzz/seeds/metrics_http/get_readyz_ready": "37ec9a1da1eb1d2d0e1c03877ecbe6b732ae5fc0d013e4b9a7d8505b1f6cab04",
    "crates/cli/fuzz/seeds/metrics_http/get_readyz_unready": "3e157c8ff32c50c4470260ce2fd1f64fdab1aa420f15d18a9126894f5488b959",
    "crates/cli/fuzz/seeds/metrics_http/oversized_request_line": "9ec8ae68e2e5a1743d1030c6934f73550cab9d41e39ef4ec625c7f74a1d11d2b",
    "crates/cli/fuzz/seeds/metrics_http/truncated_no_newline": "d2ef60042f1a24972d64a346c305d946410fcf710ac502cc35335dfff7f5ca3c",
    "crates/cli/fuzz/seeds/mcp_jsonrpc/batch_and_malformed": "d81f1452ad94711e2761eaea955f42e209beeed5314bbacd11b19306d9126aa6",
    "crates/cli/fuzz/seeds/mcp_jsonrpc/oversized_line_recovery": "16dbc37954b2b051dfcfd818ca993e3dc0e2b947dec56d92d0eff3d39e228955",
    "crates/cli/fuzz/seeds/mcp_jsonrpc/raw_handshake_and_list": "1f0489fb09ee94b9ec053e0e50fe05056aeaa462d2f923b5057e346b25301d93",
    "crates/cli/fuzz/seeds/mcp_jsonrpc/tool_calls_invalid_limits": "b9c3ae25b1c0bd88021146933ed618c457b5b4b42bb715a6e3d3b8c2747c0a15",
    "crates/cli/fuzz/seeds/mcp_jsonrpc/tools_list_post_init": "d325529feab69ce5be1a4c33454d94a1b1575ae3ca904c39447d4a96d10267d9",
    "crates/cli/fuzz/seeds/commit_confirm_and_receipts/activation_receipt_valid": "bb063edfedbca64a2a0774a1ab7574620adeae764fcb80c0302918cc1c21dd3d",
    "crates/cli/fuzz/seeds/commit_confirm_and_receipts/lifecycle_fence_receipt": "fa922eaf2988702cf936c789f205c7f846881975c6196208fad65d331a806a84",
    "crates/cli/fuzz/seeds/commit_confirm_and_receipts/render_receipt_valid": "e923a8c4dc9a58943cd17ba9d19bc2d1dd09abf90d6b09315836ea4ea521ba5f",
    "crates/cli/fuzz/seeds/commit_confirm_and_receipts/v3_raw_v0904_bundle": "27c1367eedac5fc1bdb40039e0f9961a1852c45a953e9d1ecf48081387191d5d",
    "crates/cli/fuzz/seeds/commit_confirm_and_receipts/v3_resealed_prior": "812667d569b01e1a822dadfcfb45dd26a88b1b3f3311da3b8b0f0376b984875d",
    "crates/cli/fuzz/seeds/commit_confirm_and_receipts/v3_resealed_undo_match": "1335325a3cc1ba9d42c808c2eae09a3473d363748c2f37ff1e801e8f3ef0b5bc",
    "crates/cli/fuzz/seeds/tls_token_log/peer_levels_valid_and_bad": "f16f65cb6ceeb2d857dfcd634070bdeaaf5b23819939f10f117f574486d21da0",
    "crates/cli/fuzz/seeds/tls_token_log/rust_log_mixed_directives": "091b8a2b8743ab5d6233676fc379e9db3b127c6b039abdda1dc81b6310cb8bc5",
    "crates/cli/fuzz/seeds/tls_token_log/rust_log_spaces": "ecc2437b2d927ae0baf72294dd0c0836e12e631ccfccfc659e9f48c76dd6d163",
    "crates/cli/fuzz/seeds/tls_token_log/tls_client_valid_pem": "2f3acdd67f243c179c29c5d5b5e052054cb962814944c5dea0be1b8754b91ef9",
    "crates/cli/fuzz/seeds/tls_token_log/tls_server_reload_crl": "eb5c4f5e4a0f62e67bbc63c9a84cb6bdc90e11e66029f10d8f14bedc2b76b971",
    "crates/cli/fuzz/seeds/tls_token_log/tls_server_valid_pem": "990b445b56cfac70a62d7352bd42f89b88136e3045035050d2de059331ee533e",
    "crates/cli/fuzz/seeds/tls_token_log/token_multiline_refused": "b93f74f84afbada74bd5f07cb8c8396da1461607ca62d3bd7d36337f9ad8df6b",
    "crates/cli/fuzz/seeds/tls_token_log/token_valid_fixture": "0bf53a7eeb27f20d184b9c4b658e59a01ef8608e018db48f689ddd48d4645e0a",
    "crates/cli/fuzz/seeds/netlink_kernel/link_bridge_and_bond": "e4d04d85c5e5a4bc1820507a440114256f5fef2aef58e1a689971009f24fd872",
    "crates/cli/fuzz/seeds/netlink_kernel/neigh_bridge_fdb_and_ip": "7c90cd8efcd03e5438c8bdcd839004f9b8147e72b84fc47d4a8b32149c77478c",
    "crates/cli/fuzz/seeds/netlink_kernel/nexthop_dump_l2_and_group": "db77cb8411d77083b19d80a69e59d8812f446de02a871370b171832df596db44",
    "crates/cli/fuzz/seeds/netlink_kernel/nexthop_neigh_nhid_dump": "17f78c307b260f12ff5f90497f37537ec7cdb3057294b3fc622c288917261b29",
    "crates/cli/fuzz/seeds/netlink_kernel/route_v4_bgp_onlink": "97e67f12cf27adf3cfa6787c06f96da522a7d238b3e3bb325f8e2000b5218d92",
    "crates/cli/fuzz/seeds/netlink_kernel/route_v6_connected": "cff2c24fdc1276d995f306177d686d85471e2d78687bc2137fc7862324e0c073",
    "crates/cli/fuzz/seeds/netlink_kernel/vlan_tunnel_dump": "29fcb0af9acb5e689567c8e2e8b263ea50edc018f6ae0f17da8e967958a91a47",
    "crates/evpn/fuzz/seeds/parse_rt/extended_community": "364bb83ab93658b43846949c2fb9d7ccc8405741a1c54e3949426f7f2939fd22",
    "crates/evpn/fuzz/seeds/parse_rt/mac": "c1582e87c802221899199e286ead9a7ed13eb3b5e3827be6cc149fb82a9e04f7",
    "crates/evpn/fuzz/seeds/parse_rt/route_target_text": "32d1dcb763d1b36497a4993e088047e25be3dedb9068ec718a531f397bd2372d",
    "crates/mrt/fuzz/seeds/mrt_compressed/gzip_bomb_over_cap": "e22784e346035ea0b6a606620b3328b67defc58bccfcff9d4aa3123f222ce12c",
    "crates/mrt/fuzz/seeds/mrt_compressed/messages_multimember": "5ba22ad742bcaf8979185ae26c979bf08dd667e2ee3922eae11418451fa36f28",
    "crates/mrt/fuzz/seeds/mrt_compressed/messages_raw_multigz": "530746885383e3fbaebb7279abb1211402d037f7024a55c4a9a40cffe11117c1",
    "crates/mrt/fuzz/seeds/mrt_compressed/snapshot_bzip2": "394afde74f71ac0dbb580a88e9ea05b6bdb583ae890cfb64b608af40e2e140aa",
    "crates/mrt/fuzz/seeds/mrt_compressed/snapshot_gzip": "0aba807f1d626f9c358a4fd105aa8ca2b0595d920a97489e7e4b6cda7d37b48c",
    "crates/mrt/fuzz/seeds/mrt_compressed/snapshot_roundtrip": "995cd38353c65b1f5b619e1bddc3185430c39303a51728d2b7488da787c65428",
    "crates/mrt/fuzz/seeds/snapshot_reader_drain/bgp4mp-bird-2.19.mrt": "af8f48a3402b39a969feb53ea3219b3728f07e5bd21bff62aadc583272ee3731",
    "crates/mrt/fuzz/seeds/snapshot_reader_drain/bgp4mp-refresh-markers.mrt": "b6d7db80fb810157449831045043beb80b8f16b43daca5ae315782ea9a82fa47",
    "crates/mrt/fuzz/seeds/snapshot_reader_drain/ordinary-peer-snapshot.mrt": "30c22540ebcfbb09dcfb22a1646057067947a4bc584d9c6fbf9c3c9415b10b17",
    "crates/mrt/fuzz/seeds/warm_bundle_manifest/canonical-identity-pit.mrt": "39fa01a977d96691f92bd5f9e61aa1978aa2d38c4c3c605475e9402839940b3e",
    "crates/mrt/fuzz/seeds/warm_bundle_manifest/canonical-v2.json": "c6c0d2aeccfbdaba0116876c40630e5f9b5367cbb1a2cb2d49111e4e946a9534",
}


class InventoryError(RuntimeError):
    """The fuzz inventory could not be enumerated or did not match."""


def enumerate_manifest_targets(
    crate: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> tuple[str, ...]:
    manifest = ROOT / crate / "fuzz/Cargo.toml"
    try:
        result = runner(
            [
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--manifest-path",
                str(manifest),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise InventoryError(f"cannot enumerate {manifest.relative_to(ROOT)}: {error}")

    if result.returncode != 0:
        detail = result.stderr.strip() or f"cargo metadata exited {result.returncode}"
        raise InventoryError(f"cannot enumerate {manifest.relative_to(ROOT)}: {detail}")

    try:
        metadata = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise InventoryError(
            f"cannot enumerate {manifest.relative_to(ROOT)}: invalid cargo metadata: "
            f"{error}"
        )

    targets: list[str] = []
    for package in metadata.get("packages", []):
        for target in package.get("targets", []):
            if "bin" not in target.get("kind", []):
                continue
            name = target["name"]
            expected_source = ROOT / crate / f"fuzz/fuzz_targets/{name}.rs"
            actual_source = Path(target.get("src_path", ""))
            if actual_source.resolve() != expected_source.resolve():
                raise InventoryError(
                    f"{manifest.relative_to(ROOT)} target {name} points to "
                    f"{actual_source}, expected {expected_source.relative_to(ROOT)}"
                )
            targets.append(name)
    targets.sort()
    if not targets:
        raise InventoryError(
            f"cannot enumerate {manifest.relative_to(ROOT)}: no binary targets"
        )
    if len(targets) != len(set(targets)):
        raise InventoryError(
            f"cannot enumerate {manifest.relative_to(ROOT)}: duplicate binary targets"
        )
    return tuple(targets)


def enumerate_source_targets(crate: str) -> tuple[str, ...]:
    source_dir = ROOT / crate / "fuzz/fuzz_targets"
    try:
        targets = tuple(sorted(path.stem for path in source_dir.glob("*.rs")))
    except OSError as error:
        raise InventoryError(
            f"cannot enumerate {source_dir.relative_to(ROOT)}: {error}"
        )
    if not targets:
        raise InventoryError(
            f"cannot enumerate {source_dir.relative_to(ROOT)}: no Rust targets"
        )
    return targets


def validate_inventory(
    manifest_targets: Mapping[str, Sequence[str]],
    source_targets: Mapping[str, Sequence[str]],
    discovered_crates: Sequence[str],
) -> None:
    expected_crates = tuple(sorted(EXPECTED_TARGETS))
    errors: list[str] = []

    if tuple(sorted(discovered_crates)) != expected_crates:
        errors.append(
            "fuzz crate set differs: "
            f"expected {list(expected_crates)}, got {sorted(discovered_crates)}"
        )

    for crate, expected in EXPECTED_TARGETS.items():
        manifest = tuple(sorted(manifest_targets.get(crate, ())))
        sources = tuple(sorted(source_targets.get(crate, ())))
        if manifest != expected:
            errors.append(
                f"{crate}/fuzz/Cargo.toml targets differ: "
                f"expected {list(expected)}, got {list(manifest)}"
            )
        if sources != expected:
            errors.append(
                f"{crate}/fuzz/fuzz_targets sources differ: "
                f"expected {list(expected)}, got {list(sources)}"
            )

    all_manifest_targets = [
        target
        for crate in expected_crates
        for target in manifest_targets.get(crate, ())
    ]
    if len(all_manifest_targets) != len(set(all_manifest_targets)):
        errors.append("fuzz target names must be globally unique")

    if errors:
        raise InventoryError("; ".join(errors))


def runs_target_loop(body: str) -> bool:
    """Whether `body` holds `NIGHTLY_TARGET_LOOP` in order on uncommented lines."""
    lines = [
        line for line in body.splitlines() if not line.lstrip().startswith("#")
    ]
    position = 0
    for needle in NIGHTLY_TARGET_LOOP:
        position = next(
            (i for i in range(position, len(lines)) if needle in lines[i]), -1
        )
        if position < 0:
            return False
        position += 1
    return True


def uploaded_artifact_paths(workflow: str) -> set[str]:
    """Return the uncommented `with.path` entries of every upload-artifact step."""
    paths: set[str] = set()
    for step in re.split(r"(?m)^      - ", workflow):
        if not re.search(r"(?m)^(?:        )?uses: actions/upload-artifact@", step):
            continue
        block = re.search(
            r"(?m)^        with:\n(?:          .*\n)*?          path: \|\n"
            r"(?P<body>(?:            .*\n)*)",
            step,
        )
        if block is not None:
            paths.update(
                line.strip()
                for line in block["body"].splitlines()
                if not line.lstrip().startswith("#")
            )
    return paths


def campaign_block(workflow: str, crate: str) -> str | None:
    """Return the run body of the one nightly step that changes into `crate`.

    The body cannot extend across a step boundary, so a bound or target
    check never passes on text that belongs to another crate's campaign.
    """
    match = re.search(
        r"(?ms)^      - name: [^\n]+\n        run: \|\n"
        rf"(?P<body>(?:(?!^      - name:).)*?^\s+cd {re.escape(crate)}$"
        r".*?)(?=^      - name:|\Z)",
        workflow,
    )
    return None if match is None else match.group("body")


def validate_pipeline_enrollment(builder: str, workflow: str) -> None:
    """Keep newly inventoried crates on both hosted and nightly paths."""
    builder_roster = "for dir in " + " ".join(EXPECTED_TARGETS) + "; do"
    if builder_roster not in builder:
        raise InventoryError(
            "shared hosted builder fuzz-crate roster differs from the inventory"
        )

    if 'cp "fuzz/$name.options" "$OUT/$name.options"' not in builder:
        raise InventoryError("shared hosted builder does not copy target options")
    if (
        tuple(
            target for target in EXPECTED_TARGETS["crates/wire"] if target != "parse_rd"
        )
        != WIRE_DICTIONARY_TARGETS
    ):
        raise InventoryError("wire dictionary target roster differs from inventory")
    if (
        'if [ "$dir" = "crates/wire" ] && [ "$name" != "parse_rd" ]; then\n'
        '      cp "fuzz/bgp.dict" "$OUT/$name.dict"\n'
        "    fi" not in builder
    ):
        raise InventoryError("shared hosted builder wire dictionary enrollment differs")

    wire_block = re.search(
        r"(?ms)^      - name: [^\n]+\n        run: \|\n(?P<body>.*?cd crates/wire.*?)(?=^      - name:|\Z)",
        workflow,
    )
    if wire_block is None:
        raise InventoryError("nightly workflow has no crates/wire campaign")
    wire_body = wire_block.group("body")
    bound_rows = re.findall(
        r"(?m)^\s+(?P<target>[a-z][a-z0-9_]*)\) max_len=(?P<max_len>[0-9]+) ;;$",
        wire_body,
    )
    bound_targets = [target for target, _ in bound_rows]
    if len(bound_targets) != len(set(bound_targets)):
        raise InventoryError("nightly wire max_len dispatch has duplicate targets")
    actual_bounds = {target: int(max_len) for target, max_len in bound_rows}
    if actual_bounds != WIRE_NIGHTLY_MAX_LENS:
        raise InventoryError(
            "nightly wire target-specific max_len dispatch differs: "
            f"expected {WIRE_NIGHTLY_MAX_LENS}, got {actual_bounds}"
        )
    if 'case "$t" in' not in wire_body:
        raise InventoryError("nightly wire max_len dispatch has no case statement")
    if (
        '*) echo "wire fuzz target has no reviewed max_len: $t" >&2; exit 1 ;;'
        not in wire_body
    ):
        raise InventoryError("nightly wire max_len dispatch has no fail-closed default")
    if '-max_len="$max_len"' not in wire_body:
        raise InventoryError("nightly wire campaign does not use its selected max_len")
    if (
        "dict_args=()\n"
        '            [ "$t" != parse_rd ] && dict_args+=("-dict=fuzz/bgp.dict")'
        not in wire_body
        or '"${dict_args[@]}"' not in wire_body
    ):
        raise InventoryError("nightly wire dictionary enrollment differs")

    if tuple(sorted(WIRE_NIGHTLY_MAX_LENS)) != EXPECTED_TARGETS["crates/wire"]:
        raise InventoryError("nightly wire max_len map differs from target inventory")

    for target, (hosted_max_len, required_source) in WIRE_HOSTED_CONTRACTS.items():
        options = ROOT / "crates/wire/fuzz" / f"{target}.options"
        expected_options = f"[libfuzzer]\nmax_len = {hosted_max_len}\n"
        try:
            actual_options = options.read_text()
        except OSError as error:
            raise InventoryError(f"cannot read {options.relative_to(ROOT)}: {error}")
        if actual_options != expected_options:
            raise InventoryError(
                f"{options.relative_to(ROOT)} must set max_len = " f"{hosted_max_len}"
            )

        harness = ROOT / f"crates/wire/fuzz/fuzz_targets/{target}.rs"
        try:
            harness_text = harness.read_text()
        except OSError as error:
            raise InventoryError(f"cannot read {harness.relative_to(ROOT)}: {error}")
        if required_source not in harness_text:
            raise InventoryError(
                f"{harness.relative_to(ROOT)} must enforce its "
                "reviewed max_len contract"
            )

    artifact_paths = uploaded_artifact_paths(workflow)
    for crate in EXPECTED_TARGETS:
        body = campaign_block(workflow, crate)
        if body is None:
            raise InventoryError(f"nightly workflow has no {crate} campaign")
        if not runs_target_loop(body):
            raise InventoryError(
                f"nightly {crate} campaign does not fuzz every {crate} target "
                "from a fail-closed cargo fuzz list loop"
            )
        if f"{crate}/fuzz/artifacts/" not in artifact_paths:
            raise InventoryError(
                f"nightly workflow does not retain {crate} failure artifacts"
            )

    for crate, (target, max_len) in CAMPAIGN_BOUNDS.items():
        body = campaign_block(workflow, crate)
        if body is None:
            raise InventoryError(f"nightly workflow has no {crate} campaign")
        if f"grep -Fxq {target}" not in body:
            raise InventoryError(f"nightly workflow does not require {crate}/{target}")
        if f"-max_len={max_len}" not in body:
            raise InventoryError(
                f"nightly workflow does not enforce {crate}/{target} max_len={max_len}"
            )

        options = ROOT / crate / "fuzz" / f"{target}.options"
        expected_options = f"[libfuzzer]\nmax_len = {max_len}\n"
        try:
            actual_options = options.read_text()
        except OSError as error:
            raise InventoryError(f"cannot read {options.relative_to(ROOT)}: {error}")
        if actual_options != expected_options:
            raise InventoryError(
                f"{options.relative_to(ROOT)} must set max_len = {max_len}"
            )

        harness = ROOT / crate / f"fuzz/fuzz_targets/{target}.rs"
        try:
            harness_text = harness.read_text()
        except OSError as error:
            raise InventoryError(f"cannot read {harness.relative_to(ROOT)}: {error}")
        if f"data.len() > {max_len:_}" not in harness_text:
            raise InventoryError(
                f"{harness.relative_to(ROOT)} must reject inputs above {max_len} bytes"
            )


def _literal_assignment(source: str, name: str) -> object:
    try:
        module = ast.parse(source)
    except SyntaxError as error:
        raise InventoryError(f"corpus cache helper is not valid Python: {error}")
    for node in module.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if isinstance(target, ast.Name) and target.id == name:
            try:
                return ast.literal_eval(node.value)
            except (ValueError, TypeError) as error:
                raise InventoryError(
                    f"corpus cache helper {name} must be a literal"
                ) from error
    raise InventoryError(f"corpus cache helper is missing {name}")


def validate_wire_corpus_cache_contract(
    workflow: str, cache_helper: str, dictionary: bytes
) -> None:
    """Pin the bounded main-lineage cache and dictionary lifecycle."""
    if dictionary != EXPECTED_WIRE_DICTIONARY:
        raise InventoryError("wire BGP dictionary bytes differ")

    helper_contract = {
        "TARGET_MAX_LENS": WIRE_NIGHTLY_MAX_LENS,
        "MAX_BYTES": 16_777_216,
        "MAX_FILES": 20_000,
        "SCHEMA": 1,
        "MANIFEST": "manifest.json",
        "CORPUS": "corpus",
    }
    for name, expected in helper_contract.items():
        actual = _literal_assignment(cache_helper, name)
        if actual != expected:
            raise InventoryError(
                f"corpus cache helper {name} differs: expected {expected}, got {actual}"
            )

    required_fragments = {
        "non-cancelling concurrency": (
            "concurrency:\n  group: fuzz-wire-corpus-main\n  cancel-in-progress: false"
        ),
        "90-minute job timeout": "timeout-minutes: 90",
        "main writer guard": (
            "WIRE_CORPUS_WRITER: ${{ github.ref == 'refs/heads/main' && "
            "(github.event_name == 'schedule' || "
            "github.event_name == 'workflow_dispatch') }}"
        ),
        "temporary cache staging": (
            "WIRE_CACHE_BUNDLE: ${{ runner.temp }}/wire-corpus-cache"
        ),
        "reviewed cargo-fuzz": "cargo install cargo-fuzz --version 0.13.2 --locked",
        "main lineage key": "wire-fuzz-corpus-v1-main-",
        "unique run key": "${{ github.run_id }}-${{ github.run_attempt }}",
        "matched-key validation": (
            "RESTORE_MATCHED_KEY: "
            "${{ steps.wire-corpus-restore.outputs.cache-matched-key }}"
        ),
        "restore outcome handling": (
            "RESTORE_OUTCOME: ${{ steps.wire-corpus-restore.outcome }}"
        ),
        "matched-key receipt": (
            'echo "wire corpus cache matched key: $RESTORE_MATCHED_KEY"'
        ),
        "tracked-seed fallback": '--cache-hit "$cache_hit"',
        "post-install staging cleanup": 'rm -rf -- "$WIRE_CACHE_BUNDLE"',
        "post-run cap skip": 'if [ "$status" -eq 3 ]; then',
        "crash retention": "retention-days: 14",
    }
    for label, fragment in required_fragments.items():
        if fragment not in workflow:
            raise InventoryError(f"nightly wire corpus cache lacks {label}")
    for action in ("restore", "save"):
        pattern = (
            rf"(?m)^[ \t]*uses: actions/cache/{action}@[0-9a-f]{{40}} # v6[ \t]*$"
        )
        if len(re.findall(pattern, workflow)) != 1:
            raise InventoryError(
                f"nightly wire corpus cache needs one SHA-pinned cache/{action} v6"
            )
    if workflow.count("wire-fuzz-corpus-v1-main-") != 3:
        raise InventoryError("nightly wire corpus cache main lineage key count differs")
    if workflow.count("${{ github.run_id }}-${{ github.run_attempt }}") != 2:
        raise InventoryError("nightly wire corpus cache unique run key count differs")
    if "WIRE_SEALED_BUNDLE" in workflow:
        raise InventoryError("nightly wire corpus cache has distinct seal staging")
    steps_index = workflow.find("    steps:\n")
    if steps_index < 0:
        raise InventoryError("nightly wire corpus cache lacks steps marker")
    job_header = workflow[:steps_index]
    if "runner." in job_header:
        raise InventoryError("nightly wire corpus cache uses runner context in job env")
    bundle_env = "WIRE_CACHE_BUNDLE: ${{ runner.temp }}/wire-corpus-cache"
    if workflow.count(bundle_env) != 2:
        raise InventoryError("wire corpus cache step staging count differs")

    restore_block = re.search(
        r"(?ms)^      - name: Restore bounded wire corpus cache\n(?P<body>.*?)(?=^      - name:)",
        workflow,
    )
    save_block = re.search(
        r"(?ms)^      - name: Save bounded wire corpus cache\n(?P<body>.*?)(?=^      - name:|\Z)",
        workflow,
    )
    if restore_block is None or "continue-on-error: true" not in restore_block.group(
        "body"
    ):
        raise InventoryError("cache restore outage is not an explicit fallback")
    if save_block is None or "continue-on-error: true" not in save_block.group("body"):
        raise InventoryError("cache save outage can fail the completed campaign")
    cache_path = "path: ${{ runner.temp }}/wire-corpus-cache"
    if (
        cache_path not in restore_block.group("body")
        or cache_path not in save_block.group("body")
        or workflow.count(cache_path) != 2
    ):
        raise InventoryError("wire corpus cache action paths differ")

    ordered_steps = (
        "uses: actions/cache/restore@",
        "python3 scripts/fuzz_corpus_cache.py restore",
        'rm -rf -- "$WIRE_CACHE_BUNDLE"',
        "- name: Fuzz wire codecs",
        "python3 scripts/fuzz_corpus_cache.py seal",
        "uses: actions/cache/save@",
    )
    positions = [workflow.find(fragment) for fragment in ordered_steps]
    if any(position < 0 for position in positions) or positions != sorted(positions):
        raise InventoryError(
            "wire corpus restore, campaign, seal, and save order differs"
        )


def validate_seed_corpus(seed_contents: Mapping[str, bytes]) -> None:
    """Pin the complete reviewed seed enrollment and byte identity."""
    errors: list[str] = []
    hashed_wire_paths = tuple(
        sorted(
            path
            for path in EXPECTED_SEED_SHA256
            if path.startswith("crates/wire/fuzz/seeds/")
        )
    )
    if hashed_wire_paths != EXPECTED_WIRE_SEED_PATHS:
        errors.append("wire seed path roster differs from its byte-digest roster")
    expected_paths = set(EXPECTED_SEED_SHA256)
    actual_paths = set(seed_contents)
    if actual_paths != expected_paths:
        errors.append(
            "tracked seed paths differ: "
            f"expected {sorted(expected_paths)}, got {sorted(actual_paths)}"
        )
    for path, expected in EXPECTED_SEEDS.items():
        actual = seed_contents.get(path)
        if actual is None:
            errors.append(f"missing pinned seed {path}")
        elif actual != expected:
            errors.append(f"pinned seed bytes differ: {path}")
    for path, expected_digest in EXPECTED_SEED_SHA256.items():
        actual = seed_contents.get(path)
        if actual is None:
            continue
        actual_digest = hashlib.sha256(actual).hexdigest()
        if actual_digest != expected_digest:
            errors.append(f"pinned seed digest differs: {path}")
    for path in EXPECTED_WIRE_SEED_PATHS:
        target = Path(path).parts[-2]
        actual = seed_contents.get(path)
        if actual is not None and len(actual) > WIRE_NIGHTLY_MAX_LENS[target]:
            errors.append(
                f"pinned seed exceeds {target} max_len: {path} has {len(actual)} bytes"
            )
    if errors:
        raise InventoryError("; ".join(errors))


def repository_seed_contents() -> dict[str, bytes]:
    seed_roots = {
        "crates/bfd/fuzz/seeds": {"bfd_session", "decode_bfd_control"},
        "crates/cli/fuzz/seeds": {
            "api_ingress",
            "commit_confirm_and_receipts",
            "config_diff",
            "config_load",
            "gnmi_path",
            "gnmi_rpc",
            "gobgp_bridge",
            "import_bird",
            "import_frr",
            "import_gobgp",
            "mcp_jsonrpc",
            "metrics_http",
            "netlink_kernel",
            "ra_packet",
            "read_buffer_framing",
            "render_exchange",
            "ribdiff_snapshot",
            "ribsnap_convert",
            "session_capture",
            "state_file",
            "tls_token_log",
        },
        "crates/evpn/fuzz/seeds": {"parse_rt"},
        "crates/fsm/fuzz/seeds": {"open_negotiation"},
        "crates/mrt/fuzz/seeds": set(EXPECTED_TARGETS["crates/mrt"]),
        "crates/rpki/fuzz/seeds": {"decode_rtr_pdu", "rtr_transaction"},
        "crates/wire/fuzz/seeds": set(EXPECTED_TARGETS["crates/wire"]),
    }
    seed_contents: dict[str, bytes] = {}
    for relative_root, expected_targets in seed_roots.items():
        root = ROOT / relative_root
        try:
            entries = tuple(root.iterdir())
        except OSError as error:
            raise InventoryError(f"cannot enumerate {relative_root}: {error}")
        actual_targets = {entry.name for entry in entries}
        if actual_targets != expected_targets:
            raise InventoryError(
                f"{relative_root} target directories differ: "
                f"expected {sorted(expected_targets)}, got {sorted(actual_targets)}"
            )
        for target_dir in entries:
            if target_dir.is_symlink() or not target_dir.is_dir():
                raise InventoryError(
                    f"tracked seed target must be a real directory: "
                    f"{target_dir.relative_to(ROOT)}"
                )
            try:
                seeds = tuple(target_dir.iterdir())
            except OSError as error:
                raise InventoryError(
                    f"cannot enumerate {target_dir.relative_to(ROOT)}: {error}"
                )
            for seed in seeds:
                if seed.is_symlink() or not seed.is_file():
                    raise InventoryError(
                        f"tracked seed must be a regular file: {seed.relative_to(ROOT)}"
                    )
                path = seed.relative_to(ROOT).as_posix()
                try:
                    seed_contents[path] = seed.read_bytes()
                except OSError as error:
                    raise InventoryError(f"cannot read pinned seed {path}: {error}")
    return seed_contents


def repository_inventory() -> dict[str, tuple[str, ...]]:
    discovered = tuple(
        sorted(
            manifest.parent.parent.relative_to(ROOT).as_posix()
            for manifest in ROOT.glob("crates/*/fuzz/Cargo.toml")
        )
    )
    manifest_targets = {
        crate: enumerate_manifest_targets(crate) for crate in EXPECTED_TARGETS
    }
    source_targets = {
        crate: enumerate_source_targets(crate) for crate in EXPECTED_TARGETS
    }
    validate_inventory(manifest_targets, source_targets, discovered)
    try:
        builder = (ROOT / "fuzz/build-fuzzers.sh").read_text()
        workflow = (ROOT / ".github/workflows/fuzz.yml").read_text()
        cache_helper = (ROOT / "scripts/fuzz_corpus_cache.py").read_text()
        dictionary = (ROOT / "crates/wire/fuzz/bgp.dict").read_bytes()
    except OSError as error:
        raise InventoryError(f"cannot read fuzz pipeline configuration: {error}")
    validate_pipeline_enrollment(builder, workflow)
    validate_wire_corpus_cache_contract(workflow, cache_helper, dictionary)
    validate_seed_corpus(repository_seed_contents())
    return manifest_targets


def main() -> int:
    count = sum(len(targets) for targets in EXPECTED_TARGETS.values())
    parser = argparse.ArgumentParser(
        description=f"Verify the exact {count}-target cargo-fuzz inventory."
    )
    parser.add_argument(
        "--print-targets",
        action="store_true",
        help="print validated '<crate> <target>' rows for build scripts",
    )
    args = parser.parse_args()

    try:
        inventory = repository_inventory()
    except InventoryError as error:
        print(f"fuzz target inventory check failed: {error}", file=sys.stderr)
        return 1

    if args.print_targets:
        for crate in sorted(inventory):
            for target in inventory[crate]:
                print(crate, target)
    else:
        print(f"fuzz target inventory check passed: exactly {count} targets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
