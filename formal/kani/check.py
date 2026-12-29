"""Run the byte proofs locally. Require every witness and named control failure."""

import json
import os
from pathlib import Path
import subprocess
import tempfile

VERSION = "0.69.0"
# Expected number of cover witnesses. Kani itself succeeds on unreachable covers.
PROOFS = {
    "srv6::proofs::restore_component_bits": 2,
    "srv6::proofs::compose_argument_total": 3,
    "header::proofs::header_agreement": 1,
    "attribute::proofs::split_attribute_length": 1,
    "nlri::proofs::ipv4_nlri_length": 1,
    "nlri::proofs::ipv6_nlri_length": 1,
    "flowspec::proofs::flowspec_ipv6": 1,
    "flowspec::proofs::flowspec_length": 0,
    "rtc::proofs::rtc_matches": 2,
    "rtc::proofs::rtc_length": 1,
    "nlri::proofs::ipv4_mask": 0,
    "nlri::proofs::ipv6_mask": 0,
    "vpn::proofs::vpn_nlri_length": 1,
    "rtr_codec::proofs::rtr_ipv4": 1,
    "rtr_codec::proofs::rtr_ipv6": 1,
    "rtr_codec::proofs::rtr_end_of_data": 1,
    "rtr_codec::proofs::rtr_aspa": 1,
    "rtr_codec::proofs::rtr_host_bits": 2,
    "packet::proofs::bfd_decode": 3,
    "packet::proofs::bfd_send_roundtrip": 1,
    "session::proofs::bfd_detect_time": 3,
    "rtc::proofs::old_rtc_length": 1,
    "flowspec::proofs::old_dscp_width": 0,
    "header::proofs::long_keepalive": 1,
    "attribute::proofs::old_attribute_length": 0,
    "nlri::proofs::old_ipv4_length": 0,
    "nlri::proofs::old_ipv6_length": 0,
    "rtc::proofs::old_rtc_prefix_length": 0,
    "vpn::proofs::old_vpn_length": 0,
}
CONTROLS = {
    "rtc::proofs::old_rtc_length": "attempt to subtract with overflow",
    "flowspec::proofs::old_dscp_width": '"multi-octet DSCP accepted"',
    "header::proofs::long_keepalive": '"header violates framing rules"',
    "attribute::proofs::old_attribute_length": '"extended length ignored"',
    "nlri::proofs::old_ipv4_length": '"full IPv4 prefix rejected"',
    "nlri::proofs::old_ipv6_length": '"full IPv6 prefix rejected"',
    "rtc::proofs::old_rtc_prefix_length": '"short RTC prefix accepted"',
    "vpn::proofs::old_vpn_length": '"one-bit length rounded down"',
}


def check(report):
    if report["run_state"] != "COMPLETE" or report["outcome"]["kind"] != "COMPLETED":
        raise SystemExit("incomplete Kani run")
    remaining = PROOFS.copy()
    for result in report["harnesses"]:
        name = result["name"]
        if name not in remaining:
            raise SystemExit(f"unexpected or duplicate harness: {name}")
        expected = remaining.pop(name)
        outcome = result["outcome"]
        if outcome["kind"] != "COMPLETED":
            raise SystemExit(f"{name}: {outcome}")
        covers = result["covers"]
        if not len(covers["satisfied"]) == covers["total"] == expected:
            raise SystemExit(f"{name}: expected {expected} reachable covers, got {covers}")
        failed = [p["description"] for p in result["failed_properties"]]
        if name in CONTROLS:
            if outcome["verdict"] != "FAILURE" or failed != [CONTROLS[name]]:
                raise SystemExit(f"{name}: expected only {CONTROLS[name]}, got {failed}")
            status = "rejected control"
        else:
            if outcome["verdict"] != "SUCCESS" or failed:
                raise SystemExit(f"{name}: {outcome}, {failed}")
            status = "proved"
        seconds = result["resources"]["verification_time_s"]
        print(f"{name}: {status}, {expected} covers, {seconds:.2f}s")
    if remaining:
        raise SystemExit(f"missing harnesses: {', '.join(remaining)}")


def main():
    version = subprocess.check_output(["cargo", "kani", "--version"], text=True)
    if not version.startswith(f"Kani Rust Verifier {VERSION} "):
        raise SystemExit(f"expected Kani {VERSION}, got {version}")
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "results.json"
        # Negative controls run in the same batch as the positive proofs.
        # A failing exit status alone says nothing about which check failed.
        result = subprocess.run(
            ["cargo", "kani", "--lib", "-p", "rustbgpd-wire", "-p", "rustbgpd-rib",
             "-p", "rustbgpd-rpki", "-p", "rustbgpd-bfd", "--jobs", "4",
             "--output-format", "terse", "-Z", "stubbing", "-Z", "unstable-options",
             "--harness-timeout", "90s", "-Z", "export-json", "--export-json", str(path)],
            env={**os.environ, "CARGO_BUILD_JOBS": "4"},
        )
        if result.returncode != 1 or not path.is_file():
            raise SystemExit(f"expected counterexamples and a report, Kani exited {result.returncode}")
        check(json.loads(path.read_text()))


if __name__ == "__main__":
    main()
