"""Read rbgp JSON fields whose spelling changed, from live output or old receipts.

rbgp prints each extended community as a string: OV_VALID/OV_NOT_FOUND/OV_INVALID,
the RT:/RO: short form a policy set encodes, or 0x and the 8 wire octets in hex
(crates/cli/README.md, "Extended communities in JSON"). Receipts captured
before that change hold raw integers, so both forms are accepted.

EVPN route rows name their source `peer_address`; receipts captured before
that rename call it `peer`, so `peer_address` accepts both.
"""

import ipaddress

ORIGIN_VALIDATION = {
    "OV_VALID": 0x4300000000000000,
    "OV_NOT_FOUND": 0x4300000000000001,
    "OV_INVALID": 0x4300000000000002,
}


def value(community):
    """The 8-octet value of one rbgp extended community."""
    if isinstance(community, int):
        return community
    if community in ORIGIN_VALIDATION:
        return ORIGIN_VALIDATION[community]
    if community.startswith("0x") and len(community) == 18:
        return int(community, 16)
    kind, admin, local = community.split(":")
    subtype = {"RT": 0x02, "RO": 0x03}[kind]
    local = int(local)
    if "." in admin:
        return 0x01 << 56 | subtype << 48 | int(ipaddress.IPv4Address(admin)) << 16 | field(local, 16)
    asn = field(int(admin), 32)
    if asn <= 0xFFFF:
        return subtype << 48 | asn << 32 | field(local, 32)
    return 0x02 << 56 | subtype << 48 | asn << 16 | field(local, 16)


def field(number, bits):
    """Refuse a value that would spill into a neighboring wire field."""
    if not 0 <= number < 1 << bits:
        raise ValueError(f"{number} does not fit {bits} bits")
    return number


def values(communities):
    return [value(community) for community in communities]


def peer_address(row):
    """The source address of one rbgp EVPN route row, under either key."""
    return row["peer_address"] if "peer_address" in row else row.get("peer")


if __name__ == "__main__":
    # The same vectors as the Rust formatter's round-trip test.
    for text, raw in [
        ("RT:65001:4000000000", 0x0002FDE9EE6B2800),
        ("RT:4200000000:9", 0x0202FA56EA000009),
        ("RT:192.0.2.1:100", 0x0102C00002010064),
        ("RO:65001:10", 0x0003FDE90000000A),
        ("OV_INVALID", 0x4300000000000002),
        ("0x030c000000000008", 0x030C000000000008),
        ("0x02020000fde90009", 0x02020000FDE90009),
        (842122827661412, 842122827661412),
    ]:
        assert value(text) == raw, (text, hex(value(text)), hex(raw))
    for text in ["RT:65000:4294967418", "RT:4200000000:65536", "RT:192.0.2.1:65536",
                 "RT:4294967296:1", "RO:65001:-1"]:
        try:
            value(text)
        except ValueError:
            continue
        raise AssertionError(f"{text} decoded")
    assert peer_address({"peer_address": "192.0.2.1", "peer": "x"}) == "192.0.2.1"
    assert peer_address({"peer": "192.0.2.1"}) == "192.0.2.1"
    assert peer_address({}) is None
    print("ok")
