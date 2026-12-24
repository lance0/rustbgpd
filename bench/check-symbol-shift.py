#!/usr/bin/env python3
"""Verify measured symbols moved by a non-aligned link offset.

Reads `nm -n -C --defined-only` output. Each --symbol is a substring that
identifies a measured function; every pattern must match at least one symbol
present in both tables and at least one such symbol must have a non-zero
address delta that is not a multiple of the alignment modulus.
"""

import argparse
import re
import sys

ALIGNMENT_MODULUS = 64


def parse_symbols(path):
    symbols = {}
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            match = re.match(r"^\s*([0-9a-fA-F]+)\s+\S\s+(.+\S)\s*$", line)
            if not match:
                continue
            address = int(match.group(1), 16)
            name = match.group(2)
            symbols.setdefault(name, []).append(address)
    for addresses in symbols.values():
        addresses.sort()
    return symbols


def matching_names(symbols, pattern):
    return sorted(name for name in symbols if pattern in name)


def compare_shift(base, relinked, patterns, modulus):
    failures = []
    details = []
    for pattern in patterns:
        base_names = matching_names(base, pattern)
        rel_names = matching_names(relinked, pattern)
        if not base_names:
            failures.append(f"function missing in base symbol table: {pattern}")
            continue
        if not rel_names:
            failures.append(f"function missing in relinked symbol table: {pattern}")
            continue
        common = sorted(set(base_names) & set(rel_names))
        if not common:
            failures.append(f"function missing from one table: {pattern}")
            continue
        moved = False
        saw_any = False
        for name in common:
            base_addrs = base[name]
            rel_addrs = relinked[name]
            if len(base_addrs) != len(rel_addrs):
                failures.append(
                    f"{name}: symbol count changed ({len(base_addrs)} -> {len(rel_addrs)})"
                )
                continue
            for base_addr, rel_addr in zip(base_addrs, rel_addrs):
                saw_any = True
                delta = rel_addr - base_addr
                details.append((name, base_addr, rel_addr, delta, delta % modulus))
                if delta != 0 and delta % modulus != 0:
                    moved = True
        if not saw_any:
            failures.append(f"no comparable symbol for: {pattern}")
        elif not moved:
            failures.append(
                f"function did not move by a non-multiple of {modulus}: {pattern}"
            )
    return failures, details


def expect_aligned(symbols, patterns, modulus):
    failures = []
    details = []
    for pattern in patterns:
        names = matching_names(symbols, pattern)
        if not names:
            failures.append(f"function missing in symbol table: {pattern}")
            continue
        for name in names:
            for address in symbols[name]:
                details.append((name, address, address % modulus))
                if address % modulus != 0:
                    failures.append(
                        f"{name} at {address:#x} is not {modulus}-byte aligned "
                        f"(remainder {address % modulus})"
                    )
    return failures, details


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--symbol", action="append", required=True,
                        help="substring matching a required measured function")
    parser.add_argument("--modulus", type=int, default=ALIGNMENT_MODULUS,
                        help="function alignment modulus (default: 64)")
    parser.add_argument("--expect-aligned", action="store_true",
                        help="verify the single symbol table is aligned modulo --modulus")
    parser.add_argument("tables", nargs="+")
    args = parser.parse_args()

    if args.modulus <= 1:
        parser.error("--modulus must be greater than 1")
    if args.expect_aligned:
        if len(args.tables) != 1:
            parser.error("--expect-aligned requires exactly one symbol table")
        symbols = parse_symbols(args.tables[0])
        failures, details = expect_aligned(symbols, args.symbol, args.modulus)
        for name, address, remainder in details:
            print(f"{address:#x} {name} (mod {args.modulus}={remainder})")
    else:
        if len(args.tables) != 2:
            parser.error("shift check requires base and relinked symbol tables")
        base = parse_symbols(args.tables[0])
        relinked = parse_symbols(args.tables[1])
        failures, details = compare_shift(base, relinked, args.symbol, args.modulus)
        for name, base_addr, rel_addr, delta, remainder in details:
            print(
                f"{name}: {base_addr:#x} -> {rel_addr:#x} "
                f"delta={delta:+d} (mod {args.modulus}={remainder})"
            )

    if failures:
        for failure in failures:
            print(f"error: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
