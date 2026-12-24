#!/usr/bin/env python3
"""Verify measured symbols moved by a non-aligned link offset.

Reads `nm -n -C --defined-only` output. Each --symbol is a substring that
identifies a measured function; prefix a pattern with `=` to require the exact
full symbol name. Every pattern must match the same set of symbols in both
tables, and every matching symbol instance must move by a non-zero delta that
is not a multiple of the alignment modulus.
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
    if pattern.startswith("="):
        exact = pattern[1:]
        return [exact] if exact in symbols else []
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
        missing_base = sorted(set(rel_names) - set(base_names))
        missing_relinked = sorted(set(base_names) - set(rel_names))
        if missing_base:
            failures.append(
                "function missing in base symbol table: " + ", ".join(missing_base)
            )
        if missing_relinked:
            failures.append(
                "function missing in relinked symbol table: "
                + ", ".join(missing_relinked)
            )
        if missing_base or missing_relinked:
            continue
        for name in base_names:
            base_addrs = base[name]
            rel_addrs = relinked[name]
            if len(base_addrs) != len(rel_addrs):
                failures.append(
                    f"{name}: symbol count changed ({len(base_addrs)} -> {len(rel_addrs)})"
                )
                continue
            for base_addr, rel_addr in zip(base_addrs, rel_addrs):
                delta = rel_addr - base_addr
                details.append((name, base_addr, rel_addr, delta, delta % modulus))
                if delta == 0 or delta % modulus == 0:
                    failures.append(
                        f"{name}: did not move by a non-multiple of {modulus}: "
                        f"{base_addr:#x} -> {rel_addr:#x} (delta={delta:+d})"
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
    parser.add_argument(
        "--symbol",
        action="append",
        required=True,
        help="substring matching a required measured function; =NAME requires exact NAME",
    )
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
