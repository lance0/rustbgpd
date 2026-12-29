"""Shared fail-closed evidence rules for the soak analyzers (stdlib only).

The rules live here once: strict JSON (no duplicate members or non-JSON
constants), CSV duplicate-header detection, nonnegative measurements, and
sample time order. Analyzers keep their own exit-code policy and field
requirements.

Strict JSON reuses `unique_members` and `reject_constant` from
`flagship_daemon_log`.
"""

from __future__ import annotations

import json
import math

from flagship_daemon_log import reject_constant, unique_members

__all__ = [
    "reject_constant",
    "unique_members",
    "strict_json_loads",
    "strict_json_load",
    "duplicate_columns",
    "check_csv_columns",
    "check_nonnegative",
    "time_order_errors",
    "check_time_order",
]


def strict_json_loads(raw):
    """Parse JSON, rejecting duplicate object members and NaN/Infinity."""
    return json.loads(raw, object_pairs_hook=unique_members,
                      parse_constant=reject_constant)


def strict_json_load(stream):
    """Parse JSON from a text stream with the strict rules above."""
    return json.load(stream, object_pairs_hook=unique_members,
                     parse_constant=reject_constant)


def duplicate_columns(columns):
    """Return duplicate column names in first-seen order."""
    seen = set()
    duplicates = []
    for column in columns:
        if column in seen and column not in duplicates:
            duplicates.append(column)
        seen.add(column)
    return duplicates


def check_csv_columns(columns, name="samples.csv"):
    """Reject duplicate CSV headers; return the columns unchanged."""
    columns = list(columns or [])
    duplicates = duplicate_columns(columns)
    if duplicates:
        raise ValueError(
            f"duplicate {name} column: {', '.join(str(c) for c in duplicates)}")
    return columns


def check_nonnegative(value, label, *, line=None):
    """Require a finite nonnegative number (bool is not a number here)."""
    if (isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0):
        prefix = f"row {line}: " if line is not None else ""
        raise ValueError(f"{prefix}invalid or negative {label}: {value!r}")
    return value


def time_order_errors(values, *, label="elapsed_sec", strict=True,
                      nonnegative=True, start_line=2):
    """Every order/nonnegativity violation for a sample time series."""
    errors = []
    previous = None
    for offset, value in enumerate(values):
        line = start_line + offset
        if (isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)):
            errors.append(f"row {line}: invalid {label}: {value!r}")
            continue
        if nonnegative and value < 0:
            errors.append(f"row {line}: {label} must be nonnegative")
        if previous is not None:
            if strict and value <= previous:
                errors.append(
                    f"row {line}: {label} must strictly increase "
                    f"({previous!r} then {value!r})")
            elif not strict and value < previous:
                errors.append(
                    f"row {line}: {label} must not go backwards "
                    f"({previous!r} then {value!r})")
        previous = value
    return errors


def check_time_order(values, *, label="elapsed_sec", strict=True,
                     nonnegative=True, start_line=2):
    """Raise ValueError for the first order violation; return values."""
    values = list(values)
    errors = time_order_errors(
        values, label=label, strict=strict, nonnegative=nonnegative,
        start_line=start_line)
    if errors:
        raise ValueError(errors[0])
    return values
