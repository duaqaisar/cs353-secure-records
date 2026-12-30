"""Load and validate the CSV inputs for the CS-353 evidence engine.

Bad rows are never allowed to crash the run. Each rejected or altered row is
recorded as an Issue so the data-quality report can show exactly what was
dropped and why. Raw values are kept next to the normalised ones.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ASSET_FIELDS = ["asset_id", "owner", "confidentiality", "integrity", "availability"]
EVENT_FIELDS = ["event_id", "timestamp", "type", "source", "account", "outcome"]
CHECK_FIELDS = ["check_id", "asset_id", "outcome", "timestamp", "evidence_id"]
RISK_FIELDS = ["risk_id", "asset_id", "finding", "likelihood", "impact", "evidence"]
CONTROL_FIELDS = ["control_id", "cost", "benefits", "dependencies", "conflicts"]
# dependencies and conflicts may be empty cells; only these three must be filled.
CONTROL_REQUIRED = ["control_id", "cost", "benefits"]

CIA_LEVELS = {"H", "M", "L"}
CHECK_OUTCOMES = {"pass", "fail", "warn"}
SEVERITIES = {"low", "medium", "high", "critical"}


@dataclass
class Issue:
    file: str
    line: int
    # missing_field | bad_timestamp | invalid_value | duplicate | unreadable | timezone_assumed
    kind: str
    detail: str
    action: str  # rejected | dropped_duplicate | kept_with_warning


@dataclass
class Dataset:
    assets: list[dict] = field(default_factory=list)
    checks: list[dict] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    risks: list[dict] = field(default_factory=list)
    controls: list[dict] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)


def normalize_timestamp(text: str) -> tuple[datetime, bool]:
    """Return (UTC datetime, assumed_utc). Raises ValueError if unparseable.

    Naive timestamps (no offset) are treated as UTC and flagged, because the
    lab logs are generated in UTC; the flag lets the report say so.
    """
    dt = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    assumed = dt.tzinfo is None
    if assumed:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc), assumed


def _read_rows(path: Path, issues: list[Issue]) -> list[tuple[int, dict]]:
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                issues.append(Issue(path.name, 0, "unreadable", "file is empty", "rejected"))
                return []
            return [(reader.line_num, row) for row in reader]
    except FileNotFoundError:
        issues.append(Issue(path.name, 0, "unreadable", "file not found", "rejected"))
    except (OSError, UnicodeDecodeError) as exc:
        issues.append(Issue(path.name, 0, "unreadable", str(exc), "rejected"))
    return []


def _missing(row: dict, required: list[str]) -> list[str]:
    return [f for f in required if not (row.get(f) or "").strip()]


def load_dataset(data_dir: Path) -> Dataset:
    """Load every CSV in data_dir. Missing files produce Issues, not exceptions."""
    ds = Dataset()
    issues = ds.issues

    for name, required, target in [
        ("assets.csv", ASSET_FIELDS, ds.assets),
        ("checks.csv", CHECK_FIELDS, ds.checks),
        ("events.csv", EVENT_FIELDS, ds.events),
        ("risks.csv", RISK_FIELDS, ds.risks),
        ("controls.csv", CONTROL_REQUIRED, ds.controls),
    ]:
        seen_ids: set[str] = set()
        id_field = required[0]
        for line, row in _read_rows(data_dir / name, issues):
            row = {k: (v or "").strip() if isinstance(v, str) else v for k, v in row.items()}
            missing = _missing(row, required)
            if missing:
                issues.append(Issue(name, line, "missing_field", ",".join(missing), "rejected"))
                continue
            cleaned = _validate_row(name, line, row, ds)
            if cleaned is None:
                continue  # rejection already recorded as an Issue
            if cleaned[id_field] in seen_ids:
                # Keep the first valid occurrence; a rejected row never claims an ID.
                issues.append(
                    Issue(
                        name,
                        line,
                        "duplicate",
                        f"{id_field}={cleaned[id_field]}",
                        "dropped_duplicate",
                    )
                )
                continue
            seen_ids.add(cleaned[id_field])
            target.append(cleaned)

    ds.events = [e for e in ds.events if e is not None]
    ds.checks = [c for c in ds.checks if c is not None]
    ds.risks = [r for r in ds.risks if r is not None]
    ds.controls = [c for c in ds.controls if c is not None]
    ds.assets = [a for a in ds.assets if a is not None]
    ds.events.sort(key=lambda e: (e["timestamp_utc"], e["event_id"]))
    return ds


def _validate_row(name: str, line: int, row: dict, ds: Dataset) -> dict | None:
    """Return the normalised row, or None (after recording the Issue) if rejected."""
    issues = ds.issues
    if name in ("events.csv", "checks.csv"):
        try:
            ts, assumed = normalize_timestamp(row["timestamp"])
        except ValueError:
            issues.append(Issue(name, line, "bad_timestamp", repr(row["timestamp"]), "rejected"))
            return None
        if assumed:
            issues.append(
                Issue(
                    name, line, "timezone_assumed", "no offset; treated as UTC", "kept_with_warning"
                )
            )
        row["timestamp_raw"] = row["timestamp"]
        row["timestamp_utc"] = ts
        row["timestamp"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        row["line"] = line

    if name == "events.csv":
        if "severity" in row and row["severity"] and row["severity"].lower() not in SEVERITIES:
            issues.append(
                Issue(name, line, "invalid_value", f"severity={row['severity']!r}", "rejected")
            )
            return None
        if row.get("outcome", "").lower() not in {"success", "failure"}:
            issues.append(
                Issue(name, line, "invalid_value", f"outcome={row['outcome']!r}", "rejected")
            )
            return None
        row["outcome"] = row["outcome"].lower()

    if name == "checks.csv":
        if row["outcome"].lower() not in CHECK_OUTCOMES:
            issues.append(
                Issue(name, line, "invalid_value", f"outcome={row['outcome']!r}", "rejected")
            )
            return None
        row["outcome"] = row["outcome"].lower()

    if name == "assets.csv":
        levels = [row["confidentiality"], row["integrity"], row["availability"]]
        if any(v.upper() not in CIA_LEVELS for v in levels):
            issues.append(Issue(name, line, "invalid_value", f"CIA levels={levels}", "rejected"))
            return None

    if name == "risks.csv":
        try:
            likelihood, impact = int(row["likelihood"]), int(row["impact"])
        except ValueError:
            issues.append(
                Issue(name, line, "invalid_value", "L or I is not an integer", "rejected")
            )
            return None
        if not (1 <= likelihood <= 5 and 1 <= impact <= 5):
            issues.append(
                Issue(
                    name,
                    line,
                    "invalid_value",
                    f"L={likelihood}, I={impact} outside 1-5",
                    "rejected",
                )
            )
            return None
        row["likelihood"], row["impact"] = likelihood, impact
        row["score"] = likelihood * impact

    if name == "controls.csv":
        try:
            cost = int(row["cost"])
        except ValueError:
            cost = 0
        if cost <= 0:
            issues.append(
                Issue(
                    name,
                    line,
                    "invalid_value",
                    f"cost={row['cost']!r} must be a positive integer",
                    "rejected",
                )
            )
            return None
        row["cost"] = cost
        row["dependencies"] = _split(row.get("dependencies", ""))
        row["conflicts"] = _split(row.get("conflicts", ""))

    return row


def _split(text: str) -> list[str]:
    return [part.strip() for part in (text or "").split(";") if part.strip()]


def parse_benefits(text: str) -> dict[str, int]:
    """Parse 'R1=6;R2=9' into {'R1': 6, 'R2': 9}. Raises ValueError if malformed."""
    result: dict[str, int] = {}
    for part in _split(text):
        key, _, value = part.partition("=")
        if not key or not value:
            raise ValueError(f"bad benefit entry {part!r}")
        result[key.strip()] = int(value)
    return result
