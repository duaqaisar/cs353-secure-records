"""Generate the synthetic datasets used by the engine tests and the demo.

All data is fictional. Output is deterministic (fixed seed), so the same run
always produces the same files:
  data/normal/   - ordinary behaviour plus deliberately malformed and duplicate rows.
                   Expected result: zero alerts.
  data/altered/  - the same base traffic with labelled injected attacks, and an
                   evidence file changed after the baseline manifest was made.
                   Expected result: three alerts and one evidence mismatch.

This script only creates data/ when it does not exist yet. It never deletes or
overwrites existing files, because data/ can hold real lab evidence and a signed
manifest. When it creates the evidence files they are PLACEHOLDER text: replace
them with your group's real captures and command output, and do not regenerate
over them.
"""

from __future__ import annotations

import csv
import random
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine.manifest import build_manifest  # noqa: E402

SEED = 353
BASE_DAY = datetime(2026, 12, 30, 8, 0, 0, tzinfo=timezone.utc)
EVENT_HEADER = [
    "event_id",
    "timestamp",
    "type",
    "source",
    "account",
    "outcome",
    "resource",
    "severity",
]

ASSETS = [
    ["A1", "registrar", "H", "H", "M"],  # student_records_db
    ["A2", "it_services", "M", "H", "H"],  # records_web_portal
    ["A3", "it_services", "H", "H", "M"],  # backup_and_evidence_store
]

CHECKS = [  # check_id, asset, outcome, timestamp, evidence_id
    ["CHK-01", "A1", "pass", "2026-12-30T08:30:00Z", "EV-01"],  # Lab 2 permission allow/deny
    ["CHK-02", "A1", "pass", "2026-12-30T08:35:00Z", "EV-02"],  # Lab 3 salted hash
    ["CHK-03", "A3", "pass", "2026-12-30T08:40:00Z", "EV-03"],  # Lab 3 file hash baseline
    ["CHK-04", "A3", "pass", "2026-12-30T08:50:00Z", "EV-04"],  # Lab 4 backup round trip
    ["CHK-05", "A1", "pass", "2026-12-30T09:00:00Z", "EV-05"],  # Lab 5 signature + tamper
    ["CHK-06", "A2", "fail", "2026-12-30T09:10:00Z", "EV-06"],  # Lab 6 port 8000 on 0.0.0.0
    ["CHK-07", "A2", "pass", "2026-12-30T09:20:00Z", "EV-07"],  # Lab 8 UFW policy test
    ["CHK-08", "A2", "warn", "2026-12-30T14:30:00+05:00", "EV-08"],  # Lab 7 capture (offset input)
    ["CHK-09", "A2", "fail", "2026-12-30T09:40:00Z", "EV-09"],  # Lab 10 SQL-like input
    ["CHK-10", "A2", "fail", "2026-12-30T09:50:00Z", "EV-10"],  # Lab 11 unescaped markup
    ["CHK-11", "A2", "pass", "2026-12-30T10:20:00Z", "EV-11"],  # retest after fixes
    ["CHK-12", "A1", "warn", "2026-12-30T10:30:00", "EV-12"],  # Lab 12 retention (naive time)
]

RISKS = [  # risk_id, asset, finding, L, I, evidence
    ["R1", "A2", "Port 8000 listens on all interfaces", "4", "4", "EV-06"],
    ["R2", "A2", "SQL-like input bypasses search filter", "3", "5", "EV-09"],
    ["R3", "A2", "Unescaped HTML output (stored XSS risk)", "3", "4", "EV-10"],
    ["R4", "A1", "No defined log retention; evidence may be lost", "2", "3", "EV-12"],
    [
        "R5",
        "A2",
        "Password guessing against staff accounts",
        "3",
        "4",
        "SIMULATED: 40 attempts/min from one host (lab simulation)",
    ],
    [
        "R6",
        "A3",
        "Evidence changed without detection",
        "2",
        "3",
        "SIMULATED: altered file with stale manifest (see EV-06 test)",
    ],
]

CONTROLS = [  # control_id, cost, benefits, dependencies, conflicts
    ["C01", "1", "R1=14", "", ""],  # bind to 127.0.0.1 + UFW deny 8000
    ["C02", "2", "R2=15", "", ""],  # parameterised queries
    ["C03", "2", "R3=12", "", ""],  # context-aware output escaping
    ["C04", "2", "R5=8", "", "C05"],  # lock account after 5 failures
    ["C05", "1", "R5=6", "", "C04"],  # per-IP rate limiting
    ["C06", "1", "R4=4", "", ""],  # 90-day retention policy
    ["C07", "3", "R4=5;R5=3", "C06", ""],  # central log forwarding (needs C06)
    ["C08", "2", "R6=6", "", ""],  # Ed25519-signed manifest
    ["C09", "3", "R1=3;R3=5", "", ""],  # TLS on portal (overlaps C01, C03)
]

BASE_ACCOUNTS = [
    "alice.admin",
    "bob.staff",
    "erin.staff",
    "dave.student",
    "frank.student",
    "carol.admin",
]
ALLOWED_SERVICES = ["sshd", "nginx", "ufw", "rsyslog", "cron", "records-app"]


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def base_events(rng: random.Random) -> list[dict]:
    """Ordinary traffic.

    No attack patterns: no burst, no unknown service, no non-admin protected change.
    """
    rows = []
    for _ in range(60):  # successful logins
        rows.append(
            {
                "time": BASE_DAY + timedelta(seconds=rng.randrange(86400)),
                "type": "login",
                "source": "10.0.0." + str(rng.randint(10, 50)),
                "account": rng.choice(BASE_ACCOUNTS),
                "outcome": "success",
                "resource": "",
                "severity": "",
            }
        )
    # Two genuine typos, spaced far apart, so no 5-in-10-minute burst forms.
    for minute, acct in [
        (9 * 60, "dave.student"),
        (9 * 60 + 25, "dave.student"),
        (11 * 60 + 5, "bob.staff"),
    ]:
        rows.append(
            {
                "time": BASE_DAY + timedelta(minutes=minute - 8 * 60),
                "type": "login",
                "source": "10.0.0.31",
                "account": acct,
                "outcome": "failure",
                "resource": "",
                "severity": "",
            }
        )
    for _ in range(8):  # service starts, all allowlisted
        rows.append(
            {
                "time": BASE_DAY + timedelta(seconds=rng.randrange(86400)),
                "type": "service_start",
                "source": "web01",
                "account": "system",
                "outcome": "success",
                "resource": rng.choice(ALLOWED_SERVICES),
                "severity": "",
            }
        )
    file_changes = [  # admins may change protected records; staff may change web assets
        ("alice.admin", "/srv/records/backup.enc"),
        ("carol.admin", "/srv/records/students.db"),
        ("alice.admin", "/srv/records/evidence_manifest.csv"),
        ("bob.staff", "/var/www/portal/static/app.css"),
        ("erin.staff", "/var/www/portal/templates/index.html"),
    ]
    for acct, path in file_changes:
        rows.append(
            {
                "time": BASE_DAY + timedelta(seconds=rng.randrange(86400)),
                "type": "file_change",
                "source": "web01",
                "account": acct,
                "outcome": "success",
                "resource": path,
                "severity": "",
            }
        )
    while len(rows) < 104:  # ordinary HTTP requests to pad the stream
        rows.append(
            {
                "time": BASE_DAY + timedelta(seconds=rng.randrange(86400)),
                "type": "http_request",
                "source": "10.0.0." + str(rng.randint(10, 50)),
                "account": rng.choice(BASE_ACCOUNTS),
                "outcome": "success",
                "resource": "/portal",
                "severity": "",
            }
        )
    return rows


def attack_events() -> list[dict]:
    """Injected attacks for the altered dataset. Each is labelled for ground truth."""
    start = BASE_DAY + timedelta(hours=6)  # 14:00 UTC
    rows = []
    for i in range(7):  # password spraying against an admin account, 40 s apart
        rows.append(
            {
                "time": start + timedelta(seconds=40 * i),
                "type": "login",
                "source": "10.0.0.66",
                "account": "carol.admin",
                "outcome": "failure",
                "resource": "",
                "severity": "",
                "label": "attack",
            }
        )
    rows.append(
        {
            "time": start + timedelta(minutes=5),
            "type": "service_start",
            "source": "web01",
            "account": "system",
            "outcome": "success",
            "resource": "telnetd",
            "severity": "",
            "label": "attack",
        }
    )
    rows.append(
        {
            "time": start + timedelta(minutes=10),
            "type": "file_change",
            "source": "web01",
            "account": "guest",
            "outcome": "success",
            "resource": "/srv/records/students.db",
            "severity": "",
            "label": "attack",
        }
    )
    # Benign look-alike: 3 failures in 30 minutes must NOT alert (threshold is 5 in 10).
    for i in range(3):
        rows.append(
            {
                "time": start + timedelta(minutes=20 * i),
                "type": "login",
                "source": "10.0.0.31",
                "account": "frank.student",
                "outcome": "failure",
                "resource": "",
                "severity": "",
            }
        )
    return rows


def write_events(path: Path, rows: list[dict], ids_for_truth: list[str] | None = None) -> list[str]:
    """Sort rows by time, assign E0001.., and write events.csv with malformed rows appended."""
    rows = sorted(rows, key=lambda r: r["time"])
    truth: list[str] = []
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(EVENT_HEADER)
        first_row = None
        for n, r in enumerate(rows, start=1):
            event_id = f"E{n:04d}"
            ts = _ts(r["time"])
            if n == 5:
                ts = ts.replace("Z", "")  # naive timestamp: flagged, treated as UTC
            if n == 9:
                # Same instant written in UTC+05:00 local time.
                # The engine must normalise it back to UTC.
                ts = (r["time"] + timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%S+05:00")
            if r.get("label") == "attack":
                truth.append(event_id)
            row = [
                event_id,
                ts,
                r["type"],
                r["source"],
                r["account"],
                r["outcome"],
                r["resource"],
                r["severity"],
            ]
            writer.writerow(row)
            first_row = first_row or row
        # Deliberately malformed and duplicate rows (must be reported, not crash the run).
        writer.writerow(
            ["E9001", "", "login", "10.0.0.5", "ghost.user", "failure", "", ""]
        )  # missing timestamp
        writer.writerow(
            ["E9002", "2026-13-45T10:00:00Z", "login", "10.0.0.5", "ghost.user", "failure", "", ""]
        )  # bad date
        writer.writerow(
            ["E9003", "2026-12-30T10:00:00Z", "login", "10.0.0.5", "ghost.user", "maybe", "", ""]
        )  # bad outcome
        writer.writerow(
            [
                "E9004",
                "2026-12-30T10:00:00Z",
                "service_start",
                "web01",
                "system",
                "success",
                "cron",
                "extreme",
            ]
        )  # bad severity
        writer.writerow(first_row[:4] + ["duplicate.test"] + first_row[5:])  # duplicate E0001 ID
        writer.writerow(
            ["E0001", "2026-12-30T10:00:00Z", "login", "10.0.0.5", "dup.test", "success", "", ""]
        )
    return truth


def write_csv(path: Path, header: list[str], rows: list[list]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)


def write_evidence(evidence_dir: Path, overrides: dict[str, str] | None = None) -> None:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    overrides = overrides or {}
    for check in CHECKS:
        ev = check[4]
        text = overrides.get(
            ev,
            (
                f"PLACEHOLDER EVIDENCE {ev} (synthetic).\n"
                f"Linked check: {check[0]} on asset {check[1]}, outcome {check[2]}.\n"
                "Replace this file with the real command output, screenshot or capture "
                "from your lab VM.\n"
            ),
        )
        (evidence_dir / f"{ev}.txt").write_text(text, encoding="utf-8")


def write_normal(out: Path, rng: random.Random) -> None:
    out.mkdir(parents=True, exist_ok=True)
    write_csv(
        out / "assets.csv",
        ["asset_id", "owner", "confidentiality", "integrity", "availability"],
        ASSETS,
    )
    write_csv(
        out / "checks.csv", ["check_id", "asset_id", "outcome", "timestamp", "evidence_id"], CHECKS
    )
    write_csv(
        out / "risks.csv",
        ["risk_id", "asset_id", "finding", "likelihood", "impact", "evidence"],
        RISKS,
    )
    write_csv(
        out / "controls.csv",
        ["control_id", "cost", "benefits", "dependencies", "conflicts"],
        CONTROLS,
    )
    truth = write_events(out / "events.csv", base_events(rng))
    write_csv(out / "ground_truth.csv", ["event_id", "label", "note"], [])
    write_evidence(out / "evidence")
    build_manifest(
        out / "evidence", sorted((out / "evidence").glob("*.txt")), out / "evidence_manifest.csv"
    )
    assert not truth


def write_altered(out: Path, rng: random.Random) -> None:
    out.mkdir(parents=True, exist_ok=True)
    write_csv(
        out / "assets.csv",
        ["asset_id", "owner", "confidentiality", "integrity", "availability"],
        ASSETS,
    )
    write_csv(
        out / "checks.csv", ["check_id", "asset_id", "outcome", "timestamp", "evidence_id"], CHECKS
    )
    write_csv(
        out / "risks.csv",
        ["risk_id", "asset_id", "finding", "likelihood", "impact", "evidence"],
        RISKS,
    )
    write_csv(
        out / "controls.csv",
        ["control_id", "cost", "benefits", "dependencies", "conflicts"],
        CONTROLS,
    )
    attacks = attack_events()
    # Build base first so the random stream matches the normal dataset, then add attacks.
    truth_rows = attacks
    truth = write_events(out / "events.csv", base_events(rng) + truth_rows)
    write_csv(
        out / "ground_truth.csv",
        ["event_id", "label", "note"],
        [[eid, "attack", "injected attack event"] for eid in truth],
    )
    # Tamper: copy the baseline evidence, then change EV-06 after the baseline manifest was made.
    shutil.copytree(out.parent / "normal" / "evidence", out / "evidence")
    with (out / "evidence" / "EV-06.txt").open("a", encoding="utf-8") as handle:
        handle.write("altered for detection test\n")
    shutil.copy(ROOT / "data" / "normal" / "evidence_manifest.csv", out / "evidence_manifest.csv")


def main() -> None:
    data = ROOT / "data"
    if data.exists() and any(data.iterdir()):
        sys.exit(
            "data/ already exists. This script refuses to overwrite it, because it may hold "
            "real lab evidence and a signed manifest. To regenerate the synthetic data from "
            "scratch, move or delete data/ yourself, then run this script again."
        )
    write_normal(data / "normal", random.Random(SEED))
    write_altered(data / "altered", random.Random(SEED))
    print("wrote", data / "normal", "and", data / "altered")


if __name__ == "__main__":
    main()
