"""Before/after retest of two implemented controls (brief section 7.2).

  C02  Parameterised queries    (SQL injection defence, Lab 10)
  C03  Context-aware escaping   (output / XSS defence, Lab 11)

The 'before' functions are deliberately unsafe. They exist ONLY in this script, run
against a temporary database of fictional names, and use harmless test inputs.
Nothing here touches a real system. The 'after' functions are the portal's own code.

Output: out/improvements_measured.csv, one row per test. These are MEASURED outcomes.
Optimiser estimates in data/*/controls.csv are separate and remain hypothetical.

Run from the project root:  python3 scripts/before_after.py
"""

from __future__ import annotations

import csv
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography.fernet import Fernet  # noqa: E402

from portal import records_app as app  # noqa: E402

NAMES = ["Ayesha Khan", "Bilal Ahmed", "Sara Malik"]


# ---------- C02: SQL injection ----------


def search_before(conn: sqlite3.Connection, term: str) -> list[str]:
    """UNSAFE on purpose: builds SQL by string formatting."""
    sql = f"SELECT full_name FROM records WHERE full_name LIKE '%{term}%'"
    return [r[0] for r in conn.execute(sql).fetchall()]


def search_after(conn: sqlite3.Connection, term: str) -> list[str]:
    """The portal's parameterised search (C02)."""
    return [r["full_name"] for r in app.search_records(conn, "staff1", term)]


# ---------- C03: output escaping ----------


def render_before(name: str) -> str:
    """UNSAFE on purpose: stored text is placed into markup unchanged."""
    return f"<td>{name}</td>"


def render_after(name: str) -> str:
    """The portal's output path (C03): every value is escaped."""
    return app.render_record_html(
        {"record_id": 1, "full_name": name, "programme": "BS", "contact": "x"}
    )


SQL_INPUTS = [
    ("normal name", "Ayesha"),
    ("unbalanced quote (malformed)", "Ayesha'"),
    ("boolean tautology (SQL-shaped)", "' OR '1'='1"),
    ("LIKE wildcard", "%"),
]
XSS_INPUTS = [
    ("plain text", "Ayesha Khan"),
    ("harmless tag", "<b>bold</b>"),
    ("script-shaped text", "<script>x</script>"),
]


def _setup_portal(tmpdir: Path) -> sqlite3.Connection:
    key = tmpdir / "k.key"
    key.write_bytes(Fernet.generate_key())
    os.environ["RECORDS_KEY_FILE"] = str(key)
    app._fernet = None
    conn = app.connect(tmpdir / "portal.db")
    app.create_user(conn, "staff1", "staff-pass-123", "staff")
    for name in NAMES:
        conn.execute(
            "INSERT INTO records (owner, full_name, programme, contact_enc) VALUES (?, ?, ?, ?)",
            ("staff1", name, "BS", app.encrypt_contact("x@example.invalid")),
        )
    conn.commit()
    return conn


def run_sql_tests(tmpdir: Path) -> list[dict]:
    portal = _setup_portal(tmpdir)
    raw = sqlite3.connect(":memory:")
    raw.execute("CREATE TABLE records (record_id INTEGER PRIMARY KEY, full_name TEXT)")
    raw.executemany("INSERT INTO records (full_name) VALUES (?)", [(n,) for n in NAMES])
    rows = []
    for label, term in SQL_INPUTS:
        try:
            before = str(sorted(search_before(raw, term)))
        except sqlite3.Error as exc:
            before = f"ERROR: {type(exc).__name__}"
        after = str(sorted(search_after(portal, term)))
        rows.append(
            {
                "control_id": "C02",
                "lab": "10",
                "test": label,
                "input": term,
                "before_result": before,
                "after_result": after,
                "verdict": "before unsafe / after safe" if before != after else "no difference",
            }
        )
    portal.close()
    return rows


def run_xss_tests() -> list[dict]:
    rows = []
    for label, text in XSS_INPUTS:
        before = render_before(text)
        after = render_after(text)
        before_active = "<b>" in before or "<script>" in before
        after_active = "<b>" in after or "<script>" in after
        rows.append(
            {
                "control_id": "C03",
                "lab": "11",
                "test": label,
                "input": text,
                "before_result": "markup active" if before_active else "text",
                "after_result": "markup active" if after_active else "text (escaped)",
                "verdict": (
                    "before unsafe / after safe"
                    if before_active and not after_active
                    else "no difference" if before_active == after_active else "check"
                ),
            }
        )
    return rows


def main() -> None:
    out = ROOT / "out" / "improvements_measured.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        rows = run_sql_tests(Path(tmp)) + run_xss_tests()
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    for r in rows:
        print(
            f"{r['control_id']} {r['test']:<32} "
            f"before={r['before_result']:<40} after={r['after_result']}"
        )
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
