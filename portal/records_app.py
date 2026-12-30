"""Local fictional student-records portal (terminal application, Labs 2, 3, 10, 11, 12).

Security properties implemented here:
- Passwords: salted PBKDF2-HMAC-SHA256 (random 16-byte salt, 310,000 iterations),
  compared in constant time. No plaintext is stored.
- Authorisation: the acting role is read from the database for the acting account;
  callers cannot supply their own role. Every allow and deny is written to the audit log.
- Least privilege: students may read only their own record; staff may read and update
  any record; only admins manage users.
- SQL: every query uses ? placeholders. User input is never formatted into SQL.
- Output: all stored text is HTML-escaped before it is rendered.
- At rest: the contact field is encrypted with Fernet (see portal/crypto_tools.py).
- Audit: logins and authorisation decisions are written to audit_log. export_audit_csv()
  writes the same rows in the event format the analysis engine reads.

All data is fictional. Run `python -m portal.records_app demo` to create a demo database.
"""

from __future__ import annotations

import argparse
import csv
import getpass
import hashlib
import hmac
import html
import os
import re
import secrets
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet

from portal import crypto_tools

PBKDF2_ITERATIONS = 310_000
ROLES = ("admin", "staff", "student")

# Who may perform each action (documented in README "Access control").
PERMISSIONS = {
    "read_any_record": {"admin", "staff"},
    "update_record": {"admin", "staff"},
    "search_records": {"admin", "staff"},
    "manage_users": {"admin"},
    "run_backup": {"admin"},
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'staff', 'student')),
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    record_id   INTEGER PRIMARY KEY,
    owner       TEXT NOT NULL REFERENCES users(username),
    full_name   TEXT NOT NULL,
    programme   TEXT NOT NULL,
    contact_enc BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    event_type    TEXT NOT NULL,
    account       TEXT NOT NULL,
    source        TEXT NOT NULL,
    outcome       TEXT NOT NULL,
    resource      TEXT NOT NULL DEFAULT ''
);
"""


class AccessDenied(PermissionError):
    pass


# ---------- passwords ----------


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    if scheme != "pbkdf2_sha256":
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
    )
    return hmac.compare_digest(candidate.hex(), digest_hex)


# ---------- database ----------


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def audit(
    conn, event_type: str, account: str, source: str, outcome: str, resource: str = ""
) -> None:
    conn.execute(
        "INSERT INTO audit_log (timestamp_utc, event_type, account, source, outcome, resource) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (_now(), event_type, account, source, outcome, resource),
    )
    conn.commit()


def create_user(conn, username: str, password: str, role: str) -> None:
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}")
    conn.execute(
        "INSERT INTO users (username, role, password_hash) VALUES (?, ?, ?)",
        (username, role, hash_password(password)),
    )
    conn.commit()


def _role_of(conn, username: str) -> str | None:
    row = conn.execute("SELECT role FROM users WHERE username = ?", (username,)).fetchone()
    return row["role"] if row else None


def login(conn, username: str, password: str, source: str = "local") -> str | None:
    """Return the role on success, None on failure. Both outcomes are audited."""
    row = conn.execute(
        "SELECT role, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    ok = bool(row) and verify_password(password, row["password_hash"])
    audit(conn, "login", username, source, "success" if ok else "failure")
    return row["role"] if ok else None


def _authorise(conn, actor: str, action: str, source: str = "local") -> str:
    role = _role_of(conn, actor)
    allowed = role is not None and role in PERMISSIONS[action]
    audit(conn, "authz", actor, source, "allow" if allowed else "deny", action)
    if not allowed:
        raise AccessDenied(f"{actor} may not {action}")
    return role


def get_record(conn, actor: str, record_id: int, source: str = "local") -> dict:
    """Students may read only their own record. Staff and admins may read any."""
    role = _role_of(conn, actor)
    row = conn.execute(
        "SELECT record_id, owner, full_name, programme, contact_enc "
        "FROM records WHERE record_id = ?",
        (record_id,),
    ).fetchone()
    if row is None:
        raise LookupError("no such record")
    allowed = role in ("admin", "staff") or (role == "student" and row["owner"] == actor)
    audit(conn, "authz", actor, source, "allow" if allowed else "deny", f"read_record:{record_id}")
    if not allowed:
        raise AccessDenied(f"{actor} may not read record {record_id}")
    return {
        "record_id": row["record_id"],
        "owner": row["owner"],
        "full_name": row["full_name"],
        "programme": row["programme"],
        "contact": decrypt_contact(row["contact_enc"]),
    }


def search_records(conn, actor: str, term: str) -> list[dict]:
    """Parameterised LIKE search. LIKE wildcards in the term are escaped."""
    _authorise(conn, actor, "search_records")
    term = validate_search_term(term)
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = conn.execute(
        "SELECT record_id, full_name, programme FROM records "
        "WHERE full_name LIKE ? ESCAPE '\\' ORDER BY record_id",
        (f"%{escaped}%",),
    ).fetchall()
    return [dict(r) for r in rows]


# ---------- input validation (Lab 11: validate and safely render user input) ----------

PROGRAMME_RE = re.compile(r"^[A-Za-z0-9 .,&()/\-]{1,100}$")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")


def validate_programme(text: str) -> str:
    """Letters, digits, spaces and . , & ( ) / - only; 1 to 100 characters."""
    value = text.strip()
    if not PROGRAMME_RE.fullmatch(value):
        raise ValueError(
            "programme must be 1-100 characters: letters, digits, spaces and . , & ( ) / -"
        )
    return value


def validate_search_term(text: str) -> str:
    """1 to 64 characters. Control characters are rejected."""
    value = text.strip()
    if not 1 <= len(value) <= 64:
        raise ValueError("search term must be 1-64 characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("search term contains control characters")
    return value


def validate_username(text: str) -> str:
    """3 to 32 characters: lower-case letters, digits, '.', '_' or '-'."""
    if not USERNAME_RE.fullmatch(text):
        raise ValueError("username must be 3-32 lower-case letters, digits, '.', '_' or '-'")
    return text


def validate_password(text: str) -> str:
    if len(text) < 12:
        raise ValueError("password must be at least 12 characters")
    return text


def update_programme(
    conn, actor: str, record_id: int, programme: str, source: str = "local"
) -> None:
    _authorise(conn, actor, "update_record", source)
    programme = validate_programme(programme)
    conn.execute("UPDATE records SET programme = ? WHERE record_id = ?", (programme, record_id))
    conn.commit()
    audit(conn, "record_update", actor, source, "success", f"record:{record_id}")


def create_user_as(
    conn, actor: str, username: str, password: str, role: str, source: str = "local"
) -> None:
    _authorise(conn, actor, "manage_users", source)
    validate_username(username)
    validate_password(password)
    create_user(conn, username, password, role)
    audit(conn, "user_create", actor, source, "success", username)


def backup_database(conn, actor: str, out_dir: Path, source: str = "local") -> Path:
    """Admin only. Copy the live database, encrypt it, and audit the result.

    The key comes from BACKUP_KEY_FILE and must differ from RECORDS_KEY_FILE, so one leaked
    key does not expose both the contact field and the backups.
    """
    _authorise(conn, actor, "run_backup", source)
    key_file = os.environ.get("BACKUP_KEY_FILE")
    if not key_file or not Path(key_file).is_file():
        raise RuntimeError("set BACKUP_KEY_FILE to an existing Fernet key file")
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = out_dir / f"portal-{stamp}.enc"
    with tempfile.TemporaryDirectory() as tmp:
        plain = Path(tmp) / "portal.db"
        copy = sqlite3.connect(plain)
        conn.backup(copy)  # consistent snapshot of the live database
        copy.close()
        crypto_tools.encrypt_backup(plain, target, Path(key_file))
    audit(conn, "backup", actor, source, "success", target.name)
    return target


def render_record_html(record: dict) -> str:
    """Escape every stored value. Harmless markup in a name must display as text."""
    fields = ("record_id", "full_name", "programme", "contact")
    rows = "".join(
        f"<tr><th>{html.escape(f)}</th><td>{html.escape(str(record[f]))}</td></tr>" for f in fields
    )
    return f"<table>{rows}</table>"


def export_audit_csv(conn, path: Path) -> int:
    """Write audit rows as events.csv for the analysis engine. Returns the row count."""
    rows = conn.execute(
        "SELECT id, timestamp_utc, event_type, source, account, outcome, resource "
        "FROM audit_log ORDER BY id"
    ).fetchall()
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "event_id",
                "timestamp",
                "type",
                "source",
                "account",
                "outcome",
                "resource",
                "severity",
            ]
        )
        for r in rows:
            # The engine's event schema accepts only success|failure. Authorisation
            # decisions map allow->success and deny->failure; the event type keeps the meaning.
            outcome = {"allow": "success", "deny": "failure"}.get(r["outcome"], r["outcome"])
            writer.writerow(
                [
                    f"A{r['id']:06d}",
                    r["timestamp_utc"],
                    r["event_type"],
                    r["source"],
                    r["account"],
                    outcome,
                    r["resource"],
                    "",
                ]
            )
    return len(rows)


# ---------- contact encryption (at rest) ----------

_fernet: Fernet | None = None


def _key() -> Fernet:
    global _fernet
    if _fernet is None:
        key_file = os.environ.get("RECORDS_KEY_FILE")
        if not key_file or not Path(key_file).is_file():
            raise RuntimeError("set RECORDS_KEY_FILE to an existing Fernet key file (see README)")
        _fernet = Fernet(Path(key_file).read_bytes().strip())
    return _fernet


def encrypt_contact(text: str) -> bytes:
    return _key().encrypt(text.encode("utf-8"))


def decrypt_contact(token: bytes) -> str:
    return _key().decrypt(token).decode("utf-8")


# ---------- demo data and CLI ----------

DEMO_RECORDS = [
    ("Ayesha Khan", "BS Computer Science", "student.ayesha"),
    ("Bilal Ahmed", "BS Software Engineering", "student.bilal"),
    ("Sara Malik", "BS Cyber Security", "student.sara"),
]


def init_demo(db_path: Path, key_file: Path) -> dict:
    """Create fictional users and records. Passwords are random and printed once, never stored."""
    if not key_file.exists():
        key_file.write_bytes(Fernet.generate_key())
    os.environ["RECORDS_KEY_FILE"] = str(key_file)
    conn = connect(db_path)
    passwords = {}
    for name, role in [("admin.demo", "admin"), ("staff.demo", "staff")] + [
        (n[2], "student") for n in DEMO_RECORDS
    ]:
        pw = secrets.token_urlsafe(12)
        passwords[name] = pw
        create_user(conn, name, pw, role)
    for full_name, programme, owner in DEMO_RECORDS:
        conn.execute(
            "INSERT INTO records (owner, full_name, programme, contact_enc) VALUES (?, ?, ?, ?)",
            (owner, full_name, programme, encrypt_contact(f"{owner}@example.invalid")),
        )
    conn.commit()
    conn.close()
    return passwords


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fictional records portal")
    parser.add_argument("command", choices=["demo", "run", "export-audit"])
    parser.add_argument("--db", type=Path, default=Path("portal_demo.db"))
    parser.add_argument("--key-file", type=Path, default=Path("portal_demo.key"))
    parser.add_argument("--out", type=Path, default=Path("audit_events.csv"))
    args = parser.parse_args(argv)

    if args.command == "demo":
        if args.db.exists():
            print(
                f"{args.db} already exists; delete it first to re-create the demo", file=sys.stderr
            )
            return 1
        creds = init_demo(args.db, args.key_file)
        print("Demo accounts (fictional, shown once):")
        for user, pw in creds.items():
            print(f"  {user}: {pw}")
        print(f"Set RECORDS_KEY_FILE={args.key_file} before running 'run'.")
        return 0

    os.environ.setdefault("RECORDS_KEY_FILE", str(args.key_file))
    conn = connect(args.db)
    if args.command == "export-audit":
        count = export_audit_csv(conn, args.out)
        print(f"exported {count} audit rows to {args.out}")
        return 0

    username = input("username: ").strip()
    role = login(conn, username, getpass.getpass("password: "))
    if role is None:
        print("login failed")
        return 1
    print(f"logged in as {username} ({role})")
    print("commands: view <id> | search <text> | programme <id> <text> | backup <dir> | quit")
    while True:
        line = input("> ").strip()
        if line in ("quit", "exit", ""):
            break
        parts = line.split(maxsplit=2)
        try:
            if parts[0] == "view":
                print(render_record_html(get_record(conn, username, int(parts[1]))))
            elif parts[0] == "search":
                for row in search_records(conn, username, parts[1]):
                    print(row)
            elif parts[0] == "programme":
                update_programme(conn, username, int(parts[1]), parts[2])
                print("updated")
            elif parts[0] == "backup":
                print(f"wrote {backup_database(conn, username, Path(parts[1]))}")
            else:
                print("unknown command")
        except (AccessDenied, LookupError, ValueError, IndexError) as exc:
            print(f"error: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
