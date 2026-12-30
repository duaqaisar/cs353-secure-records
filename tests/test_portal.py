"""Tests for the records portal and crypto helpers. Run:  python -m unittest -v"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from engine import ingest
from portal import crypto_tools, records_app as app


class PortalTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.key_file = d / "test.key"
        self.key_file.write_bytes(Fernet.generate_key())
        os.environ["RECORDS_KEY_FILE"] = str(self.key_file)
        app._fernet = None  # force reload of the key for this test
        self.conn = app.connect(d / "portal.db")
        self.addCleanup(self.conn.close)
        app.create_user(self.conn, "admin1", "admin-pass-123", "admin")
        app.create_user(self.conn, "staff1", "staff-pass-123", "staff")
        app.create_user(self.conn, "student1", "student-pass-123", "student")
        app.create_user(self.conn, "student2", "student-pass-456", "student")
        self.conn.execute(
            "INSERT INTO records (owner, full_name, programme, contact_enc) VALUES (?, ?, ?, ?)",
            (
                "student1",
                "Ayesha Khan",
                "BS CS",
                app.encrypt_contact("secret-contact-1@example.invalid"),
            ),
        )
        self.conn.execute(
            "INSERT INTO records (owner, full_name, programme, contact_enc) VALUES (?, ?, ?, ?)",
            (
                "student2",
                "Bilal Ahmed",
                "BS SE",
                app.encrypt_contact("secret-contact-2@example.invalid"),
            ),
        )
        self.conn.commit()

    def tearDown(self):
        app._fernet = None


class PasswordTests(unittest.TestCase):
    def test_hash_is_salted_and_verifies(self):
        a = app.hash_password("pw-one")
        b = app.hash_password("pw-one")
        self.assertNotEqual(a, b)  # different random salts
        self.assertTrue(app.verify_password("pw-one", a))
        self.assertFalse(app.verify_password("pw-two", a))

    def test_no_plaintext_stored(self):
        self.assertNotIn("pw-one", app.hash_password("pw-one"))

    def test_malformed_stored_hash_rejected(self):
        self.assertFalse(app.verify_password("x", "not-a-hash"))


class AuthenticationTests(PortalTestCase):
    def test_good_login_returns_role(self):
        self.assertEqual(app.login(self.conn, "staff1", "staff-pass-123"), "staff")

    def test_bad_login_returns_none_and_is_audited(self):
        self.assertIsNone(app.login(self.conn, "staff1", "wrong"))
        row = self.conn.execute(
            "SELECT outcome FROM audit_log WHERE event_type='login' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(row["outcome"], "failure")


class AuthorisationTests(PortalTestCase):
    def test_student_reads_own_record_only(self):
        rec = app.get_record(self.conn, "student1", 1)
        self.assertEqual(rec["full_name"], "Ayesha Khan")
        with self.assertRaises(app.AccessDenied):
            app.get_record(self.conn, "student1", 2)

    def test_denied_read_is_audited(self):
        with self.assertRaises(app.AccessDenied):
            app.get_record(self.conn, "student1", 2)
        row = self.conn.execute(
            "SELECT outcome, resource FROM audit_log "
            "WHERE event_type='authz' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual((row["outcome"], row["resource"]), ("deny", "read_record:2"))

    def test_staff_reads_any_record_but_student_cannot_update(self):
        self.assertEqual(app.get_record(self.conn, "staff1", 2)["programme"], "BS SE")
        with self.assertRaises(app.AccessDenied):
            app.update_programme(self.conn, "student1", 1, "Hacked")

    def test_staff_cannot_manage_users(self):
        with self.assertRaises(app.AccessDenied):
            app.create_user_as(self.conn, "staff1", "newuser", "pw-long-enough", "student")

    def test_admin_can_manage_users(self):
        app.create_user_as(self.conn, "admin1", "newuser", "pw-long-enough", "student")
        self.assertEqual(app._role_of(self.conn, "newuser"), "student")

    def test_unknown_actor_is_denied(self):
        with self.assertRaises(app.AccessDenied):
            app.search_records(self.conn, "nobody", "Ayesha")


class InjectionAndOutputTests(PortalTestCase):
    def test_sql_like_input_does_not_bypass_logic(self):
        payload = "' OR '1'='1' --"
        self.assertEqual(app.search_records(self.conn, "staff1", payload), [])
        count = self.conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        self.assertEqual(count, 2)

    def test_wildcards_are_literal(self):
        self.assertEqual(app.search_records(self.conn, "staff1", "%"), [])
        self.assertEqual(app.search_records(self.conn, "staff1", "_"), [])
        self.assertEqual(len(app.search_records(self.conn, "staff1", "Ayesha")), 1)

    def test_markup_is_escaped_on_output(self):
        self.conn.execute(
            "UPDATE records SET full_name = ? WHERE record_id = 1",
            ("<b>bold</b><script>x</script>",),
        )
        self.conn.commit()
        rendered = app.render_record_html(app.get_record(self.conn, "student1", 1))
        self.assertIn("&lt;script&gt;", rendered)
        self.assertNotIn("<script>", rendered)
        self.assertNotIn("<b>bold</b>", rendered)


class AtRestTests(PortalTestCase):
    def test_contact_is_encrypted_in_database(self):
        raw = self.conn.execute("SELECT contact_enc FROM records WHERE record_id = 1").fetchone()[0]
        self.assertNotIn(b"secret-contact-1", bytes(raw))
        self.assertEqual(
            app.get_record(self.conn, "student1", 1)["contact"], "secret-contact-1@example.invalid"
        )


class AuditExportTests(PortalTestCase):
    def test_export_is_readable_by_engine_ingest(self):
        app.login(self.conn, "student1", "wrong")  # failure
        app.login(self.conn, "student1", "student-pass-123")  # success
        with self.assertRaises(app.AccessDenied):
            app.get_record(self.conn, "student1", 2)  # deny -> failure
        out = Path(self.tmp.name) / "audit.csv"
        n = app.export_audit_csv(self.conn, out)
        self.assertGreaterEqual(n, 3)
        d = Path(self.tmp.name) / "events_dir"
        d.mkdir()
        (d / "events.csv").write_bytes(out.read_bytes())
        for name in ["assets.csv", "checks.csv", "risks.csv", "controls.csv"]:
            (d / name).write_text("", encoding="utf-8")
        ds = ingest.load_dataset(d)
        rejected = [i for i in ds.issues if i.file == "events.csv" and i.action == "rejected"]
        self.assertEqual(rejected, [], f"engine rejected portal audit rows: {rejected}")
        self.assertEqual(len(ds.events), n)


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)

    def test_backup_round_trip_matches_original(self):
        src = self.d / "records.db"
        src.write_bytes(b"fictional records \x00\x01 data")
        key = self.d / "backup.key"
        crypto_tools.generate_fernet_key(key)
        crypto_tools.encrypt_backup(src, self.d / "records.enc", key)
        self.assertNotIn(b"fictional records", (self.d / "records.enc").read_bytes())
        crypto_tools.restore_backup(self.d / "records.enc", self.d / "restored.db", key)
        self.assertEqual((self.d / "restored.db").read_bytes(), src.read_bytes())

    def test_tampered_backup_is_rejected(self):
        src = self.d / "a.txt"
        src.write_bytes(b"data")
        key = self.d / "k"
        crypto_tools.generate_fernet_key(key)
        crypto_tools.encrypt_backup(src, self.d / "a.enc", key)
        blob = bytearray((self.d / "a.enc").read_bytes())
        blob[-5] ^= 0x01
        (self.d / "a.enc").write_bytes(bytes(blob))
        with self.assertRaises(InvalidToken):
            crypto_tools.restore_backup(self.d / "a.enc", self.d / "out", key)

    def test_signature_verifies_and_rejects_changed_manifest(self):
        priv, pub = self.d / "sign.pem", self.d / "sign.pub"
        crypto_tools.generate_signing_keypair(priv, pub)
        manifest = self.d / "manifest.csv"
        manifest.write_text("path,sha256\nEV-01.txt,abc\n", encoding="utf-8")
        sig = self.d / "manifest.sig"
        crypto_tools.sign_file(priv, manifest, sig)
        self.assertTrue(crypto_tools.verify_signature(pub, manifest, sig))
        manifest.write_text("path,sha256\nEV-01.txt,abd\n", encoding="utf-8")
        self.assertFalse(crypto_tools.verify_signature(pub, manifest, sig))

    def test_key_files_are_never_overwritten(self):
        key = self.d / "k"
        crypto_tools.generate_fernet_key(key)
        with self.assertRaises(FileExistsError):
            crypto_tools.generate_fernet_key(key)


class InputValidationTests(PortalTestCase):
    def test_script_in_programme_rejected_and_record_unchanged(self):
        with self.assertRaises(ValueError):
            app.update_programme(self.conn, "staff1", 1, "<script>x</script>")
        self.assertEqual(app.get_record(self.conn, "staff1", 1)["programme"], "BS CS")

    def test_authorisation_checked_before_validation(self):
        # A student's bad input is an access denial, not a validation message, and is audited.
        with self.assertRaises(app.AccessDenied):
            app.update_programme(self.conn, "student1", 1, "<script>x</script>")

    def test_search_term_rules(self):
        with self.assertRaises(ValueError):
            app.search_records(self.conn, "staff1", "")
        with self.assertRaises(ValueError):
            app.search_records(self.conn, "staff1", "a\x00b")
        with self.assertRaises(ValueError):
            app.search_records(self.conn, "staff1", "x" * 65)

    def test_programme_rules(self):
        self.assertEqual(app.validate_programme("  BS Cyber Security  "), "BS Cyber Security")
        for bad in ["", "x" * 101, "<b>bold</b>", "BS; DROP TABLE records", "line\nbreak"]:
            with self.assertRaises(ValueError, msg=bad):
                app.validate_programme(bad)

    def test_username_and_password_rules(self):
        with self.assertRaises(ValueError):
            app.create_user_as(self.conn, "admin1", "Bad User!", "long-enough-pw-1", "student")
        with self.assertRaises(ValueError):
            app.create_user_as(self.conn, "admin1", "good.user", "short", "student")


class BackupTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.backup_key = self.key_file.parent / "backup.key"
        self.backup_key.write_bytes(Fernet.generate_key())
        os.environ["BACKUP_KEY_FILE"] = str(self.backup_key)
        self.addCleanup(os.environ.pop, "BACKUP_KEY_FILE", None)

    def test_admin_backup_encrypts_restores_and_is_audited(self):
        out = app.backup_database(self.conn, "admin1", self.key_file.parent / "bk")
        self.assertTrue(out.name.endswith(".enc"))
        self.assertNotIn(b"Ayesha Khan", out.read_bytes())
        plain = self.key_file.parent / "restored.db"
        crypto_tools.restore_backup(out, plain, self.backup_key)
        restored = sqlite3.connect(plain)
        count = restored.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        restored.close()
        self.assertEqual(count, 2)
        row = self.conn.execute(
            "SELECT outcome FROM audit_log WHERE event_type='backup' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(row["outcome"], "success")

    def test_staff_backup_denied_and_audited(self):
        with self.assertRaises(app.AccessDenied):
            app.backup_database(self.conn, "staff1", self.key_file.parent / "bk")
        row = self.conn.execute(
            "SELECT outcome, resource FROM audit_log WHERE event_type='authz' "
            "ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual((row["outcome"], row["resource"]), ("deny", "run_backup"))

    def test_tampered_backup_is_refused(self):
        from cryptography.fernet import InvalidToken

        out = app.backup_database(self.conn, "admin1", self.key_file.parent / "bk")
        blob = bytearray(out.read_bytes())
        blob[-5] ^= 0x01
        out.write_bytes(bytes(blob))
        with self.assertRaises(InvalidToken):
            crypto_tools.restore_backup(out, self.key_file.parent / "x.db", self.backup_key)


if __name__ == "__main__":
    unittest.main()
