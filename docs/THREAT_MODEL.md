# Threat model

Scope: the local records portal (`portal/`), its audit log and backups, and the evidence-analysis
engine (`engine/`). Method: STRIDE per asset. Each threat links to a risk in
`data/*/risks.csv`, a control in `data/*/controls.csv`, and the test that checks the mitigation.
All data is fictional.

## Assets

| Asset ID | Name | Owner | Confidentiality | Integrity | Availability |
|---|---|---|---|---|---|
| A1 | Student records database (`portal.db`) | registrar | High | High | Medium |
| A2 | Records web portal (terminal app today; web later) | it_services | Medium | High | High |
| A3 | Backup and evidence store (encrypted backups, manifest, signatures) | it_services | High | High | Medium |

Priorities come from `data/*/assets.csv`. A1 is the most sensitive, because it contains
student personal data. A2 must stay available and must accept only correct input. A3 must not
be readable by anyone without the backup key, and it must show if it has been changed.

## Roles and what they may do

| Operation | Student | Staff | Admin | Why |
|---|---|---|---|---|
| Read own record | yes | yes | yes | A student must see their own data. |
| Read any record | no | yes | yes | Staff handle enquiries for any student. |
| Search records | no | yes | yes | Searching across all students is a staff function. |
| Update programme | no | yes | yes | Only staff correct programme data. |
| Manage users | no | no | yes | Creating accounts controls access, so only admins do it. |
| Run backup | no | no | yes | A backup holds all data, so only admins may take one. |

Every allowed and denied action is written to `audit_log`.

## Threats by asset

### A1 Student records database

| STRIDE | Threat | Mitigation | Risk / control | Test | Evidence to collect (VM) |
|---|---|---|---|---|---|
| Spoofing | Guessing a staff password | Salted PBKDF2 hashes; failed logins audited | R5 / C04, C05 | `test_bad_login_returns_none_and_is_audited` | Failed-login log, `audit_events.csv` |
| Tampering | A student changes another student's programme | Role check before any update | — | `test_staff_reads_any_record_but_student_cannot_update` | Denied update in the audit log |
| Information disclosure | A student reads another student's record | Own-record check in `get_record` | — | `test_student_reads_own_record_only` | Denied read in the audit log |
| Information disclosure | Stolen database file exposes contact details | Contact field encrypted with Fernet | — | `test_contact_is_encrypted_in_database` | Raw database showing ciphertext only |
| Repudiation | An action cannot be traced to an account | Audit log for logins, authorisation and updates | R4 / C06, C07 | `test_export_is_readable_by_engine_ingest` | `events.csv` export and timeline |
| Elevation of privilege | Staff create accounts | `manage_users` is admin-only | — | `test_staff_cannot_manage_users` | Denied account creation |

### A2 Records web portal

| STRIDE | Threat | Mitigation | Risk / control | Test | Evidence to collect (VM) |
|---|---|---|---|---|---|
| Tampering | SQL injection through search or update input | Parameterised queries; wildcards escaped; input validation | R2 / C02 | `test_tautology_returns_every_row_before_and_none_after`, `test_search_term_rules` | Before and after output (`out/improvements_measured.csv`) |
| Tampering | Stored markup in a name runs in the browser | Output escaping; programme field validated | R3 / C03 | `test_markup_is_escaped_on_output`, `test_programme_rules` | Rendered output from the VM |
| Information disclosure | Service is reachable from outside | Bind to localhost; deny port 8000 with UFW | R1 / C01, C09 | Lab 08 test from a separate client | `ss -tulpn` and UFW output |
| Spoofing | Brute-force against the login | Lockout or rate limiting (one only, as they conflict) | R5 / C04 or C05 | None yet: risk R5 is simulated in the engine; the lab must test it | Failed-login test output from the VM |
| Denial of service | Input that crashes the app | Length limits on search and programme input | — | `test_search_term_rules` | Malformed-input test output |

### A3 Backup and evidence store

| STRIDE | Threat | Mitigation | Risk / control | Test | Evidence to collect (VM) |
|---|---|---|---|---|---|
| Tampering | Evidence changed after the baseline | SHA-256 manifest; verifier reports mismatches | R6 / C08 | `test_changed_evidence_is_flagged_not_accepted` | Verification output after editing one file |
| Tampering | Manifest replaced along with the evidence | Ed25519 signature; engine rejects a bad signature | R6 / C08 | `test_changed_manifest_rejected_and_all_evidence_untrusted` | Signature check output |
| Information disclosure | Backup file read by an unauthorised person | Fernet encryption with a separate backup key | — | `test_admin_backup_encrypts_restores_and_is_audited` | Encrypted backup, `cmp` against plaintext |
| Tampering | Backup altered | Fernet authentication; restore refuses a changed file | — | `test_tampered_backup_is_refused` | Restore failure output |
| Repudiation | Backup taken without a record | Backup written to the audit log | — | `test_admin_backup_encrypts_restores_and_is_audited` | `audit_events.csv` backup row |

## Residual risks and limits

- Login timing reveals whether a username exists. This is acceptable for the lab and is not
  mitigated.
- The `contact` field is the only encrypted field. Names and programmes are stored in clear text.
- Backups are written to a local folder. Off-site copies are out of scope.
- The signing key and the backup key must be kept outside the repository. Losing either one
  means signatures or backups cannot be checked or restored.
- Controls C01 to C09 are estimates until they are implemented and retested. Measured
  before-and-after results exist only for C02 and C03 (see `out/improvements_measured.csv`).
