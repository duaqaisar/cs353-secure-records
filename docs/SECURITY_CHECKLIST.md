# Security checklist

Each control lists what it does, the test that proves it, and the evidence file. Tests are in `tests/`. Evidence files are in `data/normal/evidence/`.

## Access control
| Control | Test | Evidence |
|---|---|---|
| Staff cannot manage users | AuthorisationTests.test_staff_cannot_manage_users | EV-02 |
| Student reads only own record | AuthorisationTests.test_student_reads_own_record_only | EV-02 |
| Unknown actor is denied | AuthorisationTests.test_unknown_actor_is_denied | EV-02 |
| Denied actions are audited | AuthorisationTests.test_denied_read_is_audited | EV-12 |

## Passwords and data at rest
| Control | Test | Evidence |
|---|---|---|
| Passwords are salted PBKDF2 hashes | PasswordTests.test_hash_is_salted_and_verifies | EV-03 |
| No plaintext password is stored | PasswordTests.test_no_plaintext_stored | EV-03 |
| Contact field is encrypted in the database | AtRestTests.test_contact_is_encrypted_in_database | EV-04 |

## Backups and integrity
| Control | Test | Evidence |
|---|---|---|
| Backup encrypts and restores, and the action is audited | BackupTests.test_admin_backup_encrypts_restores_and_is_audited | EV-04 |
| Tampered backup is refused | BackupTests.test_tampered_backup_is_refused | EV-04 |
| Changed evidence file is flagged | ManifestAndAlertTests.test_changed_evidence_is_flagged_not_accepted | EV-06 |
| Changed manifest is rejected and its evidence is untrusted | ManifestSignatureTests.test_changed_manifest_rejected_and_all_evidence_untrusted | EV-05 |

## Network and firewall
| Control | Test | Evidence |
|---|---|---|
| Only the needed port is open | UFW policy and remote tests | EV-08 |
| Scan after fix shows no exposed service | nmap before and after scan | EV-06, EV-11 |

## Input handling
| Control | Test | Evidence |
|---|---|---|
| SQL-like input cannot bypass logic | InjectionAndOutputTests.test_sql_like_input_does_not_bypass_logic | EV-09 |
| HTML-like output is escaped | InjectionAndOutputTests.test_markup_is_escaped_on_output | EV-10 |
| Programme text is validated | InputValidationTests.test_programme_rules | EV-09 |

## Analysis and robustness
| Control | Test | Evidence |
|---|---|---|
| Malformed rows are reported, not fatal | DataQualityTests.test_malformed_rows_are_reported_not_fatal | out/normal/data_quality.csv |
| Burst of failed logins raises one alert | CorrelationTests.test_ten_failures_in_one_minute_give_one_alert | EV-12 |
| Optimizer finds the optimum at budget 6 | OptimiserTests.test_budget_six_optimum | out/normal/optimisation.csv |

## Secrets
| Control | Check | Result |
|---|---|---|
| Keys, signatures and databases are not committed | .gitignore and git status | keys/, *.sig, *.db, *.enc, evidence/, captures/ ignored |
