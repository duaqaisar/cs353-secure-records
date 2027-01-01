# CS-353 Secure University Records and Incident Response System

[![CI](https://github.com/duaqaisar/cs353-secure-records/actions/workflows/ci.yml/badge.svg)](https://github.com/duaqaisar/cs353-secure-records/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![Lint: flake8](https://img.shields.io/badge/lint-flake8-brightgreen)](.flake8)

Group project for the CS-353 Information Security Lab (open-ended CCP project, 20 marks).

## Overview

The system has two parts:

1. **`portal/`**: a local terminal records portal with fictional student data. It implements roles,
   salted password hashing, encrypted contact fields, parameterised SQL, escaped output, encrypted
   backups and Ed25519 signatures, and it writes an audit log.
2. **`engine/`**: a pure-Python evidence and optimisation engine. It uses only the standard library,
   plus `cryptography` for the portal. It validates inputs, verifies SHA-256 evidence, runs correlation
   rules, computes risk scores as R = L × I, and selects controls under a budget.

All data is fictional. No real credentials, keys or university systems are used.

> **Status.** The code and the 67 unit tests are complete. The evidence in `data/normal/evidence/` and
> `data/altered/evidence/` is the group's own output from the lab runs listed in
> [`docs/LAB_CHECKLIST.md`](docs/LAB_CHECKLIST.md). Labs 02, 06, 07, 08 and 09 must be run on the
> group's own isolated VM or host-only network, because code cannot produce their evidence.

## Quick start

Requires Python 3.11 or newer.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python -m unittest -v                          # 67 tests

python -m engine.run_analysis --data data/normal  --out out/normal  --budgets 6 10
python -m engine.run_analysis --data data/altered --out out/altered --budgets 6 10
```

Open `out/altered/report.html` in a browser for the readable report.

To also check the manifest signature (Lab 05), pass the public key and the signature file:

```bash
python -m engine.run_analysis --data data/normal --out out/normal \
    --public-key keys/sign.pub --manifest-sig data/normal/evidence_manifest.sig \
    --measured out/improvements_measured.csv
```

Without these options the signature is reported as `not_checked`. If the signature is missing or does
not verify, the engine reports the signature as `missing_signature` or `invalid`, and it treats the
evidence files as untrusted.

**Regenerating the synthetic data.** `scripts/generate_synthetic.py` creates `data/normal` and
`data/altered` only when `data/` does not exist. It never deletes or overwrites existing files. The
evidence files it creates are placeholders, so do not run it over a repository that holds real evidence.
To regenerate from scratch, move or delete `data/` yourself first.

### Portal

```bash
python -m portal.records_app demo --db portal_demo.db --key-file portal_demo.key   # prints demo passwords once
export RECORDS_KEY_FILE=portal_demo.key
python -c "from cryptography.fernet import Fernet; open('portal_backup.key','wb').write(Fernet.generate_key())"
export BACKUP_KEY_FILE=portal_backup.key   # a second key, separate from RECORDS_KEY_FILE
python -m portal.records_app run --db portal_demo.db      # log in, then: view 1 | search Ayesha | programme 1 BS AI | backup backups | quit
python -m portal.records_app export-audit --db portal_demo.db --out audit_events.csv

# The engine needs a folder with all five CSV files. Copy assets, checks, risks and controls
# from data/normal, then copy the audit export in as events.csv:
mkdir -p portal_run && cp data/normal/{assets,checks,risks,controls}.csv portal_run/
cp audit_events.csv portal_run/events.csv
python -m engine.run_analysis --data portal_run --out out/portal
```

`portal_demo.db`, `portal_demo.key`, `portal_backup.key` and `audit_events.csv` are git-ignored. Never
commit keys, databases or encrypted backups.

## Development

```bash
pip install -r requirements-dev.txt
flake8 .              # lint (settings in .flake8)
black --check .       # formatting (settings in pyproject.toml)
python -m unittest -v # tests
```

The same three checks run on every push and pull request in `.github/workflows/ci.yml`, for
Python 3.11, 3.12 and 3.13.

## Repository layout

| Path | Purpose |
|---|---|
| `engine/ingest.py` | Loads and validates CSV inputs, normalises timestamps to UTC, and records every issue. |
| `engine/manifest.py` | SHA-256 baseline and verification. Reports `mismatch` and `missing`. |
| `engine/correlate.py` | Three correlation rules, alerts with event IDs, and the ordered timeline. |
| `engine/optimizer.py` | Exact constrained search, residual model, and two greedy baselines. |
| `engine/run_analysis.py` | End-to-end pipeline. Writes CSV, JSON and HTML outputs. |
| `portal/records_app.py` | Records portal: authentication, role checks, SQL, escaping, audit, demo data and CLI. |
| `portal/crypto_tools.py` | Fernet backups (Lab 04) and Ed25519 manifest signatures (Lab 05). |
| `scripts/generate_synthetic.py` | Deterministic synthetic data, injected attacks, malformed rows and tampering. |
| `scripts/before_after.py` | Measured before/after retest of C02 (SQL) and C03 (output escaping). |
| `data/normal/`, `data/altered/` | Inputs and evidence. `altered` contains labelled attacks and a changed evidence file. |
| `out/normal/`, `out/altered/`, `out/portal/` | Results produced by the engine. |
| `out/*/control_trace.csv` | Each control, the risk it affects, that risk's evidence, and whether it was selected. |
| `tests/` | 67 unit tests: engine, portal, crypto, manifest signature and before/after controls. |
| `docs/LAB_CHECKLIST.md` | What to run and record on the group's own VM. |
| `docs/ALGORITHMS.md` | Pseudocode, flowchart and complexity for each algorithm. |
| `docs/THREAT_MODEL.md` | STRIDE threats per asset, with mitigations, tests and evidence. |
| `docs/SCHEMA.md` | Input file formats and allowed values. |
| `docs/SECURITY_CHECKLIST.md` | Security controls, the test for each, and the evidence for each. |
| `.github/workflows/ci.yml` | CI: flake8, black, unit tests and engine reproduction. |
| `.flake8`, `pyproject.toml`, `requirements-dev.txt` | Lint, format and development dependency settings. |

## Design decisions

**Assets and CIA.** Three assets: `A1` student records database (C=H, I=H, A=M), `A2` records web
portal (C=M, I=H, A=H), and `A3` backup and evidence store (C=H, I=H, A=M). Owners are in
`data/*/assets.csv`.

**Roles and least privilege.** `student` reads only their own record. `staff` reads any record and
updates programme fields. `admin` also manages users and runs backups. The acting role is always read
from the database and is never supplied by the caller. Every allow and deny is audited.

**Likelihood and impact (1–5).** Likelihood: 1 = not seen in the lab, 3 = plausible with known tooling,
5 = observed in the lab with no mitigation. Impact: 1 = cosmetic, 3 = one record or service affected,
5 = many records or a confidentiality breach. The score is R = L × I, giving a range of 1 to 25. Each
risk cites its evidence. A finding without evidence is rejected, not scored. Risks backed by a
simulation are marked `basis=simulated`.

**Correlation rules and thresholds.**

| Rule | Window and threshold | Likely false positive |
|---|---|---|
| `failed_login_burst` | 5 or more failures for one account within 10 minutes. Windows do not overlap. | A user retyping a password |
| `unexpected_service` | Any service not on the allowlist | An administrator installing a new service |
| `protected_file_change` | A write under `/srv/records/` by a non-administrator | An approved change made through a service account |

**Timestamps.** Offsets such as `+05:00` are converted to UTC. Naive timestamps are treated as UTC and
flagged. Every alert and check is ordered by UTC time, then by ID.

**Optimisation.** The residual model follows the brief: residual_i(S) = R_i − max(b_ij), so overlapping
benefits are not counted twice. The search is exhaustive over all 2^n subsets, which is exact for the
nine candidates here. Ties break on lower residual, then lower cost, then the smallest sorted ID tuple.
The two baselines are lowest-cost-first and highest-benefit-per-credit.

**Trade-off.** Locking accounts after five failures (C04) gives stronger protection against guessing,
but it can lock out legitimate users and can itself be used for denial of service. Rate limiting (C05)
is less disruptive but weaker. The two are declared as conflicts, so the optimiser chooses one.

## Security boundary (Lab 01)

**Operating system.** The lab runs were done on WSL2 (Ubuntu) on Windows. The brief requires an
isolated VM or host-only network. This is a known limitation; see below.

**Tools.** Python 3.11 or newer, `cryptography` (Fernet and Ed25519), SQLite (standard library), flake8,
black, GitHub Actions for CI, and, on the lab machine, `ufw`, `ss`, `ip`, Wireshark (`tshark`), `nmap`
and `sha256sum`.

**Boundary.**

- The portal runs locally and has no network listener. Its data lives in one SQLite file.
- UFW denies inbound traffic by default. The firewall test allows only port 8081, the port of the test
  service on the lab machine (control C01). Port 8080 is refused.
- Secrets stay out of the repository: the Fernet key files, the Ed25519 private key and the `.db` files
  are git-ignored.
- The trust boundary is between the portal and the analysis engine. The engine reads only exported
  audit rows and signed evidence, and it trusts neither until the checks pass.

## Results (from `out/`)

| Dataset | Alerts | Ground truth | Notes |
|---|---|---|---|
| `normal` | 0 | none injected | 0 false alerts. 8 data-quality issues were reported (see below). |
| `altered` | 3 | 9 attack events | 3 true detections, 0 missed, 0 false alerts. `EV-06` was changed, so the verifier reported a mismatch. |

Data-quality issues in `normal`, all recorded and none of them crashing the run: 4 malformed event rows
(missing timestamp, impossible date, invalid outcome, invalid severity), 2 duplicate `event_id` rows, and
2 naive timestamps (1 event and 1 check). In `altered`, `frank.student` has 3 failures in 30 minutes,
which correctly does **not** raise an alert.

Optimisation (`out/normal/optimisation.csv`, original total risk R = 67):

| Budget | Method | Controls | Cost | Residual | Subsets |
|---|---|---|---|---|---|
| 6 | Exhaustive (optimal) | C01, C02, C03, C05 | 6 | **20** | 512 |
| 6 | Lowest cost first | C01, C02, C05, C06 | 5 | 28 | greedy |
| 6 | Highest benefit per credit | C01, C02, C03, C05 | 6 | 20 | greedy |
| 10 | Exhaustive (optimal) | C01, C02, C03, C04, C06, C08 | 10 | **8** | 512 |
| 10 | Lowest cost first | C01, C02, C03, C05, C06, C08 | 9 | 10 | greedy |
| 10 | Highest benefit per credit | C01, C02, C03, C05, C06, C08 | 9 | 10 | greedy |

At budget 6 the benefit-per-credit baseline ties the optimum. At budget 10 the optimum is better than both
baselines. Runtime was about 0.5 ms at budget 6 and 1.1 ms at budget 10.

**Estimates and measurements.** Every benefit value `b_ij` in `data/*/controls.csv` is a **hypothetical
estimate**. Only controls that the group implements and retests should be reported as measured
reductions.

### Measured before/after retest

`python3 scripts/before_after.py` runs the unsafe and fixed versions of two controls on the same harmless
inputs, and writes `out/improvements_measured.csv`.

| Control | Test | Before | After |
|---|---|---|---|
| C02 parameterised queries | tautology `' OR '1'='1` | every row returned | no rows |
| C02 | unbalanced quote `Ayesha'` | database error | no rows, no error |
| C02 | LIKE wildcard `%` | every row returned | no rows |
| C03 output escaping | harmless tag `<b>bold</b>` | rendered as markup | shown as text |
| C03 | script-shaped `<script>x</script>` | rendered as markup | shown as text |

Only C02 and C03 are measured. The benefit values for the other controls are still estimates.

## Limitations

- **Fictional data.** The synthetic dataset shows that the rules work on known patterns. It does not show
  a real false-positive rate. The report must say so.
- **Simulated risks.** R5 (password guessing) and R6 (evidence changed without detection) are simulated.
  Their scores show the method, not measured risk.
- **Isolation.** Most lab work ran on WSL2, which shares its network with Windows. The brief requires an
  isolated client, so this must be confirmed with the instructor.
- **Early audit gap.** In the first portal run, failed logins did not appear in the export. The database
  stores them, so the gap came from the test sequence. The final export includes them.
- **Scripted-input artefact.** A scripted login run recorded one success for `student.ayesha`. The
  password check itself behaved correctly with manual input. The scripted method was not used again.
- **Admin accounts.** `adm_test` is an operating-system account created in Lab 02 to test file permissions (see `EV-02`). It is not a portal account. The engine's protected-file rule approves only the portal admins `alice.admin` and `carol.admin`, so a write by `adm_test` raises an alert. This is intended for the lab. A real deployment would have to align the OS and portal account lists.
- **Timing.** Passwords are checked in constant time, but the login path can reveal whether a username
  exists through timing. This is acceptable for a lab and should be noted in the threat model.
- **Portal network.** The portal is a terminal application with no network listener. The firewall labs
  test the group's own service on the VM instead.
- **Optimiser scale.** The optimiser is exact only for the model in the brief. If the number of controls
  grows beyond about 20, switch to branch-and-bound.

- **Portal export signature.** `out/portal/` is produced from a local portal run and is not covered by the signed evidence manifest, so its `manifest_signature` is `not_checked`. Only `data/*/evidence_manifest.csv` is signed.

## Ethics and safety

Use fictional records only, on your own VM or a host-only network. Do not scan public or university
targets, capture third-party traffic, or exploit anything. The SQL and XSS tests are harmless input
checks.
