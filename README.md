# CS-353 Secure University Records and Incident Response System

[![CI](https://github.com/duaqaisar/cs353-secure-records/actions/workflows/ci.yml/badge.svg)](https://github.com/duaqaisar/cs353-secure-records/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![Lint: flake8](https://img.shields.io/badge/lint-flake8-brightgreen)](.flake8)

Group project for the CS-353 Information Security Lab (Open-ended CCP, 20 marks).

The system has two parts:

1. **`portal/`**: a local terminal records portal with fictional student data. It implements roles,
   salted password hashing, encrypted contact fields, parameterised SQL, escaped output, backups
   and Ed25519 signatures, and it writes an audit log.
2. **`engine/`**: a pure-Python evidence and optimisation engine (standard library only, plus
   `cryptography` for the portal). It validates inputs, verifies SHA-256 evidence, runs correlation
   rules, computes risk scores R = L x I, and selects controls under a budget.

All data is fictional. No real credentials, keys or university systems are used.

> **Status:** the code and tests are complete. The evidence in `data/*/evidence/` is **placeholder text**.
> Your group must produce the real VM evidence listed in [`docs/LAB_CHECKLIST.md`](docs/LAB_CHECKLIST.md).
> Labs 02, 06, 07, 08 and 09 need your own VM and cannot be completed by code alone. Labs 10 and 11
> have working portal code, but you still need to record the output yourself.

## Quick start

Requires Python 3.11 or newer.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python -m unittest -v                          # 67 tests

python scripts/generate_synthetic.py           # rebuild data/normal and data/altered
python -m engine.run_analysis --data data/normal  --out out/normal  --budgets 6 10
python -m engine.run_analysis --data data/altered --out out/altered --budgets 6 10
```

To also check the manifest signature (Lab 05), pass your public key and the signature file:

```bash
python -m engine.run_analysis --data data/normal --out out/normal \
    --public-key sign.pub --manifest-sig manifest.sig --measured out/improvements_measured.csv
```

Without these options the signature is reported as `not_checked`. With a wrong or missing signature, every evidence file is marked untrusted.

Open `out/altered/report.html` in a browser for the readable report.

### Portal

```bash
python -m portal.records_app demo --db portal_demo.db --key-file portal_demo.key   # prints demo passwords once
export RECORDS_KEY_FILE=portal_demo.key
python -c "from cryptography.fernet import Fernet; open('portal_backup.key','wb').write(Fernet.generate_key())"
export BACKUP_KEY_FILE=portal_backup.key   # a second key, separate from RECORDS_KEY_FILE
python -m portal.records_app run --db portal_demo.db      # log in, then: view 1 | search Ayesha | programme 1 BS AI | backup backups | quit
python -m portal.records_app export-audit --db portal_demo.db --out audit_events.csv
# The engine needs a folder with all five CSVs. Copy assets, checks, risks and controls from
# data/normal, then copy audit_events.csv in as events.csv:
mkdir -p portal_run && cp data/normal/{assets,checks,risks,controls}.csv portal_run/
cp audit_events.csv portal_run/events.csv
python -m engine.run_analysis --data portal_run --out out/portal
```

`portal_demo.db`, `portal_demo.key` and `audit_events.csv` are git-ignored. Never commit keys.

## Development

```bash
pip install -r requirements-dev.txt
flake8 .              # lint (settings in .flake8)
black --check .       # formatting (settings in pyproject.toml)
python -m unittest -v # tests
```

The same three checks run on every push and pull request in `.github/workflows/ci.yml`, for Python 3.11, 3.12 and 3.13.

## Repository layout

| Path | Purpose |
|---|---|
| `engine/ingest.py` | Load and validate CSV inputs. Normalise timestamps to UTC. Record every issue. |
| `engine/manifest.py` | SHA-256 baseline and verification. Reports `mismatch` and `missing`. |
| `engine/correlate.py` | Three correlation rules, alerts with event IDs, and the ordered timeline. |
| `engine/optimizer.py` | Exact constrained search, residual model, and two greedy baselines. |
| `engine/run_analysis.py` | End-to-end pipeline. Writes CSV, JSON and HTML outputs. |
| `portal/records_app.py` | Records portal: auth, RBAC, SQL, escaping, audit, demo data, CLI. |
| `portal/crypto_tools.py` | Fernet backups (Lab 04) and Ed25519 manifest signatures (Lab 05). |
| `scripts/generate_synthetic.py` | Deterministic synthetic data, attacks, malformed rows and tampering. |
| `data/normal/`, `data/altered/` | Inputs. `altered` has labelled attacks and a changed evidence file. |
| `out/normal/`, `out/altered/` | Results produced by the engine for the two datasets. |
| `tests/` | 67 unit tests: engine, portal, crypto, manifest signature and before/after controls. |
| `docs/LAB_CHECKLIST.md` | What to run and record on your own VM. |
| `docs/ALGORITHMS.md` | Pseudocode, flowchart and complexity for every algorithm. |
| `docs/THREAT_MODEL.md` | STRIDE threats per asset, with mitigations, tests and evidence to collect. |
| `scripts/before_after.py` | Measured before/after retest of C02 (SQL) and C03 (XSS). |
| `out/*/control_trace.csv` | Each control, the risk it affects, that risk's evidence, and whether it was selected. |
| `.github/workflows/ci.yml` | CI: flake8, black, unit tests and engine reproduction. |
| `.flake8`, `pyproject.toml`, `requirements-dev.txt` | Lint, format and dev dependency settings. |

## Design decisions (justify these in the report)

**Assets and CIA.** Three assets: `A1` student records database (C=H, I=H, A=M), `A2` records web
portal (C=M, I=H, A=H), `A3` backup and evidence store (C=H, I=H, A=M). Owners are in `data/*/assets.csv`.

**Roles and least privilege.** `student` reads only their own record. `staff` reads any record and updates
programme fields. `admin` also manages users and runs backups. The acting role is always read from the
database, never supplied by the caller. Every allow and deny is audited.

**Likelihood and impact (1–5).** Likelihood: 1 = not seen in lab, 3 = plausible with known tooling, 5 =
observed in the lab with no mitigation. Impact: 1 = cosmetic, 3 = one record or service affected,
5 = many records or confidentiality breach. `R = L x I` (range 1–25). Each risk cites evidence. Findings
without evidence are rejected, not scored. Risks backed by a simulation are marked `basis=simulated`.

**Correlation rules and thresholds.**

| Rule | Window / threshold | Likely false positive |
|---|---|---|
| `failed_login_burst` | 5 or more failures for one account within 10 min. Non-overlapping. | A user retyping a password |
| `unexpected_service` | Any service not on the allowlist | An admin installing a new service |
| `protected_file_change` | Write under `/srv/records/` by a non-admin | An admin-approved change through a service account |

**Timestamps.** Offsets such as `+05:00` are converted to UTC. Naive timestamps are treated as UTC and
flagged. Every alert and check is ordered by UTC time, then by ID.

**Optimisation.** The residual model follows the brief: `residual_i(S) = R_i - max(b_ij)`, so overlapping
benefits are not double-counted. Search is exhaustive over all 2^n subsets, which is exact for the 9
candidates here. Ties break on lower residual, then lower cost, then the smallest sorted ID tuple.
Baselines are lowest-cost-first and highest-benefit-per-credit.

**Trade-off to discuss.** Locking accounts after 5 failures (C04) gives more protection against guessing,
but it can lock out legitimate users and can be used for denial of service. Rate limiting (C05) is less
disruptive but weaker. The two are declared as conflicts, so the optimiser chooses one.

## Security boundary and tools (Lab 01)

**Operating system:** Ubuntu 24.04 LTS (isolated VM or host-only network for the lab). Development was also done on Windows with WSL.

**Tools:** Python 3.11 or newer, `cryptography` (Fernet, Ed25519), SQLite (standard library), flake8, black, GitHub Actions for CI, and on the VM: `ufw`, `ss`, `ip`, Wireshark (`tshark`), `sha256sum`.

**Security boundary:**

- The portal runs locally and has no network listener. Its data lives in one SQLite file.
- Only the portal's own VM port and the SSH port may accept inbound traffic. Everything else is denied by UFW (control C01).
- Secrets never enter the repository: the Fernet key file, the Ed25519 private key and the `.db` files are git-ignored.
- The trust boundary is between the portal and the analysis engine. The engine only reads exported audit rows and signed evidence, and it does not trust either until the checks pass.

**Assets:** three fictional assets are defined in `data/*/assets.csv` with owners and CIA levels (student records, the web portal, and the backup and evidence store).

## Results (from `out/`)

| Dataset | Alerts | Ground truth | Notes |
|---|---|---|---|
| `normal` | 0 | none injected | 0 false alerts. 8 data-quality issues were reported (see below). |
| `altered` | 3 | 9 attack events | 3 true detections, 0 missed, 0 false alerts. `EV-06` changed, so the verifier reported a mismatch and `CHK-06` is marked `evidence_valid=no`. |

Data-quality issues in `normal` (all recorded, none crashed the run): 4 malformed event rows (missing
timestamp, impossible date, invalid outcome, invalid severity), 2 duplicate `event_id` rows, and 2 naive
timestamps (1 event and 1 check). In `altered`, `frank.student` has 3 failures in 30 min, which correctly does **not** alert.

Optimisation (`out/normal/optimisation.csv`, original total risk R = 67):

| Budget | Method | Controls | Cost | Residual | Subsets enumerated |
|---|---|---|---|---|---|
| 6 | Exhaustive (optimal) | C01, C02, C03, C05 | 6 | **20** | 512 |
| 6 | Lowest cost first | C01, C02, C05, C06 | 5 | 28 | greedy |
| 6 | Highest benefit per credit | C01, C02, C03, C05 | 6 | 20 | greedy |
| 10 | Exhaustive (optimal) | C01, C02, C03, C04, C06, C08 | 10 | **8** | 512 |
| 10 | Lowest cost first | C01, C02, C03, C05, C06, C08 | 9 | 10 | greedy |
| 10 | Highest benefit per credit | C01, C02, C03, C05, C06, C08 | 9 | 10 | greedy |

At B=6 the benefit-per-credit baseline ties the optimum. At B=10 the optimum is better than both baselines.
Runtime is about 1–2 ms.

**Estimates versus measurements.** Every benefit `b_ij` in `data/*/controls.csv` is a **hypothetical estimate**.
Only controls you actually implement and retest should be reported as measured reductions (brief section 7.2).

### Measured before/after retest (section 7.2)

`python3 scripts/before_after.py` runs the unsafe and fixed versions of two controls on the same harmless inputs and writes `out/improvements_measured.csv`.

| Control | Test | Before | After |
|---|---|---|---|
| C02 parameterised queries | tautology `' OR '1'='1` | every row returned | no rows |
| C02 | unbalanced quote `Ayesha'` | database error | no rows, no error |
| C02 | LIKE wildcard `%` | every row returned | no rows |
| C03 output escaping | harmless tag `<b>bold</b>` | rendered as markup | shown as text |
| C03 | script-shaped `<script>x</script>` | rendered as markup | shown as text |

These are measured outcomes. The benefit values in `controls.csv` are still estimates, and only the two controls above are measured.

## Limitations

- The synthetic dataset is fictional. It shows that the rules work on known patterns. It does not show a
  real false-positive rate. Say this in the report.
- Evidence files are placeholders. Replace them with real VM output before submission.
- Passwords are checked in constant time, but the login path reveals whether a username exists through
  timing. This is acceptable for a lab, and it should be noted in the threat model.
- The portal is a terminal application. It has no network listener, so the firewall labs must be done
  against your own web or service setup on the VM.
- The optimiser is exact only for the model in the brief. If the number of controls grows beyond about
  20, switch to branch-and-bound.

## Ethics and safety

Use fictional records only, on your own VM or host-only network. Do not scan public or university
targets, capture third-party traffic, or exploit anything. The SQL and XSS tests are harmless input checks.
