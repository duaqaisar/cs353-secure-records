# Algorithms

This document describes each algorithm used by the engine, in pseudocode, with its time
complexity. Symbols:

| Symbol | Meaning |
|---|---|
| N | number of event rows |
| C | number of check rows |
| R | number of risk rows |
| K | number of control rows (candidates) |
| k | number of events for one account |
| w | largest number of failure events inside one time window |
| F, S | number of evidence files and their total size in bytes |
| A | number of alerts |

## 1. Pipeline overview

```mermaid
flowchart TD
    A[Load CSV inputs] --> B{Row valid?}
    B -- no --> B1[Record Issue, skip row] --> B
    B -- yes --> C[Normalise timestamps to UTC]
    C --> D[Drop duplicate event IDs, keep first]
    D --> E{Manifest signature key given?}
    E -- yes --> E1{Signature valid?}
    E1 -- no --> E2[Mark all evidence untrusted]
    E1 -- yes --> F[Verify SHA-256 of each evidence file]
    E -- no --> F
    E2 --> G[Correlation rules on events]
    F --> G
    G --> H[Alerts and ordered timeline]
    H --> I[Ground-truth evaluation]
    I --> J[Risk scores R = L x I]
    J --> K[Constrained control selection per budget]
    K --> L[Write CSV, JSON and HTML outputs]
```

Total time: O(N log N + C log C + S + 2^K · K · R) in the worst case. The last term is the
exhaustive optimiser and dominates for large K. For K = 9 it is 512 subsets.

## 2. Input normalisation (`engine/ingest.py`)

```text
function LOAD_DATASET(dir):
    for each (file, required_fields, target) in the five CSV files:
        for each row with line number:
            if any required field is empty:
                record Issue(missing_field); skip row
            cleaned <- VALIDATE_ROW(row)           # checks types, ranges, timestamps
            if cleaned is None: continue           # Issue already recorded
            if cleaned.id is already in seen_ids:
                record Issue(duplicate); skip row  # first valid occurrence is kept
            add cleaned.id to seen_ids; append cleaned to target
    sort events by (timestamp_utc, event_id)
    return dataset

function NORMALISE_TIMESTAMP(text):
    dt <- parse ISO-8601 (Z is read as +00:00)
    if dt has no offset:
        dt <- attach UTC; flag assumed_utc
    return (dt converted to UTC, assumed_utc)
```

Complexity: each row is parsed once, and set membership is O(1) on average, so loading is
O(N + C + R + K). Sorting the events adds O(N log N). Timestamp parsing is O(1) per row.

## 3. Evidence integrity (`engine/manifest.py`)

```text
function BUILD_MANIFEST(root, files):
    for each file in sorted(files):
        write (relative path, SHA-256 of file bytes)

function VERIFY_MANIFEST(root, manifest):
    for each (path, expected) in manifest:
        if file is missing: status <- missing
        else: status <- ok if SHA-256(file) == expected, else mismatch
    return statuses

function VERIFY_SIGNATURE(public_key, manifest_file, signature_file):
    return Ed25519.verify(public_key, bytes(manifest_file), signature_file)
```

Complexity: hashing reads each evidence byte once, so verification is O(S). Each file is hashed
in fixed-size chunks, so memory use is constant. Signature verification is O(size of manifest).

## 4. Correlation rules (`engine/correlate.py`)

### 4.1 Failed-login burst (sliding window, non-overlapping)

```text
function FAILED_LOGIN_BURSTS(events, window, threshold):
    group failure events of type "login" by account, each group sorted by time
    alerts <- []
    for each account with events evs (sorted by time):
        i <- 0
        while i < length(evs):
            j <- i
            while j < length(evs) and time(evs[j]) - time(evs[i]) <= window:
                j <- j + 1
            if j - i >= threshold:
                alerts.append(burst of evs[i:j])
                i <- j                    # do not re-alert on the same events
            else:
                i <- i + 1
    return alerts
```

Complexity: the sort costs O(k log k) per account, so O(N log N) overall. The scan costs
O(k · w) per account. The inner loop restarts from each i, so it is not a pure two-pointer
scan. In the worst case, when every event falls in one window, w = k and the scan is O(k²).
Typical data is far below that. A two-pointer version that keeps the left index moving would
bring this to O(k).

### 4.2 Unexpected service and protected-file change

```text
function UNEXPECTED_SERVICES(events, allowlist):
    return [event for event in events
            if event.type == "service_start" and event.resource not in allowlist]

function PROTECTED_FILE_CHANGES(events, prefix, admins):
    return [event for event in events
            if event.type == "file_change"
            and event.resource starts with prefix
            and event.account not in admins]
```

Each is a single pass with O(1) set lookups, so O(N) each.

### 4.3 Alerts and timeline

```text
function RUN_RULES(events):
    raw <- failed bursts + unexpected services + protected changes
    sort raw by (start, rule, subject)
    number alerts ALR-001, ALR-002, ... in that order
    return alerts

function BUILD_TIMELINE(alerts, checks):
    entries <- one entry per alert, one per check
    sort entries by (time_utc, type, id)
    return entries
```

Sorting costs O(A log A) and O((A + C) log(A + C)) respectively.

## 5. Risk scoring (`engine/run_analysis.py`)

```text
function RISK_SCORE(L, I):
    require 1 <= L <= 5 and 1 <= I <= 5, else reject the risk (no score is invented)
    return L * I                                  # range 1..25

function RANK_RISKS(risks):
    sort by (-score, risk_id)
    label each risk "simulated" if its evidence starts with "SIMULATED:", else "measured"
```

Scoring is O(1) per risk, and ranking is O(R log R).

## 6. Control selection (`engine/optimizer.py`)

### 6.1 Residual risk (max-benefit rule)

```text
function RESIDUAL_TOTAL(R, selected):
    best[r] <- 0 for every risk r
    for each control c in selected:
        for each (r, b) in c.benefits:
            best[r] <- max(best[r], b)
    return sum over r of (R[r] - best[r])
```

Each control's benefit is counted only once per risk, through the maximum. This prevents
double counting. For example, R = 20 with reductions 6 and 9 gives 20 - 9 = 11, not 5.

Complexity: O(|selected| · r̄) per call, where r̄ is the number of risks a control touches.

### 6.2 Feasibility

```text
function FEASIBILITY(selected, budget):
    if sum of costs > budget: return "over budget"
    for each c in selected:
        if any dependency of c is not selected: return "dependency missing"
        if any conflict of c is selected:       return "conflict"
    return feasible
```

Complexity: O(n · d) for n selected controls with at most d dependencies or conflicts each.

### 6.3 Exhaustive search (the method used for results)

```text
function OPTIMISE(R, controls, budget):
    best <- none
    for each subset S of controls (all 2^K subsets, by increasing size):
        if cost(S) > budget: continue
        if FEASIBILITY(S, budget) is not feasible: continue
        key <- (RESIDUAL_TOTAL(R, S), cost(S), sorted ids of S)
        if best is none or key < best.key: best <- S
    return best
```

Tie-breaking follows the brief: lower residual risk first, then lower cost, then the smallest
sorted tuple of control IDs. The search is exact because every feasible subset is checked.

Complexity: O(2^K · (K · d + K · r̄)) in the worst case. The count of subsets is fixed at
2^K, which is 512 for the nine candidates in this project. The runtime is about 1 ms.

### 6.4 Greedy baselines

```text
function GREEDY(order, budget):
    chosen <- empty
    for each control c in order:
        if FEASIBILITY(chosen + [c], budget) is feasible: chosen <- chosen + [c]
    return chosen

ORDER_LOWEST_COST:       sort by (cost, id)
ORDER_BENEFIT_PER_CREDIT: sort by (-isolated_benefit / cost, cost, id)
```

Sorting costs O(K log K). Each feasibility check costs O(K · d), so the greedy pass is
O(K² · d). It runs much faster than the exhaustive search but is not guaranteed to be optimal.
In this project's results, the benefit-per-credit baseline matches the optimum at budget 6 and
is worse at budget 10.

## 7. Measured versus estimated

Benefits in `data/*/controls.csv` are estimates. The retest in `scripts/before_after.py`
measures two implemented controls, C02 (parameterised queries) and C03 (output escaping), by
running unsafe and fixed code on the same harmless inputs. Results are written to
`out/improvements_measured.csv`. Only measured outcomes should be reported as reductions.
