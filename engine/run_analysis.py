"""End-to-end pipeline: ingest -> evidence verification -> correlation -> risk -> optimisation.

Usage (from the project root):
    python -m engine.run_analysis --data data/normal --out out/normal --budgets 6 10
    python -m engine.run_analysis --data data/altered --out out/altered --budgets 6 10

Every output file is derived from the inputs in one run, so it can be regenerated.
"""

from __future__ import annotations

import argparse
import csv
import html
import json
from pathlib import Path

from engine import correlate, ingest, manifest, optimizer


def _write_csv(path: Path, rows: list[dict], fieldnames: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fieldnames is None:
        fieldnames = list(rows[0].keys()) if rows else []
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def verify_evidence(data_dir: Path) -> list[dict]:
    baseline = data_dir / "evidence_manifest.csv"
    evidence_root = data_dir / "evidence"
    if not baseline.is_file():
        return []
    return manifest.verify_manifest(evidence_root, baseline)


def verify_manifest_signature(
    manifest_csv: Path, signature: Path | None, public_key: Path | None
) -> str:
    """Return 'valid', 'invalid', 'not_checked' (no key given) or 'missing_signature'.

    The check uses the Ed25519 verifier from portal/crypto_tools.py (Lab 05). Only the public
    key is needed here; the private key never leaves the signing machine.
    """
    if public_key is None:
        return "not_checked"
    if signature is None or not signature.is_file():
        return "missing_signature"
    from portal.crypto_tools import verify_signature

    return "valid" if verify_signature(public_key, manifest_csv, signature) else "invalid"


def evaluate_alerts(alerts: list[correlate.Alert], truth_ids: set[str] | None) -> dict:
    """Compare alerts with labelled ground truth (event IDs of injected attacks)."""
    if truth_ids is None:
        return {"evaluated": False}
    alerted = set()
    detections, false_alerts = [], []
    for a in alerts:
        hits = truth_ids.intersection(a.event_ids)
        if hits:
            detections.append(a.alert_id)
            alerted |= hits
        else:
            false_alerts.append(a.alert_id)
    missed = sorted(truth_ids - alerted)
    return {
        "evaluated": True,
        "true_detections": detections,
        "missed_event_ids": missed,
        "false_alerts": false_alerts,
    }


def rank_risks(risks: list[dict]) -> list[dict]:
    ranked = sorted(risks, key=lambda r: (-r["score"], r["risk_id"]))
    return [
        {
            "rank": i,
            "risk_id": r["risk_id"],
            "asset_id": r["asset_id"],
            "finding": r["finding"],
            "likelihood": r["likelihood"],
            "impact": r["impact"],
            "score": r["score"],
            "basis": "simulated" if r["evidence"].startswith("SIMULATED:") else "measured",
            "evidence": r["evidence"],
        }
        for i, r in enumerate(ranked, start=1)
    ]


def run(
    data_dir: Path,
    out_dir: Path,
    budgets: list[int],
    public_key: Path | None = None,
    manifest_sig: Path | None = None,
    measured: Path | None = None,
) -> dict:
    ds = ingest.load_dataset(data_dir)

    # Measured before/after results (scripts/before_after.py). Kept separate from the
    # optimiser's estimated benefits, and reported with its own basis column.
    measured_rows: list[dict] = []
    if measured is not None and measured.is_file():
        with measured.open(newline="", encoding="utf-8") as handle:
            measured_rows = list(csv.DictReader(handle))
    measured_ids = {r["control_id"] for r in measured_rows}

    # Ground truth: optional file listing injected attack event IDs.
    truth_path = data_dir / "ground_truth.csv"
    truth_ids = None
    if truth_path.is_file():
        with truth_path.open(newline="", encoding="utf-8") as handle:
            truth_ids = {
                r["event_id"] for r in csv.DictReader(handle) if r.get("label") == "attack"
            }

    # Evidence integrity first: a changed file must be reported, not accepted.
    evidence = verify_evidence(data_dir)
    # Evidence files are named <evidence_id>.txt, so the stem is the evidence_id.
    bad_evidence = {Path(r["path"]).stem for r in evidence if r["status"] != "ok"}

    # A manifest whose signature fails cannot be trusted, so none of its evidence is.
    sig_status = verify_manifest_signature(
        data_dir / "evidence_manifest.csv", manifest_sig, public_key
    )
    if sig_status in ("invalid", "missing_signature"):
        bad_evidence |= {Path(r["path"]).stem for r in evidence}
        bad_evidence |= {c["evidence_id"] for c in ds.checks}
    checks_out = []
    for c in ds.checks:
        ev_id = c["evidence_id"]
        valid = ev_id not in bad_evidence
        checks_out.append({**c, "evidence_valid": "yes" if valid else "no"})

    alerts = correlate.run_rules(ds.events)
    timeline = correlate.build_timeline(alerts, ds.checks)
    evaluation = evaluate_alerts(alerts, truth_ids)

    risks = ds.risks
    risk_scores = {r["risk_id"]: r["score"] for r in risks}
    controls, rejected_controls = optimizer.build_problem(ds.controls, risk_scores)
    comparisons = {str(b): optimizer.compare(risk_scores, controls, b) for b in budgets}

    results = {
        "inputs": {
            "events_loaded": len(ds.events),
            "checks_loaded": len(ds.checks),
            "risks_loaded": len(risks),
            "controls_loaded": len(controls),
            "assets_loaded": len(ds.assets),
        },
        "data_quality_issues": len(ds.issues),
        "manifest_signature": sig_status,
        "measured_improvements": measured_rows,
        "evidence_verification": evidence,
        "alerts": [a.as_row() for a in alerts],
        "alert_evaluation": evaluation,
        "ranked_risks": rank_risks(risks),
        "rejected_controls": [{"control_id": c, "reason": r} for c, r in rejected_controls],
        "optimisation": comparisons,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    _write_csv(
        out_dir / "data_quality.csv",
        [
            {"file": i.file, "line": i.line, "kind": i.kind, "detail": i.detail, "action": i.action}
            for i in ds.issues
        ],
        ["file", "line", "kind", "detail", "action"],
    )
    _write_csv(out_dir / "alerts.csv", [a.as_row() for a in alerts])
    _write_csv(out_dir / "timeline.csv", timeline)
    _write_csv(out_dir / "checks_with_evidence_status.csv", checks_out)
    _write_csv(out_dir / "risks_ranked.csv", results["ranked_risks"])
    _write_csv(
        out_dir / "evidence_verification.csv", evidence, ["path", "status", "expected", "actual"]
    )
    opt_rows = []
    for b, comp in comparisons.items():
        for name, res in comp.items():
            opt_rows.append(
                {
                    "budget": b,
                    "method": res["method"],
                    "selected": ";".join(res["selected"]),
                    "cost": res["cost"],
                    "original_total_risk": res["original_total_risk"],
                    "residual_total_risk": res["residual_total_risk"],
                    "reduction": res["reduction"],
                    "candidates_enumerated": res["candidates_enumerated"],
                    "feasible_candidates": (
                        res["feasible_candidates"] if res["feasible_candidates"] is not None else ""
                    ),
                    "runtime_ms": res["runtime_ms"],
                }
            )
    _write_csv(out_dir / "optimisation.csv", opt_rows)

    # Traceability: every recommended control -> each risk it affects -> that risk's evidence.
    # selected_B<n> shows whether the optimiser picked the control at each budget.
    risks_by_id = {r["risk_id"]: r for r in risks}
    trace_rows = []
    for c in controls:
        for risk_id, benefit in c.benefits:
            row = {
                "control_id": c.control_id,
                "cost": c.cost,
                "risk_id": risk_id,
                "risk_evidence": risks_by_id.get(risk_id, {}).get("evidence", ""),
                "estimated_benefit": benefit,
                "basis": "measured" if c.control_id in measured_ids else "estimate",
            }
            for budget, comp in comparisons.items():
                row[f"selected_B{budget}"] = c.control_id in comp["optimal"]["selected"]
            trace_rows.append(row)
    _write_csv(out_dir / "control_trace.csv", trace_rows)
    if measured_rows:
        _write_csv(out_dir / "measured_improvements.csv", measured_rows)

    (out_dir / "results.json").write_text(
        json.dumps(results, indent=2, default=str), encoding="utf-8"
    )
    (out_dir / "report.html").write_text(render_html(results, timeline), encoding="utf-8")
    return results


def render_html(results: dict, timeline: list[dict]) -> str:
    """Readable HTML report. Every value from input data is escaped."""
    e = html.escape

    def table(headers, rows):
        head = "".join(f"<th>{e(str(h))}</th>" for h in headers)
        body = "".join("<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in r) + "</tr>" for r in rows)
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"

    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<title>CS-353 evidence analysis report</title>",
        "<style>body{font-family:Arial,sans-serif;margin:2em}"
        "table{border-collapse:collapse;margin-bottom:1.5em}"
        "td,th{border:1px solid #999;padding:4px 8px;text-align:left;vertical-align:top}"
        "th{background:#eee}</style>",
        "</head><body>",
        "<h1>Evidence analysis report</h1>",
        f"<p>Data-quality issues recorded: {e(str(results['data_quality_issues']))}</p>",
        "<h2>Evidence verification</h2>",
        f"<p>Manifest signature: {e(results['manifest_signature'])}</p>",
        table(
            ["Path", "Status"], [(r["path"], r["status"]) for r in results["evidence_verification"]]
        )
        or "<p>No baseline manifest.</p>",
        "<h2>Alerts</h2>",
        table(
            ["ID", "Rule", "Start (UTC)", "Subject", "Events", "Observed", "Confidence", "Status"],
            [
                (
                    a["alert_id"],
                    a["rule"],
                    a["start_utc"],
                    a["subject"],
                    a["event_ids"],
                    a["observed"],
                    a["confidence"],
                    a["status"],
                )
                for a in results["alerts"]
            ],
        )
        or "<p>No alerts.</p>",
        "<h2>Alert evaluation</h2>",
        f"<pre>{e(json.dumps(results['alert_evaluation'], indent=2))}</pre>",
        "<h2>Incident timeline</h2>",
        table(
            ["Time (UTC)", "Type", "ID", "Description", "Linked IDs", "Confidence"],
            [
                (
                    t["time_utc"],
                    t["entry_type"],
                    t["id"],
                    t["description"],
                    t["linked_ids"],
                    t["confidence"],
                )
                for t in timeline
            ],
        ),
        "<h2>Ranked risks (R = L x I)</h2>",
        table(
            ["Rank", "Risk", "Asset", "Finding", "L", "I", "R", "Basis"],
            [
                (
                    r["rank"],
                    r["risk_id"],
                    r["asset_id"],
                    r["finding"],
                    r["likelihood"],
                    r["impact"],
                    r["score"],
                    r["basis"],
                )
                for r in results["ranked_risks"]
            ],
        ),
        "<h2>Optimisation</h2>",
    ]
    for budget, comp in results["optimisation"].items():
        rows = [
            (
                m,
                ";".join(v["selected"]),
                v["cost"],
                v["original_total_risk"],
                v["residual_total_risk"],
                v["reduction"],
                v["candidates_enumerated"],
                v["runtime_ms"],
            )
            for m, v in comp.items()
        ]
        parts.append(f"<h3>Budget B = {e(budget)}</h3>")
        parts.append(
            table(
                [
                    "Method",
                    "Selected",
                    "Cost",
                    "Original R",
                    "Residual R",
                    "Reduction",
                    "Subsets",
                    "ms",
                ],
                rows,
            )
        )
    if results["rejected_controls"]:
        parts.append("<h2>Rejected controls</h2>")
        parts.append(
            table(
                ["Control", "Reason"],
                [(r["control_id"], r["reason"]) for r in results["rejected_controls"]],
            )
        )
    parts.append("</body></html>")
    return "\n".join(parts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CS-353 evidence and optimisation engine")
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--budgets", type=int, nargs="+", default=[6, 10])
    parser.add_argument(
        "--public-key", type=Path, help="Ed25519 public key (PEM) to verify the manifest"
    )
    parser.add_argument(
        "--manifest-sig", type=Path, help="signature file for evidence_manifest.csv"
    )
    parser.add_argument(
        "--measured", type=Path, help="measured_improvements CSV from scripts/before_after.py"
    )
    args = parser.parse_args(argv)
    results = run(
        args.data, args.out, args.budgets, args.public_key, args.manifest_sig, args.measured
    )
    print(f"alerts={len(results['alerts'])} issues={results['data_quality_issues']} out={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
