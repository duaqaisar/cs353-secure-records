"""Budget-constrained control selection (Section 7).

Model (from the brief):
    residual_i(S) = R_i - max({b_ij : j in S} U {0})     (max rule, no double counting)
    minimise  sum_i residual_i(S)
    subject to sum_j c_j <= B, every dependency of a selected control is selected,
               and no two selected controls conflict.

Method: exhaustive enumeration of all 2^n subsets. For n candidates this is exact,
and the candidate count is reported with the runtime so the cost is visible. Ties
are broken by (1) lower total residual, (2) lower total cost, (3) lexicographically
smallest sorted control-ID tuple. Two greedy baselines are provided for comparison.
"""

from __future__ import annotations

import itertools
import time
from dataclasses import dataclass
from fractions import Fraction


@dataclass(frozen=True)
class Control:
    control_id: str
    cost: int
    benefits: tuple[tuple[str, int], ...]  # (risk_id, b_ij), sorted by risk_id
    dependencies: tuple[str, ...]
    conflicts: tuple[str, ...]

    @property
    def benefit_map(self) -> dict[str, int]:
        return dict(self.benefits)

    @property
    def isolated_benefit(self) -> int:
        """Total benefit if this control were used alone (ignores overlaps)."""
        return sum(b for _, b in self.benefits)


def build_problem(controls_rows: list[dict], risk_scores: dict[str, int]):
    """Turn validated control rows into Control objects.

    Rejects (with a reason) any control whose benefit exceeds the risk it covers,
    refers to an unknown risk, or depends on an unknown control.
    Returns (controls, rejected) where rejected is a list of (control_id, reason).
    """
    from engine.ingest import parse_benefits

    known = {row["control_id"] for row in controls_rows}
    accepted, rejected = [], []
    for row in controls_rows:
        try:
            benefits = parse_benefits(row["benefits"])
        except ValueError as exc:
            rejected.append((row["control_id"], str(exc)))
            continue
        if not benefits:
            rejected.append((row["control_id"], "no benefits given"))
            continue
        bad = [r for r in benefits if r not in risk_scores]
        if bad:
            rejected.append((row["control_id"], f"unknown risk(s) {bad}"))
            continue
        over = [r for r, b in benefits.items() if b < 0 or b > risk_scores[r]]
        if over:
            rejected.append((row["control_id"], f"benefit outside 0..R_i for {over}"))
            continue
        missing = [d for d in row["dependencies"] if d not in known]
        if missing:
            rejected.append((row["control_id"], f"unknown dependency {missing}"))
            continue
        accepted.append(
            Control(
                control_id=row["control_id"],
                cost=row["cost"],
                benefits=tuple(sorted(benefits.items())),
                dependencies=tuple(row["dependencies"]),
                conflicts=tuple(row["conflicts"]),
            )
        )
    # Conflicts are symmetric: a conflict listed on either side applies to both.
    ids = {c.control_id for c in accepted}
    sym: dict[str, set[str]] = {c.control_id: set() for c in accepted}
    for c in accepted:
        for other in c.conflicts:
            if other in ids:
                sym[c.control_id].add(other)
                sym[other].add(c.control_id)
    accepted = [
        Control(c.control_id, c.cost, c.benefits, c.dependencies, tuple(sorted(sym[c.control_id])))
        for c in accepted
    ]
    return sorted(accepted, key=lambda c: c.control_id), rejected


def residual_total(risk_scores: dict[str, int], selected: list[Control]) -> int:
    """Sum of residual risk after applying the max-benefit rule per risk."""
    best = {r: 0 for r in risk_scores}
    for c in selected:
        for r, b in c.benefits:
            best[r] = max(best[r], b)
    return sum(risk_scores[r] - best[r] for r in risk_scores)


def feasibility(selected: list[Control], budget: int) -> str | None:
    """Return None if feasible, otherwise the reason it is not."""
    if sum(c.cost for c in selected) > budget:
        return "over budget"
    chosen = {c.control_id for c in selected}
    for c in selected:
        missing = [d for d in c.dependencies if d not in chosen]
        if missing:
            return f"{c.control_id} needs {missing}"
        clash = [o for o in c.conflicts if o in chosen]
        if clash:
            return f"{c.control_id} conflicts with {clash}"
    return None


def optimise(risk_scores: dict[str, int], controls: list[Control], budget: int) -> dict:
    """Exact search over all subsets. Returns the best feasible set and statistics."""
    started = time.perf_counter()
    original = sum(risk_scores.values())
    best_key, best_set = None, []
    explored = 0  # subsets that passed budget and constraint checks
    enumerated = 0  # all subsets generated
    for k in range(len(controls) + 1):
        for combo in itertools.combinations(controls, k):
            enumerated += 1
            if sum(c.cost for c in combo) > budget:
                continue
            if feasibility(list(combo), budget) is not None:
                continue
            explored += 1
            total = residual_total(risk_scores, list(combo))
            cost = sum(c.cost for c in combo)
            key = (total, cost, tuple(sorted(c.control_id for c in combo)))
            if best_key is None or key < best_key:
                best_key, best_set = key, list(combo)
    elapsed_ms = (time.perf_counter() - started) * 1000
    return _summarise(
        "exhaustive",
        best_set,
        risk_scores,
        original,
        budget,
        enumerated=enumerated,
        feasible=explored,
        runtime_ms=elapsed_ms,
    )


def _greedy(name: str, order: list[Control], risk_scores: dict[str, int], budget: int) -> dict:
    started = time.perf_counter()
    original = sum(risk_scores.values())
    chosen: list[Control] = []
    for c in order:
        trial = chosen + [c]
        if feasibility(trial, budget) is None:
            chosen = trial
    elapsed_ms = (time.perf_counter() - started) * 1000
    return _summarise(
        name,
        chosen,
        risk_scores,
        original,
        budget,
        enumerated=len(order),
        feasible=None,
        runtime_ms=elapsed_ms,
    )


def baseline_lowest_cost(risk_scores, controls, budget) -> dict:
    order = sorted(controls, key=lambda c: (c.cost, c.control_id))
    return _greedy("baseline_lowest_cost_first", order, risk_scores, budget)


def baseline_benefit_per_credit(risk_scores, controls, budget) -> dict:
    order = sorted(
        controls, key=lambda c: (-Fraction(c.isolated_benefit, c.cost), c.cost, c.control_id)
    )
    return _greedy("baseline_highest_benefit_per_credit", order, risk_scores, budget)


def _summarise(
    method, selected, risk_scores, original, budget, *, enumerated, feasible, runtime_ms
):
    residual = residual_total(risk_scores, selected)
    return {
        "method": method,
        "budget": budget,
        "selected": sorted(c.control_id for c in selected),
        "cost": sum(c.cost for c in selected),
        "original_total_risk": original,
        "residual_total_risk": residual,
        "reduction": original - residual,
        "candidates_enumerated": enumerated,
        "feasible_candidates": feasible,
        "runtime_ms": round(runtime_ms, 3),
        "per_risk_residual": {
            r: risk_scores[r] - max([c.benefit_map.get(r, 0) for c in selected] + [0])
            for r in sorted(risk_scores)
        },
    }


def compare(risk_scores: dict[str, int], controls: list[Control], budget: int) -> dict:
    """Optimal result plus both baselines at one budget."""
    return {
        "optimal": optimise(risk_scores, controls, budget),
        "baseline_lowest_cost": baseline_lowest_cost(risk_scores, controls, budget),
        "baseline_benefit_per_credit": baseline_benefit_per_credit(risk_scores, controls, budget),
    }
