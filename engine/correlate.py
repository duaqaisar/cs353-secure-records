"""Correlation rules, alerts and the ordered incident timeline (Lab 12).

Every alert keeps the event IDs that caused it, so each alert can be traced
back to raw records. Rules are plain functions with explicit thresholds; the
DEFAULT_CONFIG dict is the single place to tune them and is written to the
output so a reader can reproduce the run.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass

DEFAULT_CONFIG = {
    "failed_login_burst": {
        # >= threshold failed logins for one account inside window_minutes.
        # False positives: a user retyping a password, or a locked-out keyboard.
        "window_minutes": 10,
        "threshold": 5,
    },
    "unexpected_service": {
        # Any service start whose name is not on the allowlist.
        # False positives: a legitimate admin installing a new service.
        "allowlist": ["sshd", "nginx", "ufw", "rsyslog", "cron", "records-app"],
    },
    "protected_file_change": {
        # A write under the protected prefix by an account that is not an admin.
        # False positives: an admin-approved change made through a service account.
        "protected_prefix": "/srv/records/",
        "admins": ["alice.admin", "carol.admin"],
    },
}


@dataclass
class Alert:
    alert_id: str
    rule: str
    start_utc: str
    end_utc: str
    subject: str
    event_ids: list[str]
    observed: str
    confidence: str  # high | medium
    status: str  # always "unconfirmed" until an analyst reviews it

    def as_row(self) -> dict:
        row = asdict(self)
        row["event_ids"] = ";".join(self.event_ids)
        return row


def _iso(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def failed_login_bursts(events: list[dict], cfg: dict) -> list[dict]:
    """Sliding-window burst detection, non-overlapping per account.

    Events are grouped by account and sorted by time. Starting at event i we
    extend j while the span stays within the window; if the count reaches the
    threshold we raise one alert and resume after j, so a single attack does
    not produce a new alert for every event in it.
    """
    window = cfg["window_minutes"] * 60
    by_account: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        if e["type"] == "login" and e["outcome"] == "failure":
            by_account[e["account"]].append(e)

    found = []
    for account in sorted(by_account):
        evs = sorted(by_account[account], key=lambda e: (e["timestamp_utc"], e["event_id"]))
        i = 0
        while i < len(evs):
            j = i
            while (
                j < len(evs)
                and (evs[j]["timestamp_utc"] - evs[i]["timestamp_utc"]).total_seconds() <= window
            ):
                j += 1
            if j - i >= cfg["threshold"]:
                block = evs[i:j]
                found.append(
                    {
                        "rule": "failed_login_burst",
                        "subject": account,
                        "start": block[0]["timestamp_utc"],
                        "end": block[-1]["timestamp_utc"],
                        "event_ids": [e["event_id"] for e in block],
                        "observed": (
                            f"{len(block)} failed logins for {account} "
                            f"within {cfg['window_minutes']} min"
                        ),
                        "confidence": "medium",
                    }
                )
                i = j
            else:
                i += 1
    return found


def unexpected_services(events: list[dict], cfg: dict) -> list[dict]:
    allow = set(cfg["allowlist"])
    found = []
    for e in events:
        if e["type"] == "service_start" and e.get("resource", "") not in allow:
            found.append(
                {
                    "rule": "unexpected_service",
                    "subject": e.get("resource") or e["source"],
                    "start": e["timestamp_utc"],
                    "end": e["timestamp_utc"],
                    "event_ids": [e["event_id"]],
                    "observed": (
                        f"service {e.get('resource') or '(unnamed)'} "
                        f"started on {e['source']} and is not allowlisted"
                    ),
                    "confidence": "high",
                }
            )
    return found


def protected_file_changes(events: list[dict], cfg: dict) -> list[dict]:
    admins = set(cfg["admins"])
    found = []
    for e in events:
        resource = e.get("resource", "")
        if (
            e["type"] == "file_change"
            and resource.startswith(cfg["protected_prefix"])
            and e["account"] not in admins
        ):
            found.append(
                {
                    "rule": "protected_file_change",
                    "subject": resource,
                    "start": e["timestamp_utc"],
                    "end": e["timestamp_utc"],
                    "event_ids": [e["event_id"]],
                    "observed": f"non-admin account {e['account']} changed {resource}",
                    "confidence": "high",
                }
            )
    return found


def run_rules(events: list[dict], config: dict = DEFAULT_CONFIG) -> list[Alert]:
    """Run every rule, then number the alerts in time order (ALR-001, ALR-002, ...)."""
    raw = (
        failed_login_bursts(events, config["failed_login_burst"])
        + unexpected_services(events, config["unexpected_service"])
        + protected_file_changes(events, config["protected_file_change"])
    )
    raw.sort(key=lambda a: (a["start"], a["rule"], a["subject"]))
    return [
        Alert(
            alert_id=f"ALR-{n:03d}",
            rule=a["rule"],
            start_utc=_iso(a["start"]),
            end_utc=_iso(a["end"]),
            subject=a["subject"],
            event_ids=a["event_ids"],
            observed=a["observed"],
            confidence=a["confidence"],
            status="unconfirmed",
        )
        for n, a in enumerate(raw, start=1)
    ]


def build_timeline(alerts: list[Alert], checks: list[dict]) -> list[dict]:
    """One ordered list of alerts and security checks, ordered by UTC time then ID."""
    entries = [
        {
            "time_utc": a.start_utc,
            "entry_type": "alert",
            "id": a.alert_id,
            "description": a.observed,
            "linked_ids": ";".join(a.event_ids),
            "confidence": a.confidence,
        }
        for a in alerts
    ]
    entries += [
        {
            "time_utc": _iso(c["timestamp_utc"]),
            "entry_type": "check",
            "id": c["check_id"],
            "description": f"{c['outcome']} on {c['asset_id']}",
            "linked_ids": c["evidence_id"],
            "confidence": "measured",
        }
        for c in checks
    ]
    entries.sort(key=lambda t: (t["time_utc"], t["entry_type"], t["id"]))
    return entries
