"""Cross-event correlation rules for SOC-IO.

These are deterministic, explainable heuristics. They are not ML models and
must be validated against representative, independently labelled telemetry.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from socio.engine import Event, _make_alert


def analyze_correlations(events: list[Event]):
    """Return alerts from bounded authentication correlations."""
    alerts = []
    auth = [
        event for event in events
        if event.event_type in {"authentication", "login", "auth"}
        and event.src_ip
    ]

    # Password spraying: one source IP attempts multiple distinct accounts.
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in auth:
        if event.outcome in {"failure", "failed", "denied"}:
            by_ip[event.src_ip].append(event)

    for ip, failures in by_ip.items():
        failures.sort(key=lambda item: item.timestamp)
        left = 0
        for right, current in enumerate(failures):
            while current.timestamp - failures[left].timestamp > timedelta(minutes=10):
                left += 1
            window = failures[left:right + 1]
            users = {item.user for item in window if item.user and item.user != "unknown"}
            if len(users) >= 5:
                evidence = []
                seen = set()
                for item in window:
                    key = (item.source, item.event_id)
                    if key not in seen:
                        seen.add(key)
                        evidence.append(item)
                alerts.append(_make_alert(
                    "SOCIO-AUTH-002",
                    "Possible password-spraying activity",
                    "high",
                    f"One source IP attempted authentication against {len(users)} distinct accounts within a 10-minute window. ATT&CK: T1110.003 (Password Spraying).",
                    evidence[:20],
                    (
                        "Verify the source IP and authentication provider context.",
                        "Review targeted accounts for successful logins and MFA outcomes.",
                        "Escalate through the approved incident-response process; do not block automatically.",
                    ),
                ))
                break

    # Repeated failures followed by a success for the same account and source.
    groups: dict[tuple[str, str, str], list[Event]] = defaultdict(list)
    for event in auth:
        groups[(event.source, event.user, event.src_ip)].append(event)

    for (source, user, ip), rows in groups.items():
        rows.sort(key=lambda item: item.timestamp)
        failures: list[Event] = []
        for event in rows:
            if event.outcome in {"failure", "failed", "denied"}:
                failures.append(event)
                continue
            if event.outcome in {"success", "succeeded", "allowed"} and len(failures) >= 3:
                window = [item for item in failures if
                          timedelta(0) <= event.timestamp - item.timestamp <= timedelta(minutes=10)]
                if len(window) >= 3:
                    alerts.append(_make_alert(
                        "SOCIO-AUTH-003",
                        "Successful login after repeated failures",
                        "high",
                        f"A successful authentication followed {len(window)} failures for {user} from {ip} in source {source}. Investigate possible credential guessing. ATT&CK: T1110.",
                        window[-19:] + [event],
                        (
                            "Verify whether the successful login was expected and MFA-protected.",
                            "Review session activity and endpoint context after authentication.",
                            "Contact the account owner using an established channel if suspicious.",
                        ),
                    ))
                failures = []
    return alerts
