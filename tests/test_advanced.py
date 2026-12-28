import unittest

from socio.engine import analyze, parse_event


def row(event_id, minute, user, outcome, ip="198.51.100.8"):
    return {
        "event_id": event_id,
        "timestamp": f"2026-10-17T08:{minute:02d}:00Z",
        "source": "lab-auth",
        "event_type": "authentication",
        "user": user,
        "src_ip": ip,
        "outcome": outcome,
    }


class CorrelationRuleTests(unittest.TestCase):
    def test_password_spray_across_five_accounts(self):
        events = [
            parse_event(row(f"f{i}", i, f"user{i}", "failure"), i + 1)
            for i in range(5)
        ]
        rules = {alert.rule_id for alert in analyze(events)}
        self.assertIn("SOCIO-AUTH-002", rules)

    def test_password_spray_requires_distinct_accounts(self):
        events = [
            parse_event(row(f"f{i}", i, "same-user", "failure"), i + 1)
            for i in range(5)
        ]
        rules = {alert.rule_id for alert in analyze(events)}
        self.assertNotIn("SOCIO-AUTH-002", rules)

    def test_success_after_three_failures_correlates(self):
        events = [
            parse_event(row("f1", 0, "alice", "failure"), 1),
            parse_event(row("f2", 1, "alice", "failure"), 2),
            parse_event(row("f3", 2, "alice", "failure"), 3),
            parse_event(row("s1", 4, "alice", "success"), 4),
        ]
        rules = {alert.rule_id for alert in analyze(events)}
        self.assertIn("SOCIO-AUTH-003", rules)

    def test_success_after_failures_outside_window_does_not_correlate(self):
        events = [
            parse_event(row("f1", 0, "alice", "failure"), 1),
            parse_event(row("f2", 1, "alice", "failure"), 2),
            parse_event(row("f3", 2, "alice", "failure"), 3),
            parse_event(row("s1", 20, "alice", "success"), 4),
        ]
        rules = {alert.rule_id for alert in analyze(events)}
        self.assertNotIn("SOCIO-AUTH-003", rules)


if __name__ == "__main__":
    unittest.main()
