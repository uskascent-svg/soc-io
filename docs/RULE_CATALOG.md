# Rule catalog

SOC-IO combines deterministic event rules with bounded cross-event correlations. Rules are investigation leads, not proof of compromise. They have not been validated against a representative independently labelled dataset; no accuracy or coverage claim is made.

| Rule ID | Trigger | Default label | ATT&CK reference | Suggested analyst checks |
|---|---|---|---|---|
| SOCIO-AUTH-001 | At least five failed authentication/login events sharing source, user, and source IP within a 10-minute window | High | T1110 (Brute Force) | Verify source, time window, account context, MFA and subsequent successful logins |
| SOCIO-AUTH-002 | One source IP attempts authentication against at least five distinct accounts within a rolling 10-minute window | High | T1110.003 (Password Spraying) | Verify source, targeted accounts, successful logins and MFA outcomes |
| SOCIO-AUTH-003 | A successful authentication follows at least three failures for the same source, user and IP within 10 minutes | High | T1110 (Brute Force) | Verify successful login, MFA, session activity and endpoint context |
| SOCIO-PROC-001 | Process event contains `-enc `, `-EncodedCommand`, or `FromBase64String` marker | Medium | T1059 (Command and Scripting Interpreter) | Inspect parent/child process tree and authorized administration context |
| SOCIO-AV-001 | Event type is `malware`, `av_detection`, or `antivirus_detection` | High | Tactic-dependent | Review original vendor alert, host timeline and vendor-specific evidence |

## Limitations

- Authentication correlation requires normalized authentication events and a populated source IP.
- Password-spray detection uses a rolling 10-minute window and distinct non-empty usernames.
- Success-after-failure correlation is scoped to the same source, user and IP.
- Process marker matching is case-insensitive substring matching and can produce false positives.
- ATT&CK references describe relevant technique context; they do not prove technique execution.
- Severity is a rule label, not a probability or confidence score.
- No ML model is currently included. Statistical/anomaly detection requires a separately evaluated implementation and representative baseline data.
- A missing alert does not imply the absence of malicious activity.

## Change process

For each new or modified rule, include a stable rule ID, rationale, expected telemetry, ATT&CK mapping where appropriate, false-positive considerations, analyst guidance, and positive/negative regression tests. Document rule behavior changes in release notes.
