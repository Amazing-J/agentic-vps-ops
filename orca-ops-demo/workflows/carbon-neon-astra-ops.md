# Carbon → Neon → Astra

Use this workflow for planned changes. Handle a routine read in the main session. Only the coordinator delegates. Workers use English for every message, return results to the coordinator and do not launch other workers.

| Stage | Orca routing | Deliverable | Gate |
| --- | --- | --- | --- |
| Plan | Carbon, `antigravity` / `gemini-4-carbon`, high | Read-only scope, hypotheses, dependencies, test cases, recovery path | No secrets or changes |
| Review | Neon, `antigravity` / `gemini-4-neon`, high | Challenge assumptions, name evidence required for each claim, set stop conditions | Owner approval recorded for each mutation |
| Execute | Astra, `codex` / `gpt-6.3-astra`, high | Work only within the approved boundary, report tests and residual risks | One writer per service, no silent scope changes |
| Verify | Reuse Neon | Independently reproduce checks, compare evidence against the plan, request precise corrections | Recheck corrections before acceptance |

If the requested model is unavailable, report the gap. A scope change returns to planning and review. Keep model access separate from server access. Prefer sanitized fixtures and have the authorized operator run privileged checks.

## Example handoff

**Carbon** — Explain why a healthy service can coexist with failed E2E probes. Plan a seven-day comparison of router events, direct connectivity, child health, verified exit and host metrics. Include a case where a stale sample looks healthy.

**Neon** — Require comparable time windows, actual sample ages, separate IPv4 and IPv6 results, a counter-reset case, and a control showing healthy Xray with asymmetric ingress. Reject attribution based only on a ratio.

**Astra** — Reproduce with synthetic counters and offline monitor tests. Record exact test commands and counts, affected files, rollback triggers and anything untested. Changes to live services, secrets or firewall rules are outside this example.

**Neon** — Re-run the failing case and the regression suite. Verify that labels contain no sensitive data and an unavailable source remains unknown. Return pass or a reproducible gap. The coordinator sends the owner one final report.
