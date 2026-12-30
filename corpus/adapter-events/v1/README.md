# Adapter events v1

Run `PYTHONPATH=tests python3 -m unittest test_g69 -v` from the repository root.
This separate series exercises the synthetic summary. The source corpus
evaluator accepts source fixtures only. No adapter input is added to the CLI.

G69 hand-authored the labels on 30 Dec 2026 to probe transport fidelity
and intentional provider errors. Each cases.json row gives a name, ordered
overrides of the base event, independently assigned expected claims and
expected processing reason. Repeat expands identical events. Oversize pads
valid JSON to 65,537 bytes. A and B are invented rule IDs. The unsupported
claim deliberately duplicates positive-b with different ground truth.
Missing-claim represents an omission by the provider.

Each document contributes one binary decision per ID. An unavailable or
suppressed claim counts as absent, even when suppression is required.
All ten reasons match. Claim sets match 4/10. The extra is unsupported-claim
(B). Misses are missing-claim, forbidden and cap (A), disabled and oversize
(B). One event was dropped over cap, five were rejected for forbidden keys
and one was skipped after disable. Two documents were invalid.

| Rule | TP | FP | FN | TN | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- |
| A | 1 | 0 | 3 | 6 | 1 | 1/4 |
| B | 1 | 1 | 2 | 6 | 1/2 | 1/3 |
| Micro | 2 | 1 | 5 | 12 | 2/3 | 2/7 |

forbidden.json freezes the 40 recognized keys from G19 for a separate
privacy test. Each appears at event and document level, lowercase with a
marker and uppercase with null. The test checks exact serialized report
contents after decoding and fails on vocabulary drift. These 160 probes
are excluded from scoring. No samples come from users or deployed adapters.
These scores measure this deliberately fault-heavy mix only. Neither
provider truthfulness nor unrestricted text in allowed IDs can be verified
by schema validation.
