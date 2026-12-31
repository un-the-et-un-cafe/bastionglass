# G102 — Elapsed-time test coverage

31 Dec 2026 · Phase 1 · v0.1.97 · Observation only

## Measurements

Thirteen assertions in test_bastionglass.py exercise 15 cases because
the webhook and source/dot loops each run twice. On CPython 3.12.3,
pin the test process to CPU 0. In source order run the affected methods
once to warm up and five more times per condition. Record monotonic and
process CPU deltas around the original timed regions, excluding fixture
construction. Repeat with two busy Python processes on the same CPU.
Each cell gives minimum–maximum milliseconds over five runs. No extra
workers means no added busy loops, with other host activity uncontrolled.

First run with the three URL fixture corrections, before adding mocks.
The last three rows are a separate replay of the original suffix cases
while suite runs were also active. Compare those rows cautiously.

| Input | Wall, no extra workers | Wall, two workers | CPU, no extra workers | CPU, two workers |
|---|---:|---:|---:|---:|
| FTP URL | 36.22–39.85 | 101.38–110.96 | 36.19–39.81 | 35.37–37.34 |
| Mid–path token | 120.50–126.24 | 352.73–375.69 | 120.42–126.18 | 118.67–124.44 |
| Final token | 59.07–64.06 | 170.93–232.80 | 59.03–64.01 | 56.95–76.75 |
| Webhook sk | 108.42–112.88 | 315.56–375.79 | 108.42–112.83 | 105.56–118.47 |
| Webhook ghp | 110.19–119.31 | 333.23–359.86 | 110.15–119.30 | 111.21–119.38 |
| Source 2,000 | 18.45–19.58 | 53.79–59.97 | 18.42–19.54 | 18.10–18.85 |
| Source 8,000 | 73.82–77.67 | 214.74–223.32 | 73.80–77.65 | 71.29–74.26 |
| Explicit output | 61.11–82.82 | 189.58–199.27 | 61.08–78.57 | 62.61–67.47 |
| Remote HTTP | 58.51–67.42 | 171.83–180.41 | 58.47–67.38 | 57.83–60.43 |
| Remote FTP | 51.48–55.95 | 152.05–198.18 | 51.38–55.91 | 50.01–58.25 |
| Archive | 33.56–69.28 | 100.03–117.25 | 33.52–44.74 | 33.19–34.61 |
| Download pair | 14.59–15.40 | 43.96–47.62 | 14.56–15.38 | 13.94–15.50 |
| Download 128 files | 2.38–2.78 | 2.35–8.37 | 2.38–2.78 | 2.31–2.45 |
| Archive pair | 18.80–36.69 | 54.68–55.92 | 18.78–22.88 | 18.68–19.93 |
| Archive 128 files | 2.46–2.73 | 2.46–8.48 | 2.46–2.73 | 2.44–2.52 |
| Final token suffix | 1.82–4.15 | 1.73–63.64 | 1.82–2.26 | 1.73–1.87 |
| Webhook sk suffix | 9.24–73.88 | 30.04–91.23 | 9.23–9.81 | 8.89–9.52 |
| Webhook ghp suffix | 9.34–57.31 | 26.23–92.94 | 9.05–9.74 | 9.20–10.89 |

No measured case exceeded two seconds. During the separate replay of
all original cases the mid-path scan reached 1,187.17 ms wall and
147.74 ms CPU under contention. These samples demonstrate sensitivity,
without establishing a failure rate or a portable performance guarantee.

## Rotating audit and regression controls

- **Moderate test gap.** Multiplication bound only to the final byte
  literal in G52 and both G53 inputs. Each exercised one curl prefix.
  Keep those suffix stress cases and count 2,000 prefixes in each full
  fixture. Check the positive report caps at 1,000, malformed short
  tokens remain silent and both nonfinal webhook forms stay silent.
- **Low reliability risk.** All 13 original checks charged scheduler
  delays to in-memory scans. Keep the same two-second threshold on
  process CPU for each scan, including the old suffix cases. This still
  charges regex backtracking and Python loops, including the historical
  G25 cross-line retry class. It excludes sleeping and blocked time.
  Neither clock interrupts a hang. CPU speed, instrumentation and caches
  can still affect results. Keep the existing source/dot growth guard
  (fourfold input, less than sixfold CPU plus 10 ms).
- **Execution work.** For the nine execution assertion sites, require one
  dynamic execution pattern build and one full-text finditer call per
  file in order. A per-command or per-target rescan through this path
  breaks the count even if fast. A deliberately doubled scan verifies
  failure. Positive pairs, rejected near matches, missing executions,
  invalid UTF-8, oversized input and both 128-file manifests exercise
  the harness. Counts depend on the current name/root capture convention.
  They cannot see retries inside one regex, unrelated parsing or merge
  costs. The four URL sites likewise have no Python-visible regex step
  counter. Fixture counts establish workload only. CPU checks remain
  essential and passing these cases does not prove linear complexity.
- **Low residual risk.** G66 times a separate study-only archive variant
  with a wall clock. G103 tracks that case outside this file.

## Research and evidence dates

[OpenAI on indirect injection](https://openai.com/index/designing-agents-to-resist-prompt-injection/)
and [MCP security guidance](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
highlight untrusted instructions and downstream token misuse. The
[Axios downstream advisory](https://github.com/advisories/GHSA-658g-p7jg-wx5g)
shows how a transitive dependency can change risk.
[GitHub artifact attestations](https://github.blog/changelog/2025-02-18-recent-improvements-to-artifact-attestations/)
link artifacts to build workflows. Local hashes alone cannot establish
that provenance. Keep the existing phase gates and owner review for G8.
These examples establish no local exposure.

All four shipped runtime snapshots date to 8 Dec, age 23 days within
the inclusive 45-day window on 31 Dec. The separate OpenSSL pending
note was checked 30 Dec. Its planned release remains unverified here.
The Expat unresolved note is still dated 8 Dec. This was a date audit,
not a fresh vendor release or backport assessment. Review-required
exit 1 does not confirm a vulnerability.
