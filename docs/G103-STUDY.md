# G103 — Archive study resource coverage

31 Dec 2026 · Phase 1 · v0.1.98 · Observation only

## Wrapper measurement

On CPython 3.12.3 pin the process to CPU 0. Apply the G68 study-only
command pattern in test_g66_archive_path_coverage.py. Use its 64,025-byte
ASCII fixture with 2,000 time-wrapped tar commands and one execution.
Measure the original inspect_source call through findings retrieval,
excluding construction and without parser instrumentation. Warm once
per condition and record five more calls. Repeat with two busy Python
processes sharing CPU 0. Other host activity was uncontrolled.

| Added workers | Monotonic ms, min–max | Process CPU ms, min–max |
|---|---:|---:|
| 0 | 62.55–131.40 | 44.68–58.08 |
| 2 | 136.02–222.84 | 46.05–55.62 |

Every scan returned one finding. No two-second failure was observed.
The revised test budgets two seconds of process CPU including the
counter. It checks the archive rule and all 2,000 ordered parser spans,
each excluding the wrapper and newline. A repeated scan fails the span
check. Listing and missing-operand commands each parse once without a
finding. Echo text bypasses parsing. The G68 UTF-8 and size checks remain.

Spans constrain calls and input ranges on this fixture. They cannot
count internal parser loops or regex retries. CPU still covers those
costs but varies by machine and excludes blocked time. Neither check
interrupts a hang or establishes a general complexity bound.

## Threat-model audit and research

[OpenAI’s sandbox overview](https://openai.com/index/inside-the-codex-sandbox/)
describes workspace and network limits and the risk of locally modified
dependencies. [GitHub’s coding agent overview](https://github.blog/news-insights/product-news/github-copilot-meet-the-new-coding-agent/)
describes restricted internet access and workflow approval. Even without
executing workspace commands, reading selected text can consume local CPU.

The shipped archive matcher allows whitespace after separators to span
further newlines. Multiple starting positions can revisit the same run
before any parser call. In one isolated process CPU sample per size,
exhausting _ARCHIVE_COMMAND_RE.finditer on 500, 1,000 and 2,000 newlines
followed by echo returned no matches and took 6.16, 24.36 and 99.22 ms.
This challenges the source comment's linearity assumption. These are
matcher samples only. G104 tracks growth and compatibility checks.
No runtime matcher, permissions, baseline or trust boundary changed.
