# G104 — Archive separator whitespace

31 Dec 2026 · Phase 1 · v0.1.99 · Observation only

## Process CPU measurement

On CPython 3.12.3, build N LF characters followed by `echo ok` outside
the timer. Exhaust the original command regex with list(finditer(...))
and, after the change, list(_archive_commands(text)). Check both return
no commands. Warm once per size and take the median of three calls
using time.process_time(), in milliseconds.

| LF count | G103 | G104 |
|---:|---:|---:|
| 1,000 | 42.19 | 0.075 |
| 2,000 | 147.23 | 0.136 |
| 4,000 | 607.32 | 0.279 |

## Why the skip preserves positions

The original alternative still runs first. On failure at a separator,
the fallback consumes that separator and the following nonempty run of
Python regex whitespace. Inside the run only CR and LF can start another
alternative. Each would try the same first non-whitespace character,
since neither a path nor a command can begin with whitespace. Backtracking
to an earlier whitespace character cannot help. The next non-whitespace
character stays available, including a new separator or a word-boundary
sudo. The original string and offsets are retained. G41 and G43 share
the iterator that discards fallback matches before parsing.

Five tests compare whole and command spans across 350 combinations,
check resumption and parser silence, compare local and split reports
against the old pattern, and check a 16,384-character failed run takes
one skip under a two-second CPU budget. Timing is host-dependent and
covers this shape only. No whole-scanner complexity bound follows.

## Code-path audit and research

[OpenAI’s sandbox overview](https://openai.com/index/inside-the-codex-sandbox/)
describes filesystem and network limits and how another tool can later
load a workspace dependency. Here even reading text without executing
it can consume CPU.

The separate _SPLIT_DOWNLOAD_RE has two whitespace repetitions around
an optional equals sign. One process CPU sample per size for search on
`curl -o` followed by 1,000, 2,000 and 4,000 spaces and then `!` took
41, 161 and 850 ms respectively, with no match. G105 should check this
independently. No download handling or permissions changed.
