# G88 — Archive suffix comparison

30 Dec 2026 · Phase 1 · v0.1.83 · Observation only

## Measurements before and after adoption

On CPython 3.12.3 build each ASCII file as
`"unzip !" + "A" * 262129 + tail` without a newline. The leading
exclamation mark deliberately fails plain-root validation after stem
selection, isolating comparison from large execution regexes. Prebuild
the 262,138-character argument. Warm each helper once, start tracemalloc,
retain one result, read get_traced_memory()[1] and stop tracing.

| Tail | Old helper peak bytes | New helper peak bytes |
|---|---:|---:|
| .TAR.BZ2 | 524,430 | 262,300 |
| .unknown | 262,227 | 98 |

For each tail, swap the v0.1.82 helper and candidate into the same
scanner with a call counter. Sixteen distinct files of 262,144 bytes
fill MAX_TOTAL_BYTES (4,194,304). Each complete scan made 32 calls
on the full argument, one per file in G41 and again in G43. Reports
matched after removing observed_at.

Measure sys.getsizeof on the lowercase result separately. For either
tail the comparison went from 262,138 to eight input characters,
262,179 to 49 lowercase string bytes per call and 8,389,728 to 1,568
cumulative bytes per scan (size times calls). These totals include
headers and exclude the new eight-character input slice, another 49
bytes per call. Peaks include the slice and any returned stem. A match
still copies the original stem. Neither pass retains the comparison
string. These synthetic measurements establish no RSS, whole-scan
peak, typical input distribution or speed improvement.

## Equivalence and decision

Adopt one lowercase window of maximum suffix length, currently eight.
In this runtime's Unicode 15.0 data, enumerating chr(i).lower() through
sys.maxunicode found no deletions and only U+0130 expanded (i plus
combining dot). Thus eight input characters supply at least eight
output characters, and shorter names are compared in full. Cutting
the left context can affect the default
[final sigma mapping](https://www.unicode.org/Public/15.0.0/ucd/SpecialCasing.txt).
Both forms occupy one character and neither matches any ASCII suffix
character. Consequently every endswith decision is identical, even
when the lowercase strings differ. Locale-specific mappings do not
apply to str.lower(). Revisit this argument if suffixes become
non-ASCII or default casing gains other contextual rules.

Keep the ordered loop, first match and original basename slice by
literal suffix length. No lowered offsets, normalization or casefolding
enter the result. Unknown names keep the original basename. Directory
precedence and plain-root validation are unchanged.

Five tests in tests/test_g88.py compare against full lowering, force
overlapping suffixes, check malformed roots and case-sensitive local
and split reports, and instrument lowercase lengths through both passes
at the scan limit with an over-limit file control.

## Research and rotating audit

[VS Code agent safety guidance](https://code.visualstudio.com/docs/agents/concepts/trust-and-safety)
distinguishes terminal sandboxing from permissions for other tools.
Workspace text still deserves bounded processing in the scanner itself.
No commands from fixtures were executed and no isolation was added.

G41 stores matches and root tuples. G43 deduplicates roots after parsing.
Before either step, the short-option branch copies token[1:] even for
an immediate unzip list-mode rejection. For example, a file filled by
`"unzip -l" + "a" * 262136` creates a 262,137-character slice solely
for membership checks. G89 queues that separate measurement. Option
handling is unchanged here.

Swapping helpers also reproduced identical v1–v20 evaluate_corpus
mismatch lists, including 15 existing v20 mismatches. Scanning the
64 sorted benign fixtures gave identical reports excluding observed_at,
with one local finding and both correlation blocks unchanged.
