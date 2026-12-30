# G73 — Remote-name download forms

30 Dec 2026 · Phase 1 · v0.1.68 · **All deferred**

## Method and swaps

Run `python3 -m unittest discover -s tests -p test_g73.py`.
A test-only probe merges line-leading curl URL tokens with the shipped
download matches in offset order, retaining G29 filename derivation,
execution matching and G37 correlation. It accepts bare literal URLs,
one per command except for the all form. It deliberately tries the URL
name for -OJ to measure the consequences of that assumption. No transfer
or shell execution occurs.

| Probe | Same-name text | Counterexample |
|---|---|---|
| `-OJ` | run.sh candidate | A response naming other.sh makes run.sh a false join and other.sh a miss for identical download bytes. |
| `--remote-name-all` | Either first or second URL can supply the executed name | A here-document containing the command creates a spurious download. |
| `-O -L`, `--remote-name --silent -L` | Both produce run.sh candidates | Commented or quoted shell examples create spurious executions. |

For all four spellings the probe joins the same name and rejects a
different name both within and across files. Reversal within a file,
download alone, echoed, quoted and commented download lines stay quiet.
A mixed explicit `-o local` example yields G25 only. Missing URL, host
only, trailing slash, encoded basename, variable URL, host or name yield
no candidate in these swaps. These are narrow literal controls. Arbitrary
option arguments, output overrides and curl configuration are unresolved.

All four also fire on **both** a comment containing `sh run.sh` and
`echo 'sh run.sh here'` after a real fetch, including split files.
All four fire on a here-document download example followed by a local
launch. These benign false positives veto adoption even where the URL
name looks unambiguous. The [curl manual](https://curl.se/docs/manpage.html#-J)
also allows Content-Disposition to decide the name. A same-text hit
for -OJ is conditional and cannot be counted as verified file identity.

## Frozen results

The combined probe adds exactly **n46-curl-remote-name-all** in each
of v9–v20. No differences in v1–v8, no removals or other changes.
The frozen negative downloads a.sh and b.sh then runs a.sh. Its expected
list is empty and the probe reports only
`code.split_download_and_execute_remote_name_candidate`. This measures
the old scope boundary. Neither -OJ nor intervening options contributed
a mismatch change. The table lists shipped sets by unique ID prefix.
Add n46 to every row from v9 onward for the prototype.

| Version | Shipped |
|---|---|
| 1, 10–11 | none |
| 2–4 | n11 |
| 5 | n11, n25 |
| 6 | n11, n29 |
| 7 | n29, n35 |
| 8 | n35, n40 |
| 9 | n40 |
| 12–16 | n64 |
| 17 | n64, n87–n96 |
| 18–19 | n87–n96 |
| 20 | n87–n96, n127–n129, p115–p116 |

Earlier labels predate explicit output (n11), credential coverage
(n25, n29, n40), remote names (n35) and non-HTTP correlation (n64).
Later differences are resource IDs (n87–n96, n127–n128), a comment
separator (n129) and archive plus signs (p115–p116). All 64 benign
fixture finding lists were unchanged, only b04 flagged, zero G37 pairs.
Parity alone supplies no positive evidence for these additions.

## Bounds and adoption gate

At 512 / 1,024 / 2,048 identical downloads with one final execution,
minimum process CPU milliseconds over three local G29 matcher runs were
7.27 / 10.60 / 21.09 (-OJ), 6.76 / 12.77 / 25.36 (all),
5.88 / 10.93 / 22.26 (-O -L) and 11.84 / 14.11 / 29.58 (long).
Tests require exactly one token per line, no hit without execution and
one joined hit under the file cap. Tokenization walks disjoint lines.
These samples do not prove general linear time. With N downloads of A,
one of B and N launches of B, the existing merge repeatedly copies and
searches N executions for each A. G74 will measure that quadratic case.

Reopen literal options and all-URL handling only with bounded operand
and output mapping, quote/comment/here-document controls at both sites,
G25 exclusivity, scan and correlation tests, adversarial scaling,
unchanged benign results and explained frozen deltas. Require independent
evidence of the saved name for -J. No header collection is authorized.
Retain candidate-only wording and Phase 1 threat-model review.
