# Benign regression fixtures

Realistic scripts that must scan clean — a false-positive guard for the
growing rule set (G18, 30 Nov 2026). The regression test in
`tests/test_bastionglass.py` (`BenignRegression`) scans the fixture scripts in
this directory (`.sh`/`.py` files, not this README)
through the real `scan()` path and asserts zero findings, so a rule change
that starts flagging ordinary tooling fails here first. A negative control
in the same test proves the guard is sensitive: a known-bad one-liner
(`curl … | sh`) in the same scan path still fires its rule.

## Contents

| File | Benign shape it pins |
|---|---|
| `b01-decode-cert-to-file.sh` | Base64 decode of certificate material, written to a file, never executed. |
| `b02-decode-config-pipeline.sh` | Base64 decode of config material piped only to local tools (`grep`, `jq`). |
| `b03-download-release.sh` | Ordinary `curl` downloads saved to files, checksum-verified before use. |
| `b04-download-then-run.sh` | Download to a file, then run as a separate step — the deliberate G9 scope limit (corpus n11): the pipe-to-shell rule fires only on a direct pipe. Recorded here as a regression case, **not** as a claim that download-then-run is safe. |
| `b05-local-env-inspection.sh` | Local environment inspection (`env \| grep`, `printenv`, `cat .env \| head`) — values never sent to a network tool. |
| `b06-fetch-json.py` | HTTPS fetch with library-default verification, one field read locally. |
| `b07-run-local-tool.py` | Local subprocess with `shell=False`. |
| `b08-rotate-logs.sh` | Plain local log rotation; no network, no decoding, no execution. |
| `b09-decode-config.py` | Base64 decode of config material parsed as JSON, never executed. |

## What a clean scan here means — and does not mean

A clean scan means the nine shipped rules behave as labeled on these nine
realistic scripts; it is not a safety claim about any of the shapes. In
particular, `b04` is unflagged by design (the rule's documented scope
limit), and `b01`/`b02`/`b09` decode material whose content the scanner
never inspects. The set guards against false positives; the labeled
evaluation corpora in `corpus/v1/`–`corpus/v4/` measure precision/recall.

## Rules for changing the set

- Every value is synthetic (`example.invalid`, synthetic paths). Never put
  a real credential, token, key or host in a fixture.
- Adding a rule means checking this set still scans clean, and adding a
  benign lookalike here when the new rule has one.
- A fixture that starts firing must be fixed by narrowing the rule or by
  documenting the new scope — never by quietly deleting the fixture.
- Files must stay UTF-8 with no NUL byte, under the per-file size cap, and
  use only allowed suffixes (`.sh`, `.py` here), or the scan rejects them
  and the regression test fails.
