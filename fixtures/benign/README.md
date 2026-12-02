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
| `b04-download-then-run.sh` | Download to a file, then run that same file as a separate step — the deliberate G9 scope limit (corpus n11) that the G25 split-download-and-execute rule closes: this shape now fires `code.split_download_and_execute_candidate` by design (see the regression test, which asserts exactly that one firing). It is kept here as the documented detection case, **not** as a claim that download-then-run is safe. |
| `b05-local-env-inspection.sh` | Local environment inspection (`env \| grep`, `printenv`, `cat .env \| head`) — values never sent to a network tool. |
| `b06-fetch-json.py` | HTTPS fetch with library-default verification, one field read locally. |
| `b07-run-local-tool.py` | Local subprocess with `shell=False`. |
| `b08-rotate-logs.sh` | Plain local log rotation; no network, no decoding, no execution. |
| `b09-decode-config.py` | Base64 decode of config material parsed as JSON, never executed. |
| `b10-remote-name-download-inspect.sh` | Remote-name download (`curl -O`) that is only inspected (listed, checksummed) — never executed, so the G29 rule must not fire. |
| `b11-remote-name-download-verify.sh` | Plain `wget` remote-name download, checksum-verified and listed, never executed. |
| `b12-auth-header-variable.sh` | `Authorization`/`Cookie` headers carrying variable references, never a literal token, so the G23 rule must not fire. |
| `b13-other-header-variable.sh` | Tokens under other header names (`X-Api-Key`, `X-Custom-Auth`) as variable references, so the G27 rule must not fire. |
| `b14-post-variable-payload.sh` | `curl -d` payload with variable references only, never a literal token shape, so the G21 rule must not fire. |
| `b15-diagnostic-headers.sh` | Diagnostics headers with plain non-token values (a request id, an accept type) — no literal token shape anywhere. |
| `b16-post-plain-json.sh` | Plain JSON `curl -d` payload with no credential value at all. |
| `b17-wget-header-variable.sh` | `wget` fetch with an `Authorization` header from a variable, saved under the remote name and only inspected. |
| `b18-fetch-with-header.py` | Library fetch (`urllib.request`) with a variable-derived `Authorization` header — the header rules match curl/wget invocations only. |

## What a clean scan here means — and does not mean

Seventeen of the eighteen fixtures scan clean; `b04` fires exactly one rule by
design (see the table above) — that is the documented new scope of the
G25 rule, not a false positive. A scan of this set is a check that the
fourteen shipped rules behave as labeled on these eighteen realistic scripts;
it is not a safety claim about any of the shapes. In particular,
`b01`/`b02`/`b09` decode material whose content the scanner
never inspects. The set guards against false positives; the labeled
evaluation corpora in `corpus/v1/`–`corpus/v10/` measure precision/recall.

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
