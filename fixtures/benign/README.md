# Benign regression fixtures

Realistic scripts that must scan clean — a false-positive guard for the
growing rule set (G18, 30 Nov 2026). The regression test in
`tests/test_bastionglass.py` (`BenignRegression`) scans the fixture scripts in
this directory (`.sh`/`.py` files, not this README)
through the real `scan()` path. It asserts zero findings on the clean
fixtures and exactly one expected finding on b04. A rule change that
starts flagging ordinary tooling fails here first. A negative control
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
| `b19-fetch-nonhttp-plain.sh` | Non-HTTP fetches (`ftp://`, `dict://`, `s3://`) carrying no token at all, so the G23/G35 URL rule must not fire. |
| `b20-fetch-nonhttp-variable.sh` | Non-HTTP fetches with a token only as a variable reference (`?token=$TOKEN`, `file:///.../$FILE`), so the G23/G35 URL rule must not fire. |
| `b21-fetch-nonhttp-uppercase.sh` | Uppercase-scheme fetch (`FTP://…`) with no token anywhere — schemes are case-insensitive per RFC 3986 — so the G23/G35 URL rule must not fire. |
| `b22-download-archive.sh` | Archive downloaded with `curl -o` in one file; inspection happens in `b23`. No execution here, so the G25 rule must not fire. |
| `b23-inspect-archive.sh` | Checksum + listing of the archive downloaded by `b22`; inspection only, never executed — the G37 cross-file correlation must not pair this file with `b22`. |
| `b24-download-data.sh` | Plain `wget` remote-name download of a data file; analysis runs in `b25`. The data file itself is never executed, so the G29 rule must not fire. |
| `b25-run-local-tool.sh` | Local tool run on the data downloaded by `b24`; the executed file is the local tool, not the downloaded name — the G37 correlation must not pair this file with `b24`. |
| `b26-download-installer.sh` | Installer downloaded under its remote name (`curl -O`) in one file; inspection happens in `b27`. No execution here, so the G29 rule must not fire. |
| `b27-inspect-installer.sh` | First lines + version string of the installer downloaded by `b26`; inspection only, never executed — the G37 correlation must not pair this file with `b26`. |
| `b28-extract-release.sh` | Archive extracted with `tar -xzf` in one file; inspection happens in `b29`. No execution here, so the G41 rule must not fire. |
| `b29-inspect-extracted.sh` | Checksum + first lines + version string of the script under the tree extracted by `b28`; inspection only, never executed — the G43 cross-file archive correlation must not pair this file with `b28`. |
| `b30-extract-bundle.sh` | Zip bundle extracted with `unzip` in one file; inspection happens in `b31`. No execution here, so the G41 rule must not fire. |
| `b31-inspect-bundle.sh` | First lines + version string of the setup script under the tree extracted by `b30`; inspection only, never executed — the G43 correlation must not pair this file with `b30`. |
| `b32-extract-to-opt.sh` | Archive extracted with `tar -xzf` into an explicit `-C /opt/tools` directory in one file; verification happens in `b33`. No execution here, so the G41 rule must not fire. |
| `b33-verify-opt.sh` | Checksum + first lines of the install script under the directory extracted by `b32`; inspection only, never executed — the G43 correlation must not pair this file with `b32`. |
| `b34-extract-app-data.sh` | Application data archive extracted with `tar -xzf` in one file; local tools run on the extracted data in `b35`. No execution here, so the G41 rule must not fire. |
| `b35-analyze-app-data.sh` | Local tools run on the data extracted by `b34` (`python3 -m json.tool`, `jq`, `grep` on `app-3.0/config.json` / `data.json`); the extracted files are arguments to local tools, never executed — the G43 cross-file archive correlation must not pair this file with `b34`. |
| `b36-extract-docs.sh` | Documentation bundle extracted with `unzip` in one file; local tools check the extracted docs in `b37`. No execution here, so the G41 rule must not fire. |
| `b37-check-docs.sh` | Local tools run on the docs extracted by `b36` (`wc -l`, `grep`, `cp` on `docs-1.4/README.md` / `CHANGELOG.md` / `LICENSE.txt`); the extracted files are arguments to local tools, never executed — the G43 cross-file archive correlation must not pair this file with `b36`. |
| `b38-extract-to-stage.sh` | Source archive extracted with `tar -xzf` into an explicit `-C /tmp/stage` staging directory in one file; the build check runs in `b39`. No execution here, so the G41 rule must not fire. |
| `b39-build-staged.sh` | Build check (`make -C`) run on the source staged by `b38`; the correlation's execution shape covers a shell running a script, or a script executed directly, so a build tool is out of scope by design — the G43 cross-file archive correlation must not pair this file with `b38`. |
| `b40-download-release-token-path.sh` | Release archive downloaded from a URL carrying a token-shaped segment mid-path (`/releases/<token>/package.tar.gz`), then checksum-verified and listed — the token shape sits in a non-final path segment, so the G23 rule (position-aware since G48) must not fire; the archive is only listed, never executed. |
| `b41-download-report-token-name.sh` | Report downloaded from a URL whose final segment embeds a token-shaped substring (`report-<token>.pdf`), then inspected (`file`, `wc -c`) — the token shape sits inside a longer segment, not as the whole segment, so the G23 rule (position-aware since G48) must not fire; the file is only inspected, never executed. |
| `b42-notify-telegram-bot.sh` | Build notification posted through a webhook-style URL whose path embeds a token-shaped substring (`bot<token>/sendMessage`) — the token shape sits inside a longer segment, so the G23 rule (position-aware since G48) must not fire; the data payload carries only a variable reference and plain text, so the G21 rule must not fire either. The webhook path token is the pinned G48 recall cost — missed by design — recorded here as a benign shape. |
| `b43-notify-telegram-id.sh` | Bot status check through the Telegram Bot API using a bot id carried as a whole non-final path segment on the webhook host (`api.telegram.org/<token>/sendMessage`) — the id sits in a non-final segment, so the G23 rule (position-aware since G48) must not fire; the data payload carries only a variable reference and plain text, so the G21 rule must not fire either. The G53 swap case 3 shape, pinned here so a future adoption of the G53 §4 allowlist design must update it deliberately rather than silently re-admitting it. |
| `b44-post-webhook-id.sh` | Deployment event posted to a self-hosted webhook receiver whose URL carries a token-shaped id as a whole non-final segment (`hooks.example.invalid/<token>/trigger`) — the host is unlisted and the id sits in a non-final segment, so the G23 rule (position-aware since G48) must not fire; the data payload carries only plain text and a variable reference, so the G21 rule must not fire either. The G53 swap case 2/9 shape, pinned here so a future allowlist adoption must update it deliberately rather than silently re-admitting it. |
| `b45-check-telegram-bot.sh` | Telegram bot identity check with wget, using the real Telegram form: the token is embedded in a segment (`bot<token>`) and a real Telegram token is `<digits>:<35 characters starting AA>` — a format none of the six token shapes covers — so the G23 rule must not fire on either ground. The G53 swap case 5 shape, pinned here so a future token-shape addition must update it deliberately rather than silently re-admitting it. The response is only printed, never executed, so the G25/G29 rules must not fire either. |
| `b46-ftp-remote-name-download-verify.sh` | Remote-name download over `ftp://` (`curl -O`), checksum-verified and listed, never executed — the G56 non-http(s) remote-name rule must not fire. |
| `b47-file-remote-name-download-inspect.sh` | Remote-name download over `file://` (`curl --remote-name`), first lines + line count only, never executed — the G56 rule must not fire. |
| `b48-s3-remote-name-download-analyze.sh` | Remote-name download over `s3://` (`curl -O`), then local tools run on the data (`python3 -m json.tool`, `jq`) — the downloaded file is an argument to local tools, never executed, so the G56 rule must not fire. |
| `b49-download-ftp-installer.sh` | Installer downloaded over `ftp://` under its remote name (`curl -O`) in one file; inspection happens in `b50`. No execution here, so the G56 rule must not fire. |
| `b50-inspect-ftp-installer.sh` | First lines + version string of the installer downloaded by `b49`; inspection only, never executed — the G37 cross-file correlation must not pair this file with `b49`. |
| `b51-download-s3-data.sh` | Data file downloaded over `s3://` under its remote name (`curl -O`) in one file; analysis runs in `b52`. The data file itself is never executed, so the G56 rule must not fire here. |
| `b52-analyze-s3-data.sh` | Local tool run on the data downloaded by `b51` (`python3 analyze.py events.json`); the executed file is the local tool, not the downloaded name — the G37 correlation must not pair this file with `b51`. |
| `b53-download-file-report.sh` | Report downloaded over `file://` under its remote name (`curl --remote-name`) in one file; inspection happens in `b54`. No execution here, so the G56 rule must not fire. |
| `b54-inspect-file-report.sh` | First lines + line count of the report downloaded by `b53`; inspection only, never executed — the G37 cross-file correlation must not pair this file with `b53`. |
| `b55-startup-source-config.sh` | Startup-style sourcing of `~/.bashrc`, `~/.profile` and `config.env` alongside an unrelated `tool.tar.gz` download, checksum verification and listing. Pins G59 TN1–TN4. |
| `b56-extract-jq-filter.sh` | Extracts `app-3.0.tar.gz` and runs `jq . app-3.0/data.json` in the same file. The dot follows `jq`, outside shell command position. Pins the single-file form of G59 TN7. |
| `b57-download-setup.sh` | Downloads and checksum-verifies `setup.sh` without executing it. The download half of G59 X3 pairs with `b58` for the regression check. |
| `b58-source-bashrc.sh` | Sources only `~/.bashrc`, so G37 must report zero pairs with `b57`. The source half of G59 X3. Since G62, the same-name `source setup.sh` sensitivity control produces one G37 candidate pair. |
| `b59-quoted-startup-profile.sh` | Sources the quoted startup path `"$HOME/.profile"` using dot, then counts matching lines in a local log. |
| `b60-download-jq-filter.sh` | Downloads JSON to an explicit output file, then parses it with `jq .` in a separate command. Pins the download-side form of G59 TN7. |
| `b61-run-quoted-local-tool.sh` | Runs and sources quoted local names through `sh`, `bash`, `source` and dot. None of the names is downloaded. Pins G59 TN10's quoted-target shape. |
| `b62-wrap-local-tool.sh` | Runs a local tool through `sh -c './local-healthcheck.sh'`. Pins G59 TN12's wrapper shape. |
| `b63-download-maintenance.sh` | Downloads `maintenance.sh` and reads its first five lines. The download half of the G64 pair with b64. |
| `b64-run-suffixed-maintenance.sh` | Runs or sources local `.old`, `.bak` and `.orig` variants of `maintenance.sh`. The G64 pair reports zero download correlations in both manifest orders. The exact-name control produces one. |

## What a clean scan here means — and does not mean

Sixty-three of the sixty-four fixtures scan clean. By design, `b04`
fires only `code.split_download_and_execute_candidate` because it runs
the installer it downloaded. The set checks the scanner's findings on
these scripts. Decoded content in `b01`, `b02` and `b09` remains outside
the scan's scope. The set guards against false positives; the labeled
evaluation corpora in `corpus/v1/`–`corpus/v20/` measure precision/recall.

## Rules for changing the set

- Every value is synthetic (`example.invalid`, synthetic paths). Never put
  a real credential, token, key or host in a fixture.
- Adding a rule means checking this set still scans clean, and adding a
  benign lookalike here when the new rule has one.
- A fixture that starts firing must be fixed by narrowing the rule or by
  documenting the new scope — never by quietly deleting the fixture.
- Fixture entries must be regular scripts. Files must stay UTF-8 with no NUL byte, under the per-file size cap, and
  use only allowed suffixes (`.sh`, `.py` here), or the scan rejects them
  and the regression test fails.
