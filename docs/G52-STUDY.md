# G52 — Whole-final-segment residual study

Study record for the G48 §6 residual (2 Dec 2026, v0.1.48). The
milestone's condition was: implement a narrowing only if all sixteen
corpora re-measure with exactly their documented mismatch sets and no
documented detection is lost; otherwise record the study and keep the
current rule. The measurement below shows no context the tool already
observes separates the two classes, so **no narrowing is implemented
and the rule is unchanged**.

## 1. The residual under study

Since G48 the URL alternative fires on a token-shaped string as the
whole final path segment (`https://example.invalid/<token>` is the
pinned G23 unit-test shape, corpus p79). A benign final-segment id —
a resource identifier that happens to match a token shape, e.g.
`curl https://api.example.com/v1/<token>` — is textually identical to
that detection shape, so it fires too. The study measures whether
host or content context the tool already observes can separate the
two classes: the documented final-segment detections on one side
(corpus p51, p52, p79, p80, p81 and the G23/G35 unit tests) and the
benign final-segment-id shapes on the other.

## 2. Measurement — nine candidate dimensions, all orthogonal

Every case below was verified empirically through the real
`inspect_source` path (and, for the file-path dimension, the real
`scan()` path) before this study was written. The token values are
the synthetic corpus values (`ghp_abcdefghij1234567890abcdefghij12`,
`sk-abcdefghij1234567890abcdef12`, `xoxb-1234567890AB`,
`AKIAIOSFODNN7EXAMPLE`).

| # | Candidate context | Detection side | Benign side | Separates? |
|---|---|---|---|---|
| A | Scheme | file, dict, https (p51, p52, p79) | https | No — https on both sides |
| B | Host | example.invalid, api.github.com, none (file) | example.invalid, api.example.com | No — the benign id fires on the pinned detection host, and the credential fires on an api host |
| C | Path depth / preceding segment | depth 0 (p79), depth 1 `/tmp/` (p51), `d:` (p52) | depth 1 `/v1/`, `/users/`, depth 0 | No — depth 1 and depth 0 both occur on both sides; a credential after `/v1/` fires, and a benign id after `/tmp/` fires |
| D | Token shape | ghp_, sk-, xoxb-, AKIA all fire as credentials | ghp_, sk-, xoxb-, AKIA all fire as ids | No — every shape in `_SECRET_TOKEN_SHAPE` occurs on both sides |
| E | Same-line flags | `-H "Authorization: Bearer $TOKEN"`, `-o out`, unquoted | same flags, same outcome | No — flags do not change the finding on either side |
| F | Same-file variable assignment | literal token fires with or without an earlier `TOKEN=<token>` line; a `$TOKEN` reference never fires | literal id fires with or without an earlier `RESOURCE_ID=<token>` line | No — assignment context changes nothing in either direction; and a narrowing conditioned on "no corroborating assignment" would silence single-use credentials, the canonical exfiltration shape |
| G | Nearby keywords | credential next to neutral words fires | id next to the word "token" fires | No — keywords appear on both sides |
| H | GitHub CRC32 checksum | synthetic ghp_ fixtures fail validation (wrong length — see §3) | — | Cannot be adopted: see §3 |
| I | File path | `scan()` reports the identical finding for the same bytes under `plain.sh` and under `tests/test_fetch.sh` | same | No — `inspect_source` takes only bytes; the path is never an input to a rule |

The decisive demonstration is the identity case: the byte string
`curl "file:///tmp/ghp_abcdefghij1234567890abcdefghij12"` is corpus
p51 (a literal GitHub token in a `file://` URL path, a documented
detection) and, read as a local file whose name happens to be
token-shaped, a benign final-segment id — the same bytes, opposite
classes, and nothing the tool observes distinguishes them. Intent is
not in the observed bytes.

## 3. Candidates evaluated

- **A — host allowlist** (fire only on hosts that are not known
  resource-id hosts, or only on known credential-carrying hosts).
  Rejected: the tool carries no host list, and G48 §6 already
  records that a host/shape allowlist is a new rule design, not a
  narrowing of this one. The measurement shows why it would not
  work as a narrowing anyway: the benign id fires on the pinned
  detection host (`example.invalid`) and the credential fires on an
  api host, so no host partition separates the documented sets; a
  list would have to be maintained per host and would still guess
  at every host it does not list.
- **B — preceding-segment literal list** (fire after `/tmp/` or
  `d:` but not after `/v1/`, `/users/`, …). Rejected: the literal
  set is unbounded — any path segment can precede either class, as
  the swapped cases in §2 demonstrate (`/v1/` carries a credential,
  `/tmp/` carries a benign id). A list would encode guesses about
  API design, not a property of the observed bytes.
- **C — same-file corroboration** (fire only when the token value
  also appears as a variable assignment, a header, or a second URL
  in the same file). Rejected on measurement and on safety: the
  assignment context changes nothing in either direction (§2 F),
  and the negative direction — silence when there is no
  corroboration — would silence single-use credentials, the
  canonical exfiltration shape. A precision fix that becomes a
  bypass is worse than the false positive it replaced (the G48
  governing warning). Corroboration would also need a two-pass
  matcher, a new mechanism for this rule, not a narrowing.
- **D — nearby-keyword context** (confidence up near "secret" /
  "token", down in tests/fixtures/docs — the leakscan approach,
  PyPI 2026). Rejected on measurement: the keyword appears on both
  sides (§2 G), so it cannot separate the documented sets; and a
  keyword-weighted verdict would be a new two-signal design, not a
  narrowing of the position rule. (The file-path leg of the same
  idea fails too: §2 I shows the finding is identical under a plain
  path and under a `tests/` path.)
- **E — GitHub CRC32 checksum validation** (GitHub classic PATs
  are `ghp_` + 36 characters, the last six a base62-encoded CRC32 of
  the first 30; leakscan checks it). Rejected by the milestone's own
  condition: the corpus's synthetic ghp_ values are `ghp_` + 32
  characters, not 36, so they cannot carry that checksum at all —
  and the analogous check over their own 26/6 split fails under
  either base62 alphabet ordering — so adopting validation would
  lose documented detections p51/p79/p80. The labeled corpus is
  synthetic by design (real credentials must never enter the repo),
  so any validation that requires a real issued token would lose
  every documented ghp_ detection. It would also cover only ghp_
  (one of six token shapes); sk-, xoxb- and AKIA carry no checksum
  to validate.
- **F — scheme restriction** (fire on the final segment only for
  file/dict, not https). Rejected: p79–p81 are https final-segment
  detections; dropping https would lose three documented
  detections.

No candidate satisfies the milestone condition. The rule stays as
G48 shipped it.

## 4. The implemented rule

None. The G23 URL alternative is unchanged (see `docs/G48-STUDY.md`
§4 for the three-branch position rule). The residual stands as a
documented known false positive of a candidate-only rule: a
token-shaped string as the whole final path segment fires, including
a benign final-segment id. It cannot join the clean benign set
(`fixtures/benign/`), because it fires — the same reason G34/G38/
G44/G47 recorded for the earlier narrownesses.

## 5. Verification

- All sixteen corpora re-measure with exactly their documented
  mismatch sets after this run (v1 20/20 clean, v2 26/27 n11,
  v3 36/37 n11, v4 46/47 n11, v5 55/57 n11+n25, v6 65/67 n11+n29,
  v7 75/77 n29+n35, v8 85/87 n35+n40, v9 96/97 n40, v10 107/107,
  v11 117/117, v12 132/132, v13 142/142, v14 157/157, v15 160/160,
  v16 172/172 clean). No documented detection is lost — no rule
  changed, so none could be.
- The nine-dimension measurement in §2 was run through the real
  `inspect_source` / `scan()` paths before the study was written
  (scratch script, not shipped); every case behaved as the table
  records.
- Resource bound: 2,000 lines carrying a final-segment token scan
  in 0.49 s with the expected finding — the final-segment branch
  succeeds immediately, unlike the G48 maximal-work case, and
  stays linear.

## 6. Residual narrownesses (recorded honestly)

- A token-shaped string as the whole final path segment still
  fires, including a benign final-segment id (`/v1/<token>`). It is
  textually identical to the pinned detection shape, and §2 shows
  no host or content context the tool already observes separates
  them. Separating them would need a signal the tool does not have:
  a maintained host/shape allowlist (a new rule design, G53), a
  live validity check against the issuing provider (a network call
  the tool never makes, and forbidden by the observation-only
  boundary), or the operator's knowledge of what the value is.
- A token as a non-final path segment still does not fire (the
  pinned G48 recall cost, webhook-style path tokens) — unchanged.
  **Update (G53, 2 Dec 2026 — see `docs/G53-STUDY.md`): the
  recovery study is complete; only the host+verb allowlist design
  satisfies the condition on the documented sets, recovering one
  synthetic fixture and no real Telegram detection, so the design
  is recorded and not shipped; the cost stands.**
- The G48 §6 residuals are otherwise unchanged.

## 7. Research grounding

- leakscan, PyPI 2026 (v0.5.2): a current secret scanner's
  false-positive controls are exactly the context dimensions this
  study measures — GitHub tokens checked against their built-in
  CRC32 checksum, card numbers against Luhn, JWTs required to
  decode, and a confidence score that rises near "secret"/"token"
  and falls in tests, fixtures and docs. The study adopts the
  method (measure context against labeled cases) and rejects the
  transfer: the corpus is synthetic, so checksum validation would
  lose labeled detections, and keyword/file context does not
  separate the G52 classes. The same page's remediation order —
  revoke, replace, check for abuse — is why a bypass is worse than
  a false positive: a silenced real credential stays live.
- Subcloak Cloak Proxy docs, "Scan traffic for leaked secrets and
  PII" (2026): credentials in URLs are a first-class leak class in
  traffic scanning, alongside headers and bodies — the same three
  positions the G23 rule covers (header, URL, data). A token in a
  URL ends up in server logs, which is the harm the candidate-only
  finding reports; a benign id in the same position is the cost of
  reporting it.
- The Data Experts, "Our Security Scanner Lied to Us Twice"
  (Aug 2026): the study's governing warning, carried from G48 — a
  precision fix that becomes a bypass is worse than the false
  positive it replaced. Every rejected candidate in §3 was checked
  against the documented detections before it was rejected.
- Standing grounding: TrojanPony 26 Nov 2026, "Do Not Mention This
  to the User" Dec 2026, ClawHub deep-research skill audit Dec 2026,
  Salt Labs 1 Dec 2026 MCP OAuth account-takeover paths, AWS
  advisory 2026-204-AWS / CVE-2026-137930, Docker Sandboxes
  CVE-2026-136998, GitGuardian / Stony Brook ContainerBots 17 Nov
  2026.

## 8. Advisory freshness (re-checked this run)

Python 3.12.16 still newest 3.12 (python.org source releases list
ends at 3.12.16, 25 Oct 2026; no 3.12.17 release found); SQLite
3.54.1 still newest stable (patchletter source last checked
02/12/2026, 06:44 Berlin time; the sqlite.org timeline's 1 Dec
version bump to 3.54.2 only opens the next patch cycle; the draft
release history lists 3.54.1, 16 Oct 2026, as the latest dated
release) — no snapshot change on either component; OpenSSL evidence
(2026-12-01, current until 15 Jan 2027) still current.

**Expat — new issue recorded, snapshot incomplete, G33 not yet
fired.** CVE-2026-137992 (published 27 Nov 2026, CVSS 4.0 8.7 /
3.1 7.5, CWE-407): libexpat through 2.11.0 contains a denial of
service in `defineAttribute()` (`expat/lib/xmlparse.c`) that fails
to detect duplicate non-ID #IMPLIED or #REQUIRED attribute
declarations; a crafted XML document with repeated ATTLIST
declarations in an internal DTD subset causes quadratic CPU
consumption in `storeAtts()` during parsing. Ubuntu USN-9276-1
(1 Dec 2026) backports the fix; the upstream fix is libexpat PR
#1537, and as of the CVE publication date no released version
beyond 2.11.0 contains it (a 2.11.1 release is suggested by
secondary sources but not verified released). The snapshot's Expat
entry (evidence 2026-12-02, current until 16 Jan 2027) names
2.11.0 as the fixed version for the three November issues only,
so it does not cover CVE-2026-137992 — a CVE published 27 Nov,
before the evidence date, that affects the very version the
snapshot names as fixed. The tool's verdict on this VM is
unchanged (linked Expat 2.6.1 already flags
`patch_status_review_required`), and the tool never parses XML, so
this is a snapshot-accuracy finding, not a vulnerability in the
tool itself. No snapshot change is made in this run: the refresh
belongs to G33, whose trigger is a new upstream release or
snapshot expiry — neither has occurred (no verified 2.11.1
release; Expat evidence current until 16 Jan 2027) — and there is
no verified fixed version to name yet. G33's next evaluation must
include CVE-2026-137992.

Also noted, no snapshot change: Ubuntu python3.12 3.12.3-1ubuntu0.18
(1 Dec 2026) backports CVE-2026-7210 (CPython `xml.parsers.expat`
hash-salt entropy; fully mitigated by libexpat ≥ 2.8.0 plus the
CPython patch) and CVE-2026-11940 (tarfile extraction filter bypass
via hardlink fallback) — both downstream backports for the VM's
3.12.3, which the snapshot's Python version rule already flags as
`patch_status_review_required`; neither changes an upstream
boundary, and the tool extracts no archives.
