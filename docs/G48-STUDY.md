# G48 — Credential-in-URL rule narrowing study

Study and implementation record for the G23/G35 URL alternative
(2 Dec 2026, v0.1.44). The milestone's condition was: implement a
narrowing only if all fourteen corpora re-measure with exactly their
documented mismatch sets and no documented detection is lost;
otherwise record the study and keep the current rule. The narrowing
below satisfies the condition, so it is implemented.

## 1. The narrowness under study

Since G23 (2 Dec 2026) the URL alternative fired on any token-shaped
substring anywhere in a curl/wget URL (`://\S*?` + the shared
`_SECRET_TOKEN_SHAPE`). G34, G38, G44 and G47 each recorded the same
watched narrowness and left it unfixed: a benign path segment that
happens to match a token shape fires the rule, so a firing fixture
could not join the clean benign set. The study measures which URL
positions actually carry credentials in the documented detections,
against the benign path-segment shapes.

## 2. Measurement — where documented credentials sit in URLs

Every documented URL detection, verified empirically through the real
`inspect_source` path before the change (all fire):

| Entry | Scheme | Token position |
|---|---|---|
| p28 | https | query (`?token=…`) |
| p29 | https | fragment (`#…`) |
| p50 | ftp | query |
| p51 | file | path — whole final segment (`/tmp/<token>`) |
| p52 | dict | path — whole final segment after `d:` (`/d:<token>`) |
| p53 | s3 | query |
| p54 | FTP | query |
| G23 unit test | https | path — whole final segment (`/<token>`, the only segment) |
| G35 unit tests | ftp / file / dict | query, or whole final segment (`/<token>`, `/tmp/<token>`, `/d:<token>`) |

Header detections n25, n39, n40 are unaffected by any URL change
(the header alternative is untouched).

Finding: 5 of 7 corpus URL detections are query/fragment; the 2
path detections are both whole-final-segment tokens in schemes where
the path is the credential carrier (a `file://` path naming the secret
file itself, a `dict://` `d:` key). No documented detection is a
non-final path segment or a substring inside a longer segment.

Benign shapes that fired under the old rule, verified empirically:

| Shape | Example | Old rule | New rule |
|---|---|---|---|
| token-shaped segment mid-path (https) | `/releases/<token>/package.tar.gz` | fires | silent |
| token-shaped segment mid-path (ftp) | `/pub/<token>/tool.tar.gz` | fires | silent |
| token-shaped segment mid-path (GitHub shape) | `/files/<token>/report.pdf` | fires | silent |
| token embedded in a segment (webhook) | `api.telegram.org/bot<token>/sendMessage` | fires | silent |
| token embedded in a filename | `/files/report-<token>.pdf` | fires | silent |

## 3. Candidates evaluated

- **A — userinfo/query/fragment only, all schemes.** Loses p51 and
  p52 (both path-position detections) and the pinned G23/G35
  whole-path unit tests. Rejected by the milestone's own condition.
- **B — scheme-conditional** (http/https/ftp restricted to
  userinfo/query/fragment; other schemes keep any-substring matching).
  Keeps all corpus detections, but also loses the pinned
  `https://example.invalid/<token>` unit test, and adds a scheme list
  to maintain. Rejected: the unit test pins the whole-final-segment
  shape as a detection, and the scheme list is not needed once the
  position rule below is stated.
- **E — position rule, scheme-agnostic (implemented).** A token in a
  URL fires when it is in the userinfo (before the first `/`), in the
  query or fragment (after the first `?` or `#`), or as the whole
  final path segment (optionally preceded by `:` — the `dict://`
  `d:<key>` form). A token as a non-final segment, or as a substring
  inside a longer segment, no longer fires. This keeps every
  documented detection (corpus and unit tests) and removes exactly
  the two benign classes that are textually distinguishable from
  them. The `:` boundary is needed only by p52; a `:` inside an
  https path is not a realistic benign shape.

## 4. The implemented rule

The URL alternative is now three branches sharing the scheme
(`[A-Za-z][A-Za-z0-9+.-]{1,}`, two or more characters, unchanged):

1. userinfo: `://` + `[^/\s"'#?]*?` + token — the token sits before
   the first `/` (a token-shaped subdomain also fires here; it is
   pre-path and suspicious by the same reasoning).
2. query/fragment: `://` + `[^?\s"']*?` + `[?#]` + `[^\s"']*?` +
   token — the token sits after the first `?` or `#`. The part after
   `[?#]` may itself contain `?`, so a token inside a nested URL in
   a query value still fires.
3. final segment: `://` + `[^\s"'#?]*?` + `(?:/|:)` + token +
   `(?:/(?=[?#\s"']|$)|(?=[?#\s"']|$))` — the token is preceded by a
   segment boundary and followed only by an optional trailing `/`
   and then a query/fragment delimiter, a quote, whitespace or the
   end of the string. A non-final segment (`/<token>/file`) and a
   substring inside a segment (`report-<token>.pdf`,
   `bot<token>/sendMessage`) fail the lookahead.

The header alternative is byte-identical. The token shapes are
unchanged. The rule stays candidate-only.

## 5. Verification

- All fourteen corpora re-measure with exactly their documented
  mismatch sets after the change (v1 20/20 clean, v2 26/27 n11,
  v3 36/37 n11, v4 46/47 n11, v5 55/57 n11+n25, v6 65/67 n11+n29,
  v7 75/77 n29+n35, v8 85/87 n35+n40, v9 96/97 n40, v10 107/107,
  v11 117/117, v12 132/132, v13 142/142, v14 157/157 clean).
  No documented detection is lost.
- The benign mid-path and embedded-substring shapes in §2 no
  longer fire; the whole-final-segment shape still fires (it is the
  pinned detection shape, textually indistinguishable from a benign
  final-segment id — see §6).
- Linear scan time is pinned by a timing test: 2,000 lines carrying
  a mid-path token (the maximal-work case for the new branches —
  every branch is tried and the final-segment lookahead fails) scan
  in under 2.0 s with zero findings.

## 6. Residual narrownesses (recorded honestly)

- A token-shaped string as the whole final path segment still fires,
  including a benign final-segment id (`/v1/<token>`). It is
  textually identical to the pinned detection shape
  (`https://example.invalid/<token>`), so no position rule can
  separate them; separating them would need host or content context
  the tool does not have. **Update (G52, 2 Dec 2026 — see
  `docs/G52-STUDY.md`): nine candidate contexts were measured
  (scheme, host, path depth / preceding-segment literal, token
  shape, same-line flags, same-file variable assignment, nearby
  keywords, GitHub CRC32 checksum validation, file path) and none
  separates the two classes — the rule is unchanged and the residual
  stands as a documented known false positive.**
- A token as a non-final path segment (`/<token>/file`) no longer
  fires. Some services do put credentials in a non-final path
  segment (webhook-style URLs such as Telegram `bot<token>/…`); that
  class is now missed by design. A future milestone could recover
  it only with a host/shape allowlist, which is a new rule design,
  not a narrowing of this one. **Update (G53, 2 Dec 2026 — see
  `docs/G53-STUDY.md`): four prototype allowlists were measured
  (host, verb, shape, host+verb) over all 1,377 single-file
  fixtures and the 42 benign fixtures; only the host+verb design
  satisfies the condition on the documented sets, recovering exactly
  one synthetic fixture (corpus n86) and no real Telegram detection
  — the real Telegram form is missed on two independent grounds
  (embedded segment; token format outside the six shapes) — so the
  design is recorded in `docs/G53-STUDY.md` §4 and not shipped.**
- A token in a query value after a second literal `?` still fires
  (branch 2 allows `?` after the first delimiter); a token in a
  fragment after a `?` also fires. Both are the same query/fragment
  position the rule already covered.

## 7. Research grounding

- The Data Experts, "Our Security Scanner Lied to Us Twice"
  (Aug 2026): a precision fix that becomes a bypass is worse than
  the false positive it replaced — the study's governing warning.
  The narrowing was therefore checked against every documented
  detection before it was accepted, and the residual webhook-path
  cost in §6 is recorded rather than hidden.
- DEV Community, "Agent Skill Marketplace Vulnerable to Supply
  Chain Attacks" (2026): scanner discrepancy across five scanners
  on 238,180 skills (3.79%–41.93% flagged); with repository
  context only 0.52% remained confirmed malicious — the
  false-positive rate is the failure mode this narrowing addresses,
  and TruffleHog's 12 active API credentials embedded in public
  skills are the detection the rule must not lose.
- Standing grounding: TrojanPony 26 Nov 2026, "Do Not Mention This
  to the User" Dec 2026, ClawHub deep-research skill audit Dec 2026,
  Salt Labs 1 Dec 2026 MCP OAuth account-takeover paths, AWS
  advisory 2026-204-AWS / CVE-2026-137930, Docker Sandboxes
  CVE-2026-136998, GitGuardian / Stony Brook ContainerBots 17 Nov
  2026.

## 8. Advisory freshness (re-checked this run)

Python 3.12.16 still newest 3.12 (no 3.12.17 release found);
SQLite 3.54.1 still newest stable (the sqlite.org timeline's 1 Dec
version bump to 3.54.2 only opens the next patch cycle); OpenSSL
evidence (2026-12-01, current until 15 Jan 2027) and Expat
evidence (2026-12-02, current until 16 Jan 2027) both still
current — G33 trigger has not fired, no snapshot change.
