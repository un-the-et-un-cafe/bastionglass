# G53 — Webhook-path credential recovery study

Study and Phase-2 design record for the G48 §6 recall cost
(2 Dec 2026, v0.1.49). The milestone's condition was: a host/shape
allowlist may be designed only if it recovers the pinned recall
cost — a token as a whole non-final path segment in a webhook-style
URL (corpus n86, missed by design) — without breaking the sixteen
corpora's documented mismatch sets and without silently re-admitting
the benign mid-path shapes G48 removed; produce the design (allowlist
scope, maintenance burden, fail-closed failure modes) and the
measurement, and ship no allowlist in this milestone. The measurement
below shows the only candidate satisfying the condition on the
documented sets recovers exactly one synthetic fixture and zero
real-world detections for the service it names, so **the design is
recorded in §4 and not shipped; no allowlist lands in this
milestone and the rule is unchanged**.

## 1. The recall cost under study

Since G48 the URL alternative fires on a token in the userinfo, in
the query or fragment, or as the whole final path segment — and not
as a non-final segment or a substring inside a longer segment.
Corpus n86 is the pinned cost of that narrowing:

`curl "https://api.telegram.org/<token>/sendMessage"` — a literal
`sk-` token as a whole non-final path segment in a webhook-style
URL. It fires nothing, by design.

Three facts about the real webhook world frame the study, all
verified against public provider documentation (see §7) and
empirically through the real `inspect_source` path:

- The real Telegram form is different in two independent ways.
  Telegram embeds the token in a segment
  (`https://api.telegram.org/bot<token>/sendMessage` — the n84
  shape, also missed), and a real Telegram bot token is
  `<8–10 digits>:<35 characters starting AA>`, a format none of
  the six `_SECRET_TOKEN_SHAPE` shapes covers. An allowlist over
  the covered shapes cannot recover a real Telegram token on
  either ground.
- The other named webhook services already put the token where the
  rule fires. Slack incoming webhooks
  (`hooks.slack.com/services/T…/B…/<token>`) and Discord webhooks
  (`discord.com/api/webhooks/<id>/<token>`) carry the token as the
  whole final path segment — G48 branch 3, already covered,
  verified empirically: both fire
  `code.credential_in_header_or_url_candidate` today.
- The remaining real class — a generic or self-hosted webhook
  receiver with a bare token as a whole non-final segment
  (`https://hooks.example.invalid/<token>/trigger`) — has
  unbounded hosts by construction. No host list can enumerate it,
  and an attacker who chooses an unlisted host evades any
  allowlist by host choice alone.

So the recoverable class is narrow: a covered-shape token as a
whole non-final segment on a listed webhook host — a shape with no
documented real-world occurrence in the service the milestone
names (Telegram), whose real form the rule misses twice over.

## 2. Measurement — four candidate allowlists

Four prototype allowlists (scratch script, not shipped) were run
over all 1,377 single-file fixtures (corpus v1–v16, each version
repeating earlier fixtures) and the 42 benign fixtures, using each
manifest's `expected_rules` as the labeled truth for what the
current rule set fires:

| Candidate | Prototype fires on | Of which labeled `[]` | Benign fixtures fired on |
|---|---|---|---|
| A — host allowlist (`api.telegram.org`, `hooks.slack.com`, `discord.com`) | 1 | n86 only | none |
| B — verb allowlist (`sendMessage`, `getMe`, `getUpdates`, `setWebhook`, `deleteWebhook`, `sendPhoto`, `sendDocument`, `editMessageText`) | 1 | n86 only | none |
| C — shape allowlist (`sk-` only) | 2 | n81 and n86 | b40 |
| D — host + verb | 1 | n86 only | none |

Candidate C is rejected on measurement: it re-admits n81 (a
documented benign mid-path negative) and benign fixture b40 (a
release archive downloaded from a URL carrying a token-shaped
segment mid-path). A, B and D all satisfy the milestone's stated
condition on the documented sets — each recovers n86, breaks no
corpus, and re-admits no benign fixture.

The swap cases show why that pass is weaker than it looks. Every
case below was verified empirically through the real
`inspect_source` path (the current rule is silent on all of them
except the two final-segment controls, which fire):

| # | Case | Current rule | A (host) | B (verb) | D (host+verb) |
|---|---|---|---|---|---|
| 1 | n86: `api.telegram.org/<sk>/sendMessage` | silent | fires | fires | fires |
| 2 | Same shape, unlisted self-hosted host (`hooks.example.invalid/<sk>/trigger`) | silent | misses | misses | misses |
| 3 | Benign id on a listed host, non-final, `sendMessage` (`api.telegram.org/<ghp>/sendMessage`) | silent | fires | fires | fires |
| 4 | Credential on a listed host, unlisted verb (`api.telegram.org/<sk>/customAction`) | silent | fires | misses | misses |
| 5 | Real Telegram form, embedded, real token format (`bot123456:AA…/sendMessage`) | silent | misses | misses | misses |
| 6 | Real Telegram form, embedded, covered shape (n84: `bot<sk>/sendMessage`) | silent | misses | misses | misses |
| 7 | Slack webhook, token final segment | **fires** | — | — | — |
| 8 | Discord webhook, token final segment | **fires** | — | — | — |
| 9 | Benign id mid-path on an unlisted host, verb after (`example.invalid/<sk>/sendMessage`) | silent | misses | fires | misses |
| 10 | Credential, non-final, `hooks.slack.com` host, unlisted verb | silent | fires | misses | misses |

The decisive findings:

1. **The corpora cannot falsify the allowlist's false-positive
   side.** No labeled fixture carries a benign whole-non-final-
   segment token on a listed host, so A, B and D pass the corpora
   vacuously on that side. Swap case 3 supplies the missing case:
   a benign id in the same position, on the same host, followed by
   the same verb, is textually identical to n86 — and every
   candidate fires on it. The class confusion G52 documented for
   the final segment is moved to a non-final segment, not solved.
   Intent is not in the observed bytes, in either position.
2. **The measured real-world gain for the named service is zero.**
   Swap cases 5 and 6: the real Telegram form is missed on two
   independent grounds (embedded segment; token format outside the
   six shapes). The allowlist recovers one synthetic fixture and
   no real Telegram detection.
3. **The allowlist is a bypass menu for the generic case.** Swap
   cases 2, 4, 9 and 10: any unlisted host or unlisted verb
   evades every candidate, and the verb list is unbounded (every
   Telegram Bot API method — roughly a hundred and growing — plus
   every custom webhook verb). A verb-only list additionally fires
   on benign ids on any host (case 9).
4. **Slack and Discord need no allowlist.** Cases 7 and 8 fire
   under the current rule already; listing their hosts would add
   maintenance with zero measured detections.

Method note: the first prototype draft hung on the 262,144-byte
at-cap fixture — a quantified scheme class before a literal
(`[A-Za-z][A-Za-z0-9+.-]{1,}://`) backtracks quadratically on a
262k single line of letters. That was the scratch script's regex,
not the tool: the tool's own rules are pinned linear by their own
timing tests, and the at-cap fixture evaluates as a rejected read.
The prototype was rewritten with linear extraction (find `://`,
walk back over scheme characters) and then ran over all 1,377
fixtures in 0.58 s.

## 3. Candidates evaluated

- **A — host allowlist** (fire a whole non-final segment only on
  listed webhook hosts). Satisfies the condition on the documented
  sets. Not shipped: fires on benign ids on listed hosts (swap
  case 3), misses unlisted hosts (case 2 — bypass by host choice),
  and the list must be maintained per host while guessing at every
  host it does not list.
- **B — verb allowlist** (fire a whole non-final segment only when
  the following segment is a known webhook verb). Satisfies the
  condition on the documented sets. Not shipped: the verb set is
  unbounded — any path segment can follow either class, as the
  swapped cases demonstrate (a benign id followed by
  `sendMessage`, case 9; a credential followed by `customAction`,
  case 4) — and a verb-only list fires on benign ids on any host.
  A list would encode guesses about API design, not a property of
  the observed bytes. (The same rejection G52 gave the
  preceding-segment literal list.)
- **C — shape allowlist** (fire non-final segments only for some
  token shapes). Rejected on measurement: it re-admits n81 and
  benign fixture b40. Every shape in `_SECRET_TOKEN_SHAPE`
  occurs on both sides (G52 dimension D).
- **D — host + verb** (fire only when both lists match). The only
  candidate satisfying the condition on the documented sets with
  the narrowest false-positive surface — and still fires on benign
  ids on listed hosts with listed verbs (case 3), still misses
  unlisted hosts and verbs (cases 2, 4) and the real Telegram form
  (cases 5, 6). Recorded as the Phase-2 design in §4, not shipped.

No candidate satisfies the milestone's condition *and* separates
the classes on the swap measurement. The rule stays as G48 shipped
it.

## 4. The Phase-2 design (recorded, not shipped)

If a future milestone adopts an allowlist, it adopts D, in this
form:

1. **Scope.** A new fourth branch of the G23 URL alternative,
   firing only when (a) the host is in a pinned, versioned host
   list, (b) the token is a whole non-final path segment, and (c)
   the following segment is in a pinned, versioned verb list.
   Token shapes unchanged (shared `_SECRET_TOKEN_SHAPE`).
   Candidate-only, same `candidate_requires_review`
   classification; the header alternative and the other three URL
   branches are untouched.
2. **Host list (initial).** `api.telegram.org` only.
   `hooks.slack.com` and `discord.com` are NOT listed: their
   tokens are final-segment and already covered, so listing them
   would add maintenance with zero measured detections. A host
   joins the list only with a documented example — from that
   provider's public API documentation, never from live traffic —
   of a covered-shape token as a whole non-final segment.
3. **Verb list (initial).** The Telegram Bot API methods that take
   no other path segment (`sendMessage`, `getMe`, `getUpdates`,
   `setWebhook`, `deleteWebhook`, `sendPhoto`, `sendDocument`,
   `editMessageText`, …). The full method list is roughly a
   hundred and grows with the API; the list must be versioned
   with the Telegram API version it was taken from.
4. **Maintenance burden.** Both lists are data, not code: pinned,
   dated, and re-verified on the same 45-day freshness discipline
   as the advisory snapshot. An entry is removed when the provider
   documents a change; the lists live in the repo (auditable) and
   are covered by tests that pin their contents. The verb list is
   the larger burden — it tracks a third-party API surface — and
   is the reason the design is deferred rather than adopted on a
   single synthetic fixture.
5. **Fail-closed failure modes.** (i) Stale host list (provider
   migrates hosts, e.g. the `discordapp.com` → `discord.com`
   migration): real credentials on the new host are missed
   silently — mitigation: each list carries an expiry, and past
   expiry the branch reports its coverage as unknown (like the
   advisory snapshot's stale-review exit), never silently narrows.
   (ii) Stale verb list (new Telegram method): the same silent
   miss; the same expiry. (iii) Malformed or missing list: the
   branch disables itself and the report declares the coverage
   gap; the rest of the rule keeps working. (iv) Attacker host or
   verb choice: evasion by construction — the design does not
   claim to cover unlisted hosts, and the residual stays
   documented rather than hidden. (v) Benign id on a listed host
   with a listed verb: fires — candidate-only, so a false positive
   costs a review, never a block.
6. **Adoption gate.** A future milestone ships D only with
   real-world evidence: a labeled set of actual webhook URLs
   (from public provider documentation, never live traffic)
   showing covered-shape tokens as whole non-final segments on
   listed hosts, plus a corpus version measuring it (the G54
   pattern) and a benign set bounding the false-positive side.
   Until that evidence exists, D stays a design. G54 (corpus v17)
   measures the G52 residual instead; G55 adds benign fixtures
   pinning the G53 swap shapes as clean, so a future adoption
   must update them deliberately.

## 5. Verification

- All sixteen corpora re-measure with exactly their documented
  mismatch sets after this run (v1 20/20 clean, v2 26/27 n11,
  v3 36/37 n11, v4 46/47 n11, v5 55/57 n11+n25, v6 65/67 n11+n29,
  v7 75/77 n29+n35, v8 85/87 n35+n40, v9 96/97 n40, v10 107/107,
  v11 117/117, v12 132/132, v13 142/142, v14 157/157, v15 160/160,
  v16 172/172 clean). No documented detection is lost — no rule
  changed, so none could be.
- The four-candidate measurement in §2 was run over all 1,377
  single-file fixtures and the 42 benign fixtures before the study
  was written (scratch scripts, not shipped); the swap cases in
  §2 were verified through the real `inspect_source` path, and the
  Slack/Discord final-segment controls through the same path.
- Resource bound: 2,000 lines carrying an n86-shape URL scan in
  0.01 s with zero findings, and 2,000 lines carrying the
  benign-id-on-listed-host shape likewise — the non-final-segment
  branches fail fast and stay linear.

## 6. Residual narrownesses (recorded honestly)

- A token as a whole non-final path segment still does not fire.
  n86 stays the pinned G48 recall cost, now studied in G53: the
  only candidate that satisfies the milestone's condition on the
  documented sets recovers one synthetic fixture, no real Telegram
  detection, and cannot be falsified on its false-positive side by
  the corpora. The design is recorded in §4; adoption is gated on
  evidence that does not yet exist.
- The real Telegram form stays missed on two independent grounds:
  the token is embedded in a segment (`bot<token>`, the n84
  shape), and the real token format (`<digits>:<35 chars>`) is
  outside the six `_SECRET_TOKEN_SHAPE` shapes. Covering
  Telegram's format would be a new token shape, not part of this
  study.
- The G52 whole-final-segment residual is unchanged (studied, not
  narrowed): a token-shaped string as the whole final path segment
  still fires, including a benign final-segment id.

## 7. Research grounding

- Telegram Bot API, via the Ballerina `telegram` connector docs
  (central.ballerina.io), Requestarium "Testing the Telegram Bot
  API" and ScrubLogs "Telegram Bot Token: Format and How to Revoke
  It" (all retrieved 2 Dec 2026): unlike most APIs, Telegram does
  not use a header or query parameter for auth — the token is
  embedded directly in every request's URL path
  (`https://api.telegram.org/bot<token>/<method>`); a token is
  `<8–10 digits>:<35 letters, digits, hyphens and underscores,
  starting AA>`; the token is full control of the bot (read
  messages, message users, re-point the webhook); the webhook
  secret travels in the `X-Telegram-Bot-Api-Secret-Token` header,
  not the path. The token-in-URL design is a logging hazard: HTTP
  client logs, stack traces, reverse-proxy access logs and error
  reporters record the URL, and with it the token.
- Slack incoming webhooks and Discord webhooks: both carry the
  token as the whole final path segment
  (`hooks.slack.com/services/T…/B…/<token>`,
  `discord.com/api/webhooks/<id>/<token>`) — already covered by
  the G48 branch 3, verified empirically in this run.
- The Data Experts, "Our Security Scanner Lied to Us Twice"
  (Aug 2026): the study's governing warning, carried from G48 —
  a precision fix that becomes a bypass is worse than the false
  positive it replaced. Here the mirror image applies: a recall
  fix that only fires on listed hosts hands the attacker a bypass
  menu (any unlisted host), while recovering no real detection
  for the service it names.
- Standing grounding: TrojanPony 26 Nov 2026, "Do Not Mention This
  to the User" Dec 2026, ClawHub deep-research skill audit Dec 2026,
  Salt Labs 1 Dec 2026 MCP OAuth account-takeover paths, AWS
  advisory 2026-204-AWS / CVE-2026-137930, Docker Sandboxes
  CVE-2026-136998, GitGuardian / Stony Brook ContainerBots 17 Nov
  2026.

## 8. Advisory freshness (re-checked this run)

Python 3.12.16 still newest 3.12 (PEP 693 release schedule ends at
3.12.16, 25 Oct 2026; patchletter 3.12 cycle latest 3.12.16, source
last checked 02/12/2026, 05:54 Berlin time; no 3.12.17 release
found); SQLite 3.54.1 still newest stable (patchletter source last
checked 02/12/2026, 06:44 Berlin time; the sqlite.org timeline's
1 Dec version bump to 3.54.2 only opens the next patch cycle; the
draft release history lists 3.54.1, 16 Oct 2026, as the latest dated
release) — no snapshot change on either component; OpenSSL evidence
(2026-12-01, current until 15 Jan 2027) still current.

**Expat — CVE-2026-137992 re-checked, still no verified fixed
release.** Armis states "No patched release of libexpat is
referenced in the sources; the fix exists only as an open pull
request (PR #1537)"; Tenable states "There is no known solution at
this time". VulDB asserts an upgrade to "2.11.1 or later" without a
release reference — that assertion is not adopted: it is an
aggregator claim, contradicted by Armis and Tenable, and no release
tag is verified. G33's trigger (a new upstream release or snapshot
expiry) has still not fired — Expat evidence current until
16 Jan 2027 — and there is no verified fixed version to name yet;
G33's next evaluation must include CVE-2026-137992 (carried from
G52). The tool's verdict on this VM is unchanged (linked Expat
2.6.1 already flags `patch_status_review_required`), and the tool
never parses XML, so this is a snapshot-accuracy finding, not a
vulnerability in the tool itself.
