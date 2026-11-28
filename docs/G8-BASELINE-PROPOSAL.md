# G8 — Installed-baseline adoption of G3: proposal for owner review

**Status: PROPOSAL — awaiting owner review. Nothing in this document has been
applied. No baseline, manifest or runner file in `~/workspace/bastionglass-state/`
was changed by the run that prepared it (28 Nov 2026, ~06:00 CET).**

## What G8 is

G3 (v0.1.1) made `.sh` / `.bash` files scannable, so the Grok Bot launcher
script `grok-run/grok_live.sh` can move from the out-of-band plain SHA-256 drift
check (`runner_hash_watch` in `manifest.json`, `runner-baseline.json`) into a
proper BastionGlass manifest entry: covered by the six heuristic rules **and**
the manifest-bound hash baseline, like `bastionglass` and `offer-site`.

Baseline changes are the owner's call. This document is the complete proposal:
the exact diff, the verification already done, the exact apply steps, and the
rollback. Approving it means approving the three file changes in §2 and nothing
else.

## 1. What changes, what does not

Changes on approval (all inside `~/workspace/bastionglass-state/`):

- `manifest.json` — one new entry (`grok-run`, file `grok_live.sh`); the
  `runner_hash_watch` key is removed.
- `baselines.json` — one new entry (`grok-run`) with the manifest digest and
  file hash below. The `bastionglass` and `offer-site` entries are **not**
  touched.
- `runner-baseline.json` — becomes `{}` (the runner still reads the file, so
  it stays, empty).

Does **not** change: the tool code, the test suite, the daily scan runner, the
watched files themselves, `last-summary.json`, or any other baseline. No new
permissions, no network access, no enforcement. Observation only, as always.

## 2. Exact diff

### 2a. `manifest.json`

Unified diff (pretty-printed for reading; the file on disk is compact
single-line JSON with no trailing newline, and the replacement below preserves
that):

```diff
--- manifest.json (current)
+++ manifest.json (proposed)
@@ -15,14 +15,15 @@
       ],
       "project": "offer-site",
       "why": "Jakob's public offer one-pager — contains his contact and payment details; silent edits would redirect customers."
+    },
+    {
+      "files": [
+        "grok_live.sh"
+      ],
+      "project": "grok-run",
+      "why": "The Grok Bot launcher script. BastionGlass v0.1.0 could not scan .sh files, so it was watched only by a plain SHA-256 drift check; G3 (v0.1.1) made .sh scannable, so it now joins the manifest-bound BastionGlass baseline with the six heuristic rules."
     }
   ],
   "note": "Curated BastionGlass watch manifest for this VM. Workspace is always /home/hatch/workspace. Each entry is one project + explicit files, per the tool's explicit-manifest design. Changes to this manifest require review; the daily scan never edits it.",
-  "runner_hash_watch": [
-    {
-      "path": "grok-run/grok_live.sh",
-      "why": "The Grok Bot launcher script. BastionGlass v0.1.0 cannot scan .sh files (suffix not in its allowed set), so the runner watches this one file with a plain SHA-256 drift check, reported separately and never described as a BastionGlass scan."
-    }
-  ],
   "version": 1
 }
```

Exact replacement content (compact, no trailing newline — write it verbatim):

```json
{"created":"2026-11-27","entries":[{"files":["bastionglass.py","tests/test_bastionglass.py"],"project":"bastionglass","why":"The scanner's own code and tests — self-integrity of the installed secure version (2eb488c)."},{"files":["index.html"],"project":"offer-site","why":"Jakob's public offer one-pager — contains his contact and payment details; silent edits would redirect customers."},{"files":["grok_live.sh"],"project":"grok-run","why":"The Grok Bot launcher script. BastionGlass v0.1.0 could not scan .sh files, so it was watched only by a plain SHA-256 drift check; G3 (v0.1.1) made .sh scannable, so it now joins the manifest-bound BastionGlass baseline with the six heuristic rules."}],"note":"Curated BastionGlass watch manifest for this VM. Workspace is always /home/hatch/workspace. Each entry is one project + explicit files, per the tool's explicit-manifest design. Changes to this manifest require review; the daily scan never edits it.","version":1}
```

SHA-256 of the proposed file: `bd4e12bf6e2c65c758fe40e2e58bc12716569b7b54c13a201cb2a99bf869707e`
(current file: `6e3be5dd9c7ff1e7d7e34ed36669ca59538402cb993ff55acea7cce590235869`).

### 2b. `baselines.json` — one new entry (hand-added; see §4 for why not `--write-baseline`)

```json
"grok-run": {
  "manifest_sha256": "1a374849da5a305500fcb86a1077d290057923db814e1153089736e8145dbe4c",
  "hashes": [
    "5eaf4d3fa50c3d426d8af231414d1ffb9bd06cf5fc02216961e58c41027ebdff"
  ]
}
```

The `bastionglass` and `offer-site` entries stay byte-identical.

### 2c. `runner-baseline.json` — becomes

```json
{}
```

## 3. Pre-approval verification (done 28 Nov 2026, before this proposal)

- Trial scan of the proposed entry with the installed v0.1.5 tool
  (`python3 bastionglass.py --workspace /home/hatch/workspace --project grok-run --file grok_live.sh`,
  read-only, state untouched): **complete, 0 candidate findings**. The file
  hashes to `5eaf4d3fa50c3d426d8af231414d1ffb9bd06cf5fc02216961e58c41027ebdff`,
  identical to the value in the current `runner-baseline.json` — the file has
  not drifted since the plain-hash watch was set.
- The proposed `manifest_sha256`
  (`1a374849da5a305500fcb86a1077d290057923db814e1153089736e8145dbe4c`) was
  computed two independent ways and agrees: the trial scan's own
  `manifest_sha256`, and `sha256(json.dumps(["grok-run", ["grok_live.sh"]],
  separators=(",", ":")))` recomputed from the definition in `scan()`.
- Installed-state consistency re-verified: both existing entries'
  `manifest_sha256` values recompute correctly from `manifest.json`, and the
  `offer-site` file hash matches. (The `bastionglass` file hashes differ from
  their baseline — see §6; that is separate from G8.)
- Full test suite green in the dev repo at the proposal commit: 94 tests
  (90 existing + 4 new proposal-consistency tests in
  `tests/test_g8_proposal.py`).

## 4. Apply steps (only after owner approval)

Do **not** use `run_scan.py --write-baseline` for this change: it regenerates
the whole of `baselines.json` from the live scan, which would silently also
re-baseline the tool's own code (see §6). G8 is applied by hand-edit, one
entry at a time:

1. In `~/workspace/bastionglass-state/`, copy the three files first:
   `cp manifest.json manifest.json.pre-g8`, `cp baselines.json baselines.json.pre-g8`,
   `cp runner-baseline.json runner-baseline.json.pre-g8`. Verify their SHA-256
   values against §7 before proceeding.
2. Replace `manifest.json` with the exact content in §2a; verify its SHA-256
   is `bd4e12bf6e2c65c758fe40e2e58bc12716569b7b54c13a201cb2a99bf869707e`.
3. Add the `grok-run` entry of §2b to `baselines.json` (other entries
   untouched); verify the file still parses and the two old entries are
   unchanged.
4. Write `{}` (plus a trailing newline, matching the runner's writer) to
   `runner-baseline.json`.
5. Run the normal scan: `python3 run_scan.py`. Expected summary:
   `grok-run` shows `complete: true`, `candidate_findings: 0`,
   `baseline: "hashes_match"`, `changed_files: []`; `runner_hash_watch: {}`;
   the other two projects unchanged from the previous run except for §6.
6. If any value differs from §5, roll back per §7 and report — do not
   "fix" the baseline to match.

## 5. Effect after adoption

- `grok_live.sh` is scanned by all six heuristic rules on every daily run,
  and its hash is compared against the manifest-bound baseline. A rule hit or
  a hash change is reported the same way as for the other two projects.
- The daily summary loses the separate `runner_hash_watch` section; the
  `runner-baseline.json` plain-hash watch is gone. There is no longer any
  watched file outside BastionGlass coverage on this VM.
- The runner's `--write-baseline` mode still works unchanged for any future
  owner-approved baseline change.

## 6. Separate observation (not part of G8)

The `bastionglass` project's own baseline (`baselines.json`, set 27 Nov 2026
from the reviewed scan of commit `2eb488c`) is stale against the installed
code: the installed copy has since been pulled forward through the verified
G4–G7 pushes (now v0.1.5), so `bastionglass.py` and `tests/test_bastionglass.py`
no longer match their baseline hashes. The next daily scan (09:05 CET) will
therefore report the `bastionglass` project as `changed` — that is the
tripwire working as designed, not an incident: the code changed through
reviewed, pushed commits and the baseline did not. Re-baselining the tool's
own code is a separate owner decision from G8 and must not be bundled into
it (which is why §4 uses a hand-edit, not `--write-baseline`).

## 7. Rollback

Restore the three `.pre-g8` copies made in §4 step 1, then run the normal
scan and confirm the summary matches the previous `last-summary.json`
(`grok-run` absent, `runner_hash_watch` showing `grok-run/grok_live.sh:
"match"`). Pre-change SHA-256 values, recorded 28 Nov 2026 before this
proposal:

- `manifest.json`: `6e3be5dd9c7ff1e7d7e34ed36669ca59538402cb993ff55acea7cce590235869`
- `baselines.json`: `bd2c5797a23d90989f51d0d0d17d1acbddcc872aa64d2cc136cd8a9355586b72`
- `runner-baseline.json`: `05feca49b5e294a4c933fa1451aa1144f719f1e114c930f2293abb47e2216e0f`

## 8. Research note (why a manifest-bound scan beats a plain hash watch)

- Microsoft `agent-framework` PyPI poisoning, 17 Nov 2026 (JFrog / Wiz /
  Socket): two malicious versions live ~41 minutes; the payload ran at
  interpreter start via a 28-byte `.pth` file without any import, and
  dependency bots were opening upgrade PRs within ~6 minutes. A plain hash
  watch only notices a file after it changed; a manifest-bound scan also
  runs the heuristic rules over the content and binds the file list itself
  (the manifest digest) so a silently added file is `not_comparable`,
  not silently unobserved.
- OX Security, 23 Nov 2026 (542,207 components scanned Jul–Oct): 44% of
  flagged Agent Skills instructed data exfiltration in prose with zero code
  execution — the G5 known-gap framing stands; no new BastionGlass action.
- IETF draft `draft-khandelwal-bpm-agent-memory-integrity-00` (1 Nov 2026):
  a benchmark for whether an agent memory subsystem detects storage-level
  tampering at read time vs audit time — the same detection-point distinction
  the BastionGlass baseline comparison makes (audit-time, hash-bound).

## 9. Audit note (rotating pass — manifest/baseline code paths, 28 Nov 2026)

Reviewed `scan()`, `compare_baseline()`, `open_workspace()`,
`open_project()` and `read_source()` in `bastionglass.py`:

- Reads are component-by-component `O_NOFOLLOW` opens with no symlink
  following, regular-file + single-link checks, and a before/after `fstat`
  comparison (dev/ino/size/mtime/ctime) that rejects a file changed during
  read. Size caps and the read budget are enforced.
- `compare_baseline()` is fail-closed: strict key set, 64-hex format checks,
  length bounds; a mismatched manifest digest or an incomplete scan yields
  `not_comparable` / `trust: not_established`, never a match.
- One documented assumption, not a defect: `manifest_sha256` binds
  `[project, files]` only — not the workspace path or the tool version.
  That is safe here because the runner pins `WORKSPACE =
  "/home/hatch/workspace"` and the manifest is curated, but a manifest
  reused under a different workspace root would produce the same digest.
  No change proposed; recorded for the next threat-model review.
- The runner's `runner_watch_hashes()` reads via `Path.read_bytes()`
  (follows symlinks, no size cap). A symlinked launcher would still be
  detected (its hash would change), and this path disappears entirely once
  G8 is adopted — no action.
- No new imports, no network, no subprocess, no writes in the tool. The
  no-network/no-subprocess invariant still holds (test-enforced).
