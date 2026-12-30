# G69 — Phase-2 adapter adoption and wiring gate

30 Dec 2026 · v0.1.66

## 1. Verdict

**NOT PASSED.** Repository inspection found no adapters directory, shipped
adapter definition, signed candidate, content pin, adapter-specific review
or owner approval. The only event consumer under review is the synthetic
`analyze_adapter_events` harness. Neither scan nor the CLI calls it.
No telemetry, enablement, enforcement, network access or TLS inspection
was added. G67's placement and exit proposals remain unimplemented.

## 2. Scorecard

[ADAPTERS §12](ADAPTERS.md#12-adoption-checklist) and the
[G67 gate](G67-DESIGN.md#9-review-gate) require all eight items.

| Item | Evidence and status | Evidence needed for adoption |
| --- | --- | --- |
| 1. Declaration and preview | Blocked. Generic §§5–9 only. | Show the exact permissions, field vocabulary, retention, deletion and failure policy at version-specific opt-in. Verify enforcement and revocation. |
| 2. Identity and signature | Blocked. Input name and version agreement proves no provenance. | Verify a maintainer-signed release, pin name, version and definition hash, reject mismatches before reads and require renewed opt-in on change. |
| 3. Threat model | Blocked. G7 describes the generic boundary. | Review and approve the candidate's actual transport, authority, authentication, data flows and residual risks. |
| 4. Failure tests | Partial, blocking. G19/G67 validation plus G69 real local I/O and synthetic reports below. | Demonstrate permission refusal, interruption, race, stop, cleanup and truthful end-to-end failure reports through the candidate and its actual lifecycle. |
| 5. Versioned corpus | Passed for the harness. [Adapter events v1](../corpus/adapter-events/v1/README.md) publishes provenance, mismatches, rates and limits. | Repeat with candidate-specific labels and approved IDs before claiming provider performance. |
| 6. Privacy | Partial, blocking. Zero forbidden fields emitted in 160 local report probes. | Repeat across the actual adapter and final reporting surfaces, including errors, logs and allowed-field abuse. |
| 7. Independent review | Blocked. This development audit is internal. | Obtain independent review of the specific boundary and resolve findings. |
| 8. Owner approval | Blocked. No approval for any candidate. | Record explicit owner sign-off for that exact adapter and version. |

Only after passage may wiring proceed with scan placement, partial coverage,
exit-code and benign-workspace tests. Default-off behavior must remain intact.

## 3. Policy and tests

Sections 3, 4, 6, 7 and 10 now agree. Recognized forbidden event keys,
including executable keys, reject the event even with null values. The
first rejection suppresses claims and the fourth disables processing.
Unknown extra fields and extra document keys invalidate the document.
Any drop or incomplete source also nulls IDs, severity and type counts
and the count sum. Diagnostic counts survive, including validated prefixes.
The source-completeness input is a test parameter. No scan supplies it.

Run `PYTHONPATH=tests python3 -m unittest test_g69 test_bastionglass.AdapterEvents`.
The test driver reads temporary files in 128-byte chunks with a one-byte
overflow probe. A mode-000 open fails in a child, a replacement changes
the pathname's identity, SIGINT interrupts after a chunk, and a cooperative
stop request prevents a second read. Assertions check serialized failure
reports, missing and empty files, malformed JSON, oversize and recovery.
The driver lives only in tests. It cannot establish cancellation of blocked
I/O, persistent owner revocation or production cleanup. Privacy cases pass
through real file reads and harness summaries or the driver's fixed error
envelope. There is no deployed adapter report path to exercise.

## 4. Results and limits

The ten labeled documents produced one false positive, five false negatives
and one cap drop. Four misses reflect required suppression or invalid input.
The remaining miss and the false positive show how providers can omit or
invent claims. Complete synthetic summaries still echo syntactically valid
identities and finding IDs. A real integration needs an approved pin and
finite ID vocabulary before report emission.

All source v1–v20 mismatch sets reproduced exactly as recorded under G33
in [MILESTONES](MILESTONES.md). The 64-file benign workspace retains the
expected b04 single-file candidate and zero pairs of either kind. No new
benign findings. See the [rotating audit](MAINTENANCE.md#g69-rotating-audit-and-research)
for research, vendor dates and follow-up.
