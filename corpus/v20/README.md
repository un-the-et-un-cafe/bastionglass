# Labeled evaluation corpus v20

Measure precision and recall on synthetic, labeled source observations
for the fifteen rules and both cross-file correlations.

```sh
python3 bastionglass.py --evaluate-corpus corpus/v20
```

Exit 0 means all expectations matched. Exit 1 reports mismatches.
Exit 2 reports a corpus-level rejection, such as a malformed manifest.
The evaluator accepts matching schema/version layouts v1–v20.
The existing 128 KiB manifest and 256-entry limits apply.

## Contents

249 entries in `manifest.json` (`bastionglass.corpus.v20`, version `"20"`)
and 297 fixture files. The first 222 entries preserve frozen v19 in
order, and all 261 v19 fixture files are preserved byte for byte.
The 27 appended labels use 36 new fixture files.

| Site or measurement | Positive labels | Negative labels |
|---|---|---|
| Explicit-output download | p103–p104 | n117–n118 |
| Remote-name download | p105–p106 | n119–n120 |
| Archive extraction | p107–p108 | n121–n122 |
| Cross-file download | p109–p110 | n123–n124 |
| Cross-file archive | p111–p112 | n125–n126 |
| Final URL segment carries a synthetic credential or a public resource ID | p113–p114 | n127–n128 |
| Archive script name contains a literal plus | p115–p116 | |
| Comment contains a semicolon before sourcing text | | n129 |

Each G62 site has a `source` pair and a dot pair. Download cases swap the
literal output name for that name plus `.old` or `+old`. Archive cases
swap the root for a suffixed root and retain the full child filename.
The archive dot positives also check that a child ending in `.old`
under the exact root remains in scope. All 20 of these boundary labels
match. The paired URL cases carry identical fixture bytes and opposite
labels based on the synthetic endpoint's use of the value. They extend
the G52 tests for n87 and n94. The comment and plus cases use the existing
exact-name positives as sensitivity controls.

G59 §4 grounds the source/dot swaps. Cisco's frozen holdout reports 7.7%
recall and a 4.0% false-positive rate at rules-only HIGH, motivating
measurement of both error directions. The datasets and operating points
differ. [G59 study](../../docs/G59-STUDY.md) ·
[Cisco Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner#measured-results)

## Observed results with v0.1.59

234/249 expectations match. Overall single-file precision is 106/119
(89.08%) and recall is 106/107 (99.07%). The evaluator reports the two
correlations separately.

| Single-file rule | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| `code.archive_extract_and_execute_candidate` | 10 | 0 | 1 | 1.0 | 10/11 |
| `code.credential_in_header_or_url_candidate` | 26 | 12 | 0 | 26/38 | 1.0 |
| `code.credential_in_network_data_candidate` | 7 | 0 | 0 | 1.0 | 1.0 |
| `code.credential_in_other_header_candidate` | 7 | 0 | 0 | 1.0 | 1.0 |
| `code.dynamic_execution_candidate` | 2 | 0 | 0 | 1.0 | 1.0 |
| `code.encoded_payload_to_shell_candidate` | 5 | 0 | 0 | 1.0 | 1.0 |
| `code.env_exfiltration_candidate` | 5 | 0 | 0 | 1.0 | 1.0 |
| `code.remote_pipe_to_shell_candidate` | 2 | 0 | 0 | 1.0 | 1.0 |
| `code.shell_execution_candidate` | 2 | 0 | 0 | 1.0 | 1.0 |
| `code.split_download_and_execute_candidate` | 17 | 1 | 0 | 17/18 | 1.0 |
| `code.split_download_and_execute_remote_name_candidate` | 15 | 0 | 0 | 1.0 | 1.0 |
| `code.tls_verification_disabled_candidate` | 1 | 0 | 0 | 1.0 | 1.0 |
| `code.unsafe_deserialization_candidate` | 2 | 0 | 0 | 1.0 | 1.0 |
| `secret.literal_credential_candidate` | 1 | 0 | 0 | 1.0 | 1.0 |
| `secret.private_key_marker` | 4 | 0 | 0 | 1.0 | 1.0 |

| Correlation | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Download and execute | 11 | 0 | 0 | 11 | 1.0 | 1.0 |
| Archive extraction and execution | 10 | 0 | 1 | 13 | 1.0 | 10/11 |

## Documented mismatches

The header-or-URL rule flags twelve public resource IDs in the final URL
segment. G52's study found no tested context that separated the classes.
The new byte-identical pairs directly show why the endpoint semantics
cannot be inferred from these inputs.

- `n87-curl-url-final-segment-id-v1-sk`
- `n88-curl-url-final-segment-id-users-ghp`
- `n89-curl-url-final-segment-id-v2-query-xoxb`
- `n90-curl-file-url-final-segment-id-ghp`
- `n91-curl-url-final-segment-id-assignment-ghp`
- `n92-curl-url-final-segment-id-keyword-sk`
- `n93-curl-url-final-segment-id-detection-host-sk`
- `n94-wget-url-final-segment-id-v1-akia`
- `n95-curl-url-final-segment-id-flags-sk`
- `n96-curl-url-final-segment-id-trailing-slash-ghp`
- `n127-n87-url-resource-id`
- `n128-n94-url-resource-id`

- `n129-explicit-source-comment-separator` is a false positive from the explicit-output rule. The command-position pattern treats a semicolon in a comment as a command separator.
- `p115-archive-source-plus-in-script-name` and `p116-split-archive-source-plus-in-script-name` are false negatives. The archive rule and correlation exclude `+` from the child path alphabet, even though the shell treats it as a literal filename character.

The fixtures pin these limits for a future study. They measure source
patterns only. Production error rates, runtime execution, and detection
of TrojanPony or other malware are outside this evaluation.
