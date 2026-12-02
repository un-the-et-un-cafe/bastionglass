# Auditor's guide

## Shortest useful audit

1. Read `THREAT_MODEL.md` and confirm the deployment uses only an authorized project allowlist.
2. Review the sole runtime module, `bastionglass.py`, from imports through CLI. No third-party dependencies or plugin loading exists.
3. Inspect all path opens: `open_workspace`, `open_project`, `read_source`. Check descriptor lifetime, `O_NOFOLLOW`, regular-file/single-link rules, size accounting and metadata comparisons.
4. Review each `RULES` pattern. They are candidate heuristics, not malware verdicts; confirm matches never leave memory as plaintext.
5. Review report construction and `RedactedParser.error`. Confirm no path, source excerpt, environment value or raw exception enters reports.
6. Review `analyze_synthetic_traffic` and `analyze_adapter_events`. Exact-key validation is intentional; there is no network collector and no live adapter connected — the adapter harness validates synthetic documents only.
7. Run the test suite and inspect negative tests. Review the explicit false-positive and false-negative examples.
8. Inspect publication files individually. Do not commit scan reports, real traffic, baselines or private source even if `.gitignore` would allow them.

## Rule-to-test map

All named tests are in `tests/test_bastionglass.py`.

| Runtime rule or contract | Direct evidence |
|---|---|
| `secret.private_key_marker` | `test_private_key_marker_candidate` |
| `secret.literal_credential_candidate` | `test_secret_candidates_never_echo_value` |
| `code.dynamic_execution_candidate` | `test_code_heuristics_are_candidates_not_malware`, `test_comments_can_be_false_positives` |
| `code.shell_execution_candidate` | `test_code_heuristics_are_candidates_not_malware` |
| `code.unsafe_deserialization_candidate` | `test_code_heuristics_are_candidates_not_malware` |
| `code.tls_verification_disabled_candidate` | `test_code_heuristics_are_candidates_not_malware` |
| `code.remote_pipe_to_shell_candidate` | `test_remote_pipe_to_shell_detected`, `test_remote_pipe_to_shell_negatives`, `test_remote_pipe_to_shell_in_shell_script` |
| `code.env_exfiltration_candidate` | `test_env_exfiltration_detected`, `test_env_exfiltration_negatives`, `test_env_exfiltration_in_shell_script` |
| `code.encoded_payload_to_shell_candidate` | `test_encoded_payload_to_shell_detected`, `test_encoded_payload_to_shell_negatives`, `test_encoded_payload_to_shell_in_shell_script` |
| `code.credential_in_network_data_candidate` | `test_credential_in_network_data_detected`, `test_credential_in_network_data_negatives`, `test_credential_in_network_data_in_shell_script`, `test_credential_in_network_data_private_key_overlap` |
| `code.credential_in_header_or_url_candidate` | `test_credential_in_header_or_url_detected`, `test_credential_in_header_case_insensitive_detected`, `test_credential_in_header_case_insensitive_in_shell_script`, `test_credential_in_header_or_url_negatives`, `test_credential_in_header_or_url_in_shell_script`, `test_credential_in_header_or_url_malformed_not_processed`, `test_credential_in_header_or_url_size_cap`, `test_credential_in_non_http_url_detected`, `test_credential_in_non_http_url_in_shell_script`, `test_credential_in_non_http_url_many_lines_stay_fast`, `test_credential_in_url_narrowing_detected`, `test_credential_in_url_narrowing_negatives`, `test_credential_in_url_narrowing_many_lines_stay_fast` |
| `code.credential_in_other_header_candidate` | `test_credential_in_other_header_detected`, `test_credential_in_other_header_negatives`, `test_credential_in_other_header_in_shell_script`, `test_credential_in_other_header_malformed_not_processed`, `test_credential_in_other_header_size_cap`, `test_credential_in_other_header_private_key_overlap` |
| `code.split_download_and_execute_candidate` | `test_split_download_and_execute_detected`, `test_split_download_and_execute_negatives`, `test_split_download_and_execute_in_shell_script`, `test_split_download_and_execute_malformed_not_processed`, `test_split_download_and_execute_size_cap` |
| `code.split_download_and_execute_remote_name_candidate` | `test_split_download_and_execute_remote_name_detected`, `test_split_download_and_execute_remote_name_negatives`, `test_split_download_and_execute_remote_name_in_shell_script`, `test_split_download_and_execute_remote_name_malformed_not_processed`, `test_split_download_and_execute_remote_name_size_cap`, `test_split_download_and_execute_remote_name_many_downloads_stay_fast` |
| `code.archive_extract_and_execute_candidate` | `test_archive_extract_and_execute_detected`, `test_archive_extract_and_execute_negatives`, `test_archive_extract_and_execute_in_shell_script`, `test_archive_extract_and_execute_malformed_not_processed`, `test_archive_extract_and_execute_size_cap`, `test_archive_extract_and_execute_many_extractions_stay_fast` |
| Cross-file split download-and-execute correlation (G37; wired into `scan` since G40) | `test_cross_file_download_and_execute_detected`, `test_cross_file_download_and_execute_negatives`, `test_cross_file_prefix_name_matches_like_g25`, `test_cross_file_download_and_execute_in_shell_scripts`, `test_cross_file_download_and_execute_malformed_not_processed`, `test_cross_file_download_and_execute_size_cap`, `test_cross_file_distinct_download_names_capped`, `test_cross_file_download_and_execute_many_downloads_stay_fast`, `test_cross_file_correlations_capped_at_1000`, `test_shipped_corpus_v12_evaluates_clean`, `test_corpus_v12_schema_accepted`, `test_corpus_v12_schema_version_mismatch_rejected`, `test_corpus_v12_readme_matches_version`, `test_corpus_multifile_entry_measured`, `test_corpus_multifile_entry_malformed_rejected`, `test_corpus_multifile_mismatch_recorded`, `test_corpus_multifile_oversize_fixture_rejected`, `test_cross_file_suppressed_when_execution_file_downloads_name`, `test_scan_reports_cross_file_correlation`, `test_scan_cross_file_correlation_negatives`, `test_scan_cross_file_correlation_partial_scan_remaps_indices`, `test_scan_cross_file_correlation_all_unreadable`, `test_scan_cross_file_correlation_name_cap_rejected`, `test_cross_file_correlation_affects_cli_exit_code`, `test_whole_benign_set_produces_no_cross_file_correlation` |
| Cross-file archive-extraction correlation (G43; wired into `scan` since G46) | `test_cross_file_archive_extract_and_execute_detected`, `test_cross_file_archive_extract_and_execute_negatives`, `test_cross_file_archive_longest_root_first`, `test_cross_file_archive_extract_and_execute_in_shell_scripts`, `test_cross_file_archive_extract_and_execute_malformed_not_processed`, `test_cross_file_archive_extract_and_execute_size_cap`, `test_cross_file_distinct_extraction_roots_capped`, `test_cross_file_archive_extract_and_execute_many_extractions_stay_fast`, `test_cross_file_archive_correlations_capped_at_1000`, `test_cross_file_archive_suppressed_when_execution_file_extracts_root`, `test_whole_benign_set_produces_no_cross_file_archive_correlation`, `test_benign_extract_release_inspect_pair_does_not_correlate`, `test_benign_extract_bundle_inspect_pair_does_not_correlate`, `test_benign_extract_to_opt_verify_pair_does_not_correlate`, `test_benign_extract_app_data_local_tool_pair_does_not_correlate`, `test_benign_extract_docs_local_tool_pair_does_not_correlate`, `test_benign_extract_to_stage_build_pair_does_not_correlate`, `test_shipped_corpus_v14_evaluates_clean`, `test_corpus_v14_schema_accepted`, `test_corpus_v14_schema_version_mismatch_rejected`, `test_corpus_v14_readme_matches_version`, `test_corpus_archive_multifile_entry_measured`, `test_corpus_archive_multifile_mismatch_recorded`, `test_corpus_archive_multifile_entry_malformed_rejected`, `test_shipped_corpus_v15_evaluates_clean`, `test_corpus_v15_schema_accepted`, `test_corpus_v15_schema_version_mismatch_rejected`, `test_corpus_v15_readme_matches_version`, `test_corpus_v15_archive_multifile_entry_measured`, `test_corpus_v15_archive_multifile_mismatch_recorded`, `test_corpus_v15_archive_multifile_entry_malformed_rejected`, `test_scan_reports_cross_file_archive_correlation`, `test_scan_cross_file_archive_correlation_negatives`, `test_scan_cross_file_archive_correlation_partial_scan_remaps_indices`, `test_scan_cross_file_archive_correlation_all_unreadable`, `test_scan_cross_file_archive_correlation_root_cap_rejected`, `test_cross_file_archive_correlation_affects_cli_exit_code`, `test_whole_benign_set_produces_no_cross_file_archive_correlation` |
| No complete-detection claim | `test_obfuscated_example_is_explicit_detection_limit`, `test_no_live_visibility_claim` |
| Sensitive path exclusion | `test_sensitive_names_rejected`, `test_workspace_broad_and_sensitive_roots_rejected`, `test_workspace_below_home_root_accepted_by_validation`, `test_workspace_home_root_and_dot_components_rejected`, `test_workspace_malformed_and_oversized_home_paths_rejected` |
| Traversal/symlink/hardlink exclusion | `test_path_traversal_and_dotpaths_rejected`, all symlink tests, `test_hardlink_rejected` |
| Nonblocking special-file rejection | `test_fifo_does_not_block`, `test_directory_is_not_source` |
| File and total read limits | `test_file_size_cap`, `test_total_cap_marks_incomplete`, `test_failed_read_bytes_still_count_against_total_budget` |
| Complete-read accounting | `test_early_eof_is_not_a_complete_observation`, `test_partial_read_then_eof_retains_accounting_without_hash`, `test_short_chunks_that_reach_expected_size_are_accepted`, `test_empty_file_is_a_complete_zero_byte_observation` |
| Race observations | `test_opened_descriptor_survives_path_replacement_without_following_link`, `test_content_mutation_during_read_is_rejected`, `test_symlink_swap_before_open_is_rejected` |
| Redacted reports/errors | `test_safe_scan_has_no_contents_or_paths`, `test_missing_file_error_is_fixed_and_redacted`, `test_invalid_cli_arguments_are_redacted` |
| Explicit baseline binding | `test_hash_baseline_is_read_only_and_explicit`, `test_baseline_scope_or_incomplete_cannot_match` |
| Runtime evidence limits | `test_runtime_observation_labels_backports_and_coverage_unknown` |
| SQLite library advisory review | `test_g6_sqlite_3540_boundary`, `test_g6_sqlite_advisory_set`, `test_g6_sqlite_other_series_remain_unknown`, `test_g6_sqlite_unparseable_not_echoed`, `test_g6_sqlite_runtime_uses_linked_library`, `test_g6_sqlite_review_flag_affects_cli_exit_without_vulnerability_verdict` |
| Advisory snapshot freshness | `test_advisory_snapshot_freshness_window`, `test_g4_snapshot_evidence_refreshed_and_window`, `test_runtime_advisories_carry_snapshot_freshness`, `test_stale_advisory_snapshot_requires_review_exit` |
| No network/subprocess imports | `test_no_subprocess_or_network_imports` (structural check only, not a sandbox) |
| Synthetic-only traffic | `test_live_input_rejected`, `test_aggregate_only` |
| No private network fields | `test_payload_and_destination_fields_rejected`, `test_unknown_enums_rejected` |
| Benign regression fixtures (false-positive guard) | `test_shipped_benign_fixtures_scan_clean`, `test_benign_set_is_nonempty_and_scannable`, `test_benign_guard_would_catch_a_known_bad_pattern`, `test_benign_scan_report_never_echoes_fixture_content`, `test_benign_set_covers_each_named_shape`, `test_benign_remote_name_downloads_scan_clean`, `test_benign_header_bearing_curl_uses_variables_only`, `test_benign_data_payloads_carry_no_literal_token`, `test_benign_python_header_fetch_scans_clean`, `test_benign_url_token_position_shapes_scan_clean` |
| Traffic parser bounds | `test_size_event_and_number_limits`, `test_duplicate_nonfinite_nested_and_malformed_rejected`, `test_utf16_and_utf32_are_rejected_even_with_valid_json` |
| Adapter-event harness (synthetic only, G19) | `test_valid_document_aggregates_metadata_only`, `test_empty_document_is_a_valid_empty_summary`, `test_forbidden_field_rejects_whole_event_and_counts`, `test_forbidden_field_with_null_value_still_rejected`, `test_executable_fields_are_forbidden`, `test_forbidden_field_name_match_is_case_insensitive`, `test_forbidden_threshold_disables_adapter_for_the_run`, `test_events_over_cap_are_dropped_and_counted_never_read`, `test_extra_unknown_field_rejects_document`, `test_malformed_documents_rejected`, `test_event_field_validation`, `test_retention_limits_no_state_no_writes_no_echo` |

## Review gates

- Unit tests must pass. A failed security-negative test blocks adoption.
- Source read/write/network behavior must match documentation and permission design.
- Every new finding class must declare evidence strength, likely false positives and detection gaps.
- Verify archive and commit hashes independently before distribution. Signing/authentication is separate from hashing.
- At least one independent code review is required before treating a release candidate as reviewed. Independent review is not an external penetration test or certification.
- Do not claim a percentage of security coverage from test counts. Tests demonstrate only their stated cases.

## Publication checklist

Publish only the reviewed source, synthetic fixtures, tests, documentation and license. Keep runtime observations and local reports private. Check staged files, all committed history and generated archives for accidental data. A clean heuristic secret scan cannot prove that all sensitive data was excluded; manual file review remains necessary.
