# Test skip / xfail audit

Audit date: 2026-12-21. Full-suite run (`python3 -m pytest tests -rsx`) on a base environment: 11468 passed, 107 skipped, 0 xfail, 0 xpass (2 pre-existing unrelated failures in tests/test_pipeline_e2e.py, not skips).

## Classification

Every skip falls in one of these classes:

- **missing-dep**: an optional Python package or external binary is not installed. The test runs in CI/dev environments that have it. Correct as is.
- **opt-in**: gated on an environment variable on purpose (live/networked runs).
- **host-dependent**: needs something about the host (e.g. an older Python interpreter).
- **latent-bug**: skip hides a real defect. None found.
- **obsolete**: test no longer relevant. None found.

No `xfail` markers exist in `tests/`. No skip was found that is unnecessary: none can be re-enabled in an environment lacking the dependency.

## Inventory (skips observed: 107)

| File | Count | Reason | Class |
|---|---|---|---|
| tests/test_cairo_integration.py | 22 | caracal binary not available (CARACAL_BIN) | missing-dep |
| tests/test_revert_invariant_reasoning.py | 32 | forge not installed | missing-dep |
| tests/test_revert_invariant_executor.py | 7 | forge not installed | missing-dep |
| tests/test_revert_invariant_findings.py | 2 | forge not installed | missing-dep |
| tests/test_ml_invariant_system.py | 10 | Foundry not installed | missing-dep |
| tests/test_exploit_validator.py, tests/test_foundry_scaffold.py | 2 | forge not installed | missing-dep |
| tests/test_economic_harness.py | 2 | echidna not installed | missing-dep |
| tests/test_rest_api.py, tests/test_core_adapters_low_cov.py | 7 | django / rest_framework not installed | missing-dep |
| tests/test_websocket_api.py, test_websocket_api_helpers.py, test_websocket_api_coverage.py | 12 | fastapi not installed | missing-dep |
| tests/test_mcp_remote.py | 3 | starlette not installed | missing-dep |
| tests/test_triage_ranker.py, test_cli_rank_integration.py, test_fp_ml_classifier.py, test_functionality_regressions.py, test_security_regressions.py | 10 | scikit-learn / trained triage model missing | missing-dep |
| tests/test_vuln_verifier_adapter.py | 1 | z3 not installed | missing-dep |
| tests/test_metrics_dashboard_coverage.py, tests/test_utils.py | 2 | matplotlib not installed | missing-dep |
| tests/test_example_plugins.py | 1 | jsonschema not installed | missing-dep |
| tests/test_polkavm_resolc_adapter.py | 2 | needs MIESC_RESOLC_LIVE=1 and resolc resolvable | opt-in |
| tests/test_python_version_guard.py | 1 | no Python < 3.12 interpreter on host | host-dependent |
| tests/test_websocket_server.py | 1 | websockets installed, ImportError path untestable (inverse guard) | host-dependent |

## Conditional skips that did not trigger in this run

These are guarded skips that stay green when their data or tool is present: bundled sample `results.json` checks (tests/test_report_phase*.py, test_report_honesty.py), SmartBugs dataset checks (test_yul_assembly_safety_detector.py, test_smartbugs_detectors.py), paper artifact (test_evaluate_no_llm.py), solc (test_spec_runner.py), adapter-contract optional deps (test_adapter_contracts.py, test_integration.py), and the `slow` / Foundry marker gates in tests/conftest.py.

## How to run the skipped tests

Install the optional extras (`pip install django djangorestframework fastapi starlette scikit-learn z3-solver matplotlib jsonschema`), install Foundry (`forge`), echidna and caracal, and set `MIESC_RESOLC_LIVE=1` for the resolc live tests. List remaining skips with `python3 -m pytest tests -rs`.

## Conclusion

All observed skips are legitimate environment gates; nothing was re-enabled and no xfail needs removal. Re-run this audit when adding skip markers: each new skip must carry a reason string naming the missing dependency.
