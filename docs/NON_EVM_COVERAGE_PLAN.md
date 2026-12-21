# Non-EVM Adapter Test Coverage Plan
## Scope
This plan covers Move (Sui/Aptos), Cardano (Plutus/Aiken), Algorand (TEAL/PyTeal), NEAR (Rust) chain analyzers in miesc/adapters/*_adapter.py and Circom.
## Current state
| Adapter | Module | Auto-registered in chain registry | Tests before this plan |
|---|---|---|---|
| Move | miesc/adapters/move_adapter.py | No (register_move_analyzer() on demand) | none |
| Cardano | miesc/adapters/cardano_adapter.py | Yes (import time) | helpers only (tests/test_cardano_helpers.py) |
| Algorand | miesc/adapters/algorand_adapter.py | Yes (import time) | helpers only (tests/test_algorand_helpers.py) |
| NEAR | miesc/adapters/near_adapter.py | No (register_near_analyzer() on demand) | none |
| Circom | miesc/adapters/circom_analyzer_adapter.py | Yes (tool adapter, layer 8) | tests/test_circom_analyzer_adapter.py |
## Promotion decision
Promote to smoke-tested (beta candidate): Move, Cardano, Algorand, NEAR — each loads and yields findings on a fixture. Circom already covered, no action. Keep Move and NEAR as on-demand registration (no import-time side effect) until a CLI wiring decision is made.
## Smoke tests
tests/test_non_evm_smoke.py with fixtures in tests/fixtures/non_evm/ (near_vuln.rs, move_vuln.move, cardano_vuln.ak, cardano_vuln.hs, algorand_vuln.teal). Each asserts status success and expected finding types.
## Next steps
- per-detector unit tests for Move and NEAR (mirroring the Cardano/Algorand helper tests)
- negative (clean) fixtures to guard false positives
- decide registry auto-registration for Move/NEAR
