# Cardano / Plutus / Aiken analysis (experimental)

MIESC has a built-in **pattern-based** analyzer for Cardano smart contracts written
in Plutus (Haskell) or Aiken (`CardanoAnalyzer`, in
`miesc/adapters/cardano_adapter.py`). It is **experimental / roadmap**: detection is
regex and heuristic only, it has no measured results, and it is not wired into the
CLI. EVM is the production-ready surface. See [`docs/MULTICHAIN.md`](../MULTICHAIN.md)
for status across chains.

## Supported inputs

- A single Plutus source file (`.hs`) or Aiken source file (`.ak`). The language is
  picked from the extension; only for other extensions does the analyzer look at
  the content (`use aiken` means Aiken, `module X` means Plutus, default Plutus).
- Plutus: validators are recognized only by the type signature
  `mkValidator :: … -> … -> ScriptContext -> Bool`, and minting policies only by
  `mkMintingPolicy :: … -> ScriptContext -> Bool`. Validators under other names
  are not found.
- Aiken: validators are recognized by `validator name { … }` (optional
  parameters in parentheses). Only validators are parsed; `AikenParser.MINT_PATTERN`
  is defined but not used, so Aiken minting policies are not parsed as such.
- No directory scanning, no `aiken.toml` or cabal project handling: pass one file
  at a time. No compiled scripts (CBOR/UPLC), no on-chain addresses.

## Required tools

None. The analyzer is pure Python and ships with MIESC. No Aiken compiler, GHC or
Plutus toolchain is needed, and no external Cardano analysis tool is integrated.

## How to run

There is **no CLI command for Cardano today**. `miesc analyze` has no `.hs` or
`.ak` mapping and its `--chain` choices are `ethereum`, `vyper`, `move`,
`starknet` and `solana`. The `miesc scan validator.ak --chain cardano` examples in
`docs/MULTICHAIN.md` do not match the current CLI.

Use the Python API:

```python
from miesc.adapters.cardano_adapter import CardanoAnalyzer

result = CardanoAnalyzer().analyze("tests/fixtures/non_evm/cardano_vuln.ak")
# result["status"], result["findings"], result["contract"], result["properties_checked"]
```

Importing the module registers the analyzer with the chain registry
(`register_chain_analyzer`), but nothing in the CLI reads that registry for
Cardano.

## What it detects

Findings carry `type`, `line`, `message`, `severity` and `recommendation`. The
detector set depends on the language.

### Plutus (`detect_plutus_vulnerabilities`)

| Finding type | Severity | What it flags |
|---|---|---|
| `missing_datum_validation` | High | A `mkValidator` body with none of `findDatum`, `getDatum`, `txInfoData`, `Datum (` |
| `missing_signer_check` | High | A `mkValidator` body with none of `txSignedBy`, `signatories`, `txInfoSignatories`, `elem x signers` |
| `value_not_preserved` | Medium | A `mkValidator` body with none of `valuePaidTo`, `valueProduced`, `txOutValue`, `Ada.lovelaceValueOf` |
| `unauthorized_minting` | Critical | A `mkMintingPolicy` body with no signer pattern (as above) |
| `unbounded_computation` | Medium | File has `foldr`, `foldl` or `map (` and also `all inputs` or `all outputs` |
| `missing_context_check` | Medium | File has none of `ScriptContext`, `script_context`, `ctx.` |

The last two are file-wide checks (`_check_global_patterns`) and report line 1.
Validator body is the text after the signature up to the next top-level
`name ::` line, capped at 50 lines.

### Aiken (`detect_aiken_vulnerabilities`)

| Finding type | Severity | What it flags |
|---|---|---|
| `missing_signer_check` | High | A validator body with none of `list.has(… signator…`, `must_be_signed`, `extra_signatories` |
| `missing_datum_validation` | High | A validator whose body has no `datum:` or `expect … datum` but where a datum type was inferred (`datum: Type` in the body). In practice it rarely fires, since the inference needs the same `datum:` text. |
| `incomplete_pattern_match` | Medium | A validator with `x ->` clauses and none containing `_` or `else` |
| `double_satisfaction` | Critical | File matches `inputs … filter` (or the reverse) and has no `outputs_at` or `output … script` |
| `time_validity_bypass` | High | File mentions `deadline`, `expir` or `timeout` and has no `validity_range`, `valid_before` or `valid_after` |

The last two are file-wide and report line 1. The Aiken path does not run the
global `unbounded_computation` and `missing_context_check` checks.

`analyze(path, properties=[...])` accepts `SecurityProperty` values, but
`CardanoAnalyzer.detect_vulnerabilities` does not use them to filter: all
detectors run regardless.

### Declared but not detected

`CardanoVulnerability` also defines `datum_hijacking`, `redeemer_injection`,
`utxo_contention`, `missing_minting_check`, `token_name_collision`,
`weak_validator_logic`, `slot_manipulation`, `reference_input_manipulation`,
`missing_reference_validation`, `ada_calculation_error`,
`insufficient_collateral` and `script_hash_mismatch`. No detector emits them,
even though the module docstring and `docs/MULTICHAIN.md` list some of them. The
`CardanoPatternDetector` pattern dictionaries (`DOUBLE_SATISFACTION_PATTERNS`,
`DATUM_PATTERNS` and so on) are also not used by any detector.

## Output format

`analyze()` returns a dict: `status` (`success` or `error`), `analyzer`
(`CardanoAnalyzer`), `version`, `chain_type` (`cardano`), `language`,
`contract` (parsed functions and imports), `findings`, `execution_time` and
`properties_checked`. Each validator appears as a function in `contract`.
Findings are normalized by `AbstractChainAnalyzer.normalize_finding`. The finding
type is mapped to a generic category (`type`), and the original name is kept in
`original_type`. Extras are `validator` and `policy`. On an error, `status` is
`error` with an `error` message and no findings.

Running it on `tests/fixtures/non_evm/cardano_vuln.ak`:

```aiken
use aiken/list

validator escrow {
  spend(datum: Option<Data>, redeemer: Data, ctx: Data) {
    True
  }
}
```

gives one finding (trimmed):

```python
{
  "id": "cardano-access_control-3",
  "type": "access_control",
  "original_type": "missing_signer_check",
  "severity": "High",
  "confidence": 0.8,
  "location": {"file": "tests/fixtures/non_evm/cardano_vuln.ak", "line": 3},
  "message": "Validator 'escrow' may not check transaction signers",
  "recommendation": "Add list.has(signatories, required_signer) check",
  "chain_type": "cardano",
  "validator": "escrow",
}
```

The top-level `language` field of the result is `plutus` even for this Aiken
file (the analyzer is constructed with the Plutus language); the parsed
`contract.language` is `aiken`.

## Maturity

**Experimental / roadmap.** `tests/test_cardano_helpers.py` exercises the global
pattern checks, language detection and the Plutus and Aiken detectors on small
snippets. The one fixture, `cardano_vuln.ak`, is a single trivial validator and
there are no fixed counterparts. There is no measured recall or precision, so do
not cite detection rates.

## Known limitations

- Regex matching only: no Haskell or Aiken parse, no symbolic execution, no formal
  verification. Comments and strings are not blanked, so they can cause matches.
- Plutus validators must be named via `mkValidator` / `mkMintingPolicy`
  signatures; other styles (for example typed validators or
  `PlutusTx.compile` wrappers) are missed and then produce no per-validator
  findings.
- Checks only look for the presence of keywords (`txSignedBy`, `expect`…). They do
  not check that the right key or datum field is verified.
- The Plutus validator body is a 50-line text window, and signer and datum
  patterns may match in code that is not part of the validator.
- Several file-wide checks (`missing_context_check`, `time_validity_bypass`,
  `double_satisfaction`) have no location beyond line 1.
- Newer Aiken syntax may not be fully understood: the fixture's `spend(...)`
  handlers are not parsed individually, the whole `validator { … }` block is one
  unit, and parameters are read only from `validator name(…)`.
- A `0 findings` result is not a clean verdict.
- There is no CLI entry point yet (see *How to run*).
