"""Per-detector unit tests for the Move adapter (pure logic, no Move tooling).

Complements test_move_shift_overflow.py and test_sui_move_detectors.py, which cover
the shift-overflow, flash-loan receipt, mutating-query and capability-minting checks.
"""

from __future__ import annotations

from miesc.adapters.move_adapter import (
    MoveAnalyzer,
    MoveChainVariant,
    MovePatternDetector,
    MoveVulnerability,
)
from miesc.core.chain_abstraction import ChainType, SecurityProperty


def _matches(src):
    return MovePatternDetector().detect_patterns(src, "m.move")


def _lines(src, pattern):
    return [m["line"] for m in _matches(src) if m["pattern"] == pattern]


def _parse(tmp_path, source):
    path = tmp_path / "m.move"
    path.write_text(source)
    analyzer = MoveAnalyzer()
    return analyzer, analyzer.parse(path)


def _findings(tmp_path, source, properties=None):
    analyzer, contract = _parse(tmp_path, source)
    return analyzer.detect_vulnerabilities(contract, properties)


def _types(findings):
    return {f.get("original_type") for f in findings}


class TestPatternDetector:
    def test_capability_patterns(self):
        src = (
            "struct AdminCap has key { id: UID }\n"
            "struct OwnerThing has key { id: UID }\n"
            "public fun f(cap: &mut MintCap) {}\n"
        )
        assert _lines(src, "capability_struct") == [1]
        assert _lines(src, "admin_struct") == [1]
        assert _lines(src, "owner_struct") == [2]
        assert _lines(src, "mutable_cap_ref") == [3]
        assert _lines(src, "public_cap_param") == [3]

    def test_object_patterns(self):
        src = (
            "let id = object::new(ctx);\n"
            "transfer::public_transfer(x, a);\n"
            "object::delete(id);\n"
            "dynamic_field::add(&mut id, 1, 2);\n"
            "dynamic_object_field::add(&mut id, 1, o);\n"
            "fun f(u: &mut UID) {}\n"
        )
        assert _lines(src, "object_creation") == [1]
        assert _lines(src, "object_transfer") == [2]
        assert _lines(src, "object_deletion") == [3]
        assert _lines(src, "dynamic_field") == [4]
        assert _lines(src, "dynamic_object_field") == [5]
        assert _lines(src, "mutable_uid") == [6]

    def test_entry_patterns(self):
        src = "public entry fun a() {}\nentry fun b() {}\npublic fun c<T>() {}\n"
        assert _lines(src, "public_entry") == [1]
        assert _lines(src, "entry_function") == [1, 2]
        assert _lines(src, "public_generic") == [3]

    def test_dangerous_patterns(self):
        src = (
            "fun f() { abort 7 }\n"
            "assert!(x > 0, 1);\n"
            "borrow_global_mut<Coin>(a);\n"
            "move_to<Coin>(s, c);\n"
            "move_from<Coin>(a);\n"
        )
        assert _lines(src, "abort_code") == [1]
        assert _lines(src, "assert_macro") == [2]
        assert _lines(src, "borrow_global_mut") == [3]
        assert _lines(src, "move_to") == [4]
        assert _lines(src, "move_from") == [5]

    def test_arithmetic_and_witness_patterns(self):
        src = (
            "let a = b + c;\nlet d = (x as u128);\nstruct W has drop {}\nfun init(witness: W) {}\n"
        )
        assert _lines(src, "unchecked_add") == [1]
        assert _lines(src, "type_cast") == [2]
        assert _lines(src, "witness_candidate") == [3]
        assert _lines(src, "init_with_witness") == [4]

    def test_flash_patterns(self):
        src = "fun flash_borrow() {}\nstruct hot_potato {}\n"
        assert _lines(src, "flash_function") == [1]
        assert _lines(src, "hot_potato") == [2]

    def test_clean_source_has_no_matches(self):
        assert _matches("module a::m;\nconst X: u8 = 1;\n") == []


class TestParse:
    SUI = (
        "module sui_pkg::vault {\n"
        "    use sui::object::UID;\n"
        "    friend sui_pkg::other;\n"
        "    struct VaultCap has key, store { id: UID }\n"
        "    public entry fun run(cap: &VaultCap) {}\n"
        "}\n"
    )

    def test_sui_variant_and_module_metadata(self, tmp_path):
        analyzer, contract = _parse(tmp_path, self.SUI)
        assert analyzer.variant == MoveChainVariant.SUI
        assert contract.chain_type == ChainType.SUI
        assert contract.name == "vault"
        assert contract.compiler_version == "sui_pkg"
        assert "sui::object::UID" in contract.imports
        assert contract.inherits_from == ["sui_pkg::other"]

    def test_aptos_variant(self, tmp_path):
        analyzer, contract = _parse(
            tmp_path, "module 0x1::m {\n    use aptos_framework::coin;\n}\n"
        )
        assert analyzer.variant == MoveChainVariant.APTOS
        assert contract.chain_type == ChainType.APTOS

    def test_structs_and_functions_extracted(self, tmp_path):
        _, contract = _parse(tmp_path, self.SUI)
        assert "VaultCap" in {v.name for v in contract.variables}
        assert "run" in {f.name for f in contract.functions}


class TestPatternFindings:
    def test_flash_and_hot_potato_names_are_leads_not_findings(self, tmp_path):
        src = "module a::m {\n    fun flash_borrow() {}\n    struct hot_potato {}\n}\n"
        assert _findings(tmp_path, src) == []

    def test_pattern_to_finding_drops_info_severity(self, tmp_path):
        analyzer, contract = _parse(tmp_path, "module a::m {}\n")
        match = {"pattern": "flash_function", "severity": "info", "file": "m", "line": 1}
        assert analyzer._pattern_to_finding(match, contract) is None

    def test_pattern_to_finding_reports_medium_flash(self, tmp_path):
        analyzer, contract = _parse(tmp_path, "module a::m {}\n")
        match = {"pattern": "flash_function", "severity": "Medium", "file": "m", "line": 4}
        out = analyzer._pattern_to_finding(match, contract)
        assert out["original_type"] == "flash_function"
        assert out["location"]["line"] == 4

    def test_info_and_unreported_patterns_are_dropped(self, tmp_path):
        src = "module a::m {\n    fun f(x: u64) { assert!(x > 0, 1); abort 3 }\n}\n"
        assert _findings(tmp_path, src) == []


class TestCapabilityHandling:
    def test_public_mut_cap_param_flagged(self, tmp_path):
        src = (
            "module a::m {\n"
            "    struct AdminCap has key { id: UID }\n"
            "    public fun change(cap: &mut AdminCap) {}\n"
            "}\n"
        )
        analyzer, contract = _parse(tmp_path, src)
        out = analyzer._check_capability_handling(contract)
        assert [f["original_type"] for f in out] == [MoveVulnerability.CAPABILITY_LEAK.value]
        assert out[0]["location"]["line"] == 3

    def test_immutable_cap_param_clean(self, tmp_path):
        src = (
            "module a::m {\n"
            "    struct AdminCap has key { id: UID }\n"
            "    public fun change(cap: &AdminCap) {}\n"
            "}\n"
        )
        analyzer, contract = _parse(tmp_path, src)
        assert analyzer._check_capability_handling(contract) == []


class TestObjectSafety:
    SRC = (
        "module sui::m {\n"
        "    public entry fun touch_shared(pool: &mut Pool) {\n"
        "        pool.x = 1;\n"
        "    }\n"
        "}\n"
    )

    def test_shared_entry_mutation_flagged(self, tmp_path):
        src = (
            "module sui::m {\n"
            "    public entry fun shared_touch(pool: &mut Pool) {\n"
            "        let r = &mut pool.x;\n"
            "    }\n"
            "}\n"
        )
        f = _findings(tmp_path, src, [SecurityProperty.STATE_HANDLING])
        hits = [x for x in f if x.get("original_type") == "object_ownership"]
        assert len(hits) == 1
        assert hits[0]["location"]["line"] == 2

    def test_properties_gate_checks(self, tmp_path):
        only_arith = _findings(tmp_path, self.SRC, [SecurityProperty.ARITHMETIC])
        assert MoveVulnerability.OBJECT_OWNERSHIP.value not in _types(only_arith)

    def test_aptos_variant_skips_object_safety(self, tmp_path):
        analyzer, contract = _parse(tmp_path, self.SRC)
        analyzer.variant = MoveChainVariant.APTOS
        assert analyzer._check_object_safety(contract) == []
