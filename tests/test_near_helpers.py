"""Tests for the NEAR adapter detectors (pure logic, no network or NEAR tooling)."""

from __future__ import annotations

from miesc.adapters.near_adapter import (
    NearAnalyzer,
    NearPatternDetector,
    NearVulnerability,
    register_near_analyzer,
)
from miesc.core.chain_abstraction import (
    ChainType,
    SecurityProperty,
    get_analyzer_for_chain,
)


def _analyze(tmp_path, source, properties=None):
    path = tmp_path / "contract.rs"
    path.write_text(source)
    analyzer = NearAnalyzer()
    contract = analyzer.parse(path)
    return analyzer.detect_vulnerabilities(contract, properties)


def _types(findings):
    return {f.get("original_type") for f in findings}


def _patterns(src):
    return {m["pattern"] for m in NearPatternDetector().detect_patterns(src, "x.rs")}


class TestPatternDetector:
    def test_unwrap_panic_positive(self):
        p = _patterns('let a = x.unwrap();\npanic!("no");')
        assert {"unwrap_usage", "panic_macro"} <= p

    def test_unwrap_panic_clean(self):
        p = _patterns("let a = x.unwrap_or(0);")
        assert "unwrap_usage" not in p and "panic_macro" not in p

    def test_random_seed(self):
        assert "random_seed" in _patterns("let s = env::random_seed();")
        assert "random_seed" not in _patterns("let s = 1;")

    def test_unbounded_loop(self):
        assert "unbounded_loop" in _patterns("for x in items.iter() {}")
        assert "unbounded_loop" not in _patterns("for x in items.take(5) {}")

    def test_public_callback(self):
        assert "public_callback" in _patterns("pub fn on_callback(&mut self) {}")
        assert "private_callback" in _patterns("#[private] pub fn on_callback(&mut self) {}")

    def test_missing_predecessor(self):
        assert "missing_predecessor" in _patterns("pub fn set(&mut self) { self.a = 1; }")
        assert "missing_predecessor" not in _patterns("fn set(&mut self) { self.a = 1; }")


UNPROTECTED = """
use near_sdk::near_bindgen;
#[near_bindgen]
pub struct Contract { owner: String }
#[near_bindgen]
impl Contract {
    pub fn set_owner(&mut self, o: String) {
        self.owner = o;
    }
}
"""

PROTECTED = """
use near_sdk::near_bindgen;
#[near_bindgen]
pub struct Contract { owner: String }
#[near_bindgen]
impl Contract {
    pub fn set_owner(&mut self, o: String) {
        require!(env::predecessor_account_id() == self.owner);
        self.owner = o;
    }
}
"""


class TestAccessControl:
    def test_positive(self, tmp_path):
        f = _analyze(tmp_path, UNPROTECTED, [SecurityProperty.ACCESS_CONTROL])
        assert NearVulnerability.MISSING_PREDECESSOR_CHECK.value in _types(f)

    def test_clean(self, tmp_path):
        f = _analyze(tmp_path, PROTECTED, [SecurityProperty.ACCESS_CONTROL])
        assert NearVulnerability.MISSING_PREDECESSOR_CHECK.value not in _types(f)

    def test_init_skipped(self, tmp_path):
        src = UNPROTECTED.replace("    pub fn set_owner", "    #[init]\n    pub fn set_owner")
        f = _analyze(tmp_path, src, [SecurityProperty.ACCESS_CONTROL])
        assert NearVulnerability.MISSING_PREDECESSOR_CHECK.value not in _types(f)


class TestCallbackSafety:
    def test_positive(self, tmp_path):
        src = "impl C {\n    pub fn my_callback(&mut self) {\n        let a = 1;\n    }\n}\n"
        f = _analyze(tmp_path, src, [SecurityProperty.REENTRANCY])
        assert NearVulnerability.UNPROTECTED_CALLBACK.value in _types(f)

    def test_clean(self, tmp_path):
        src = "impl C {\n    #[private]\n    pub fn my_callback(&mut self) {\n        let a = 1;\n    }\n}\n"
        f = _analyze(tmp_path, src, [SecurityProperty.REENTRANCY])
        assert NearVulnerability.UNPROTECTED_CALLBACK.value not in _types(f)


class TestViewSafety:
    def test_positive(self, tmp_path):
        src = "impl C {\n    pub fn get(k: u8) -> u8 {\n        self.m.get(&k).unwrap()\n    }\n}\n"
        f = _analyze(tmp_path, src, [SecurityProperty.INPUT_VALIDATION])
        assert NearVulnerability.PANIC_IN_VIEW.value in _types(f)

    def test_clean(self, tmp_path):
        src = "impl C {\n    pub fn get(k: u8) -> Option<u8> {\n        self.m.get(&k)\n    }\n}\n"
        f = _analyze(tmp_path, src, [SecurityProperty.INPUT_VALIDATION])
        assert NearVulnerability.PANIC_IN_VIEW.value not in _types(f)

    def test_empty_source_no_findings(self):
        from miesc.core.chain_abstraction import AbstractContract, ContractLanguage

        c = AbstractContract(
            name="c",
            chain_type=ChainType.NEAR,
            language=ContractLanguage.RUST,
            source_path="x.rs",
            source_code="",
        )
        assert NearAnalyzer().detect_vulnerabilities(c) == []


class TestRegistration:
    def test_register(self):
        analyzer = register_near_analyzer()
        assert isinstance(analyzer, NearAnalyzer)
        assert analyzer.chain_type == ChainType.NEAR
        assert analyzer.supported_extensions == [".rs"]
        assert get_analyzer_for_chain(ChainType.NEAR) is analyzer
