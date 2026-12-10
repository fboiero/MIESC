"""
MIESC CLI Constants

Centralized constants for the MIESC CLI including banners,
layer definitions, tool mappings, and profiles.

Author: Fernando Boiero
License: AGPL-3.0
"""

from typing import Any, Dict, List

# Version and banner
BANNER = r"""
  __  __ ___ _____ ____   ____
 |  \/  |_ _| ____/ ___| / ___|
 | |\/| || ||  _| \___ \| |
 | |  | || || |___ ___) | |___
 |_|  |_|___|_____|____/ \____|
"""

# Complete 9-layer architecture
LAYERS: Dict[int, Dict[str, Any]] = {
    1: {
        "name": "Static Analysis",
        "description": "Pattern-based code analysis",
        "tools": ["slither", "aderyn", "solhint", "wake", "semgrep", "fouranalyzer", "vyper"],
    },
    2: {
        "name": "Dynamic Testing",
        "description": "Fuzzing and property testing",
        "tools": ["echidna", "medusa", "foundry", "dogefuzz", "vertigo", "hardhat"],
    },
    3: {
        "name": "Symbolic Execution",
        "description": "Path exploration and constraint solving",
        "tools": ["mythril", "manticore", "halmos", "oyente", "pakala"],
    },
    4: {
        "name": "Formal Verification",
        "description": "Mathematical proofs of correctness",
        "tools": ["certora", "smtchecker", "propertygpt", "scribble", "solcmc"],
    },
    5: {
        "name": "AI Analysis",
        "description": "LLM-powered vulnerability detection",
        "tools": ["smartllm", "gptscan", "llmsmartaudit", "gptlens", "llamaaudit", "iaudit"],
    },
    6: {
        "name": "ML Detection",
        "description": "Machine learning classifiers",
        "tools": ["dagnn", "smartbugs_ml", "smartbugs_detector", "smartguard", "peculiar"],
    },
    7: {
        "name": "Specialized Analysis",
        "description": "Domain-specific security checks",
        "tools": [
            "threat_model",
            "gas_analyzer",
            "mev_detector",
            "contract_clone_detector",
            "defi",
            "advanced_detector",
            "upgradability_checker",
        ],
    },
    8: {
        "name": "Cross-Chain & ZK Security",
        "description": "Bridge security and zero-knowledge circuit analysis",
        "tools": ["crosschain", "zk_circuit", "bridge_monitor", "l2_validator", "circom_analyzer"],
    },
    9: {
        "name": "Advanced AI Ensemble",
        "description": "Multi-LLM ensemble with consensus-based detection",
        "tools": [
            "llmbugscanner",
            "audit_consensus",
            "exploit_synthesizer",
            "vuln_verifier",
            "remediation_validator",
        ],
    },
}

# Quick scan tools (fast, high-value, all <10s per contract)
# Mythril removed: too slow (~90s/contract) and often unavailable.
# Use `miesc audit full` if you need symbolic execution (Mythril, Halmos, Manticore).
QUICK_TOOLS: List[str] = ["slither", "aderyn", "solhint"]

# PolkaVM / pallet-revive tools (Solidity compiled via resolc, run on PolkaVM/RISC-V).
# The Solidity source-level tools apply to the .sol source as-is; two PolkaVM
# adapters form a correlation pair: the built-in `polkavm_diff` flags class (B)
# silent runtime differences, and `polkavm_resolc` runs the resolc compiler and
# surfaces class (A) compile-time rejections (unsupported opcodes). EVM
# bytecode/symbolic/fuzzing tools (mythril, manticore, echidna, ...) do NOT apply
# to a RISC-V target and are deliberately excluded. Used only when `miesc scan` is
# run with `--target polkavm` (explicit opt-in).
#
# NOTE: neither `polkavm_diff` nor `polkavm_resolc` is in any LAYERS entry. Every
# implicit scan/audit path builds its tool list from LAYERS, so they never run on
# an EVM contract by accident — they are reachable only via `--target polkavm` or
# an explicit `miesc audit single polkavm_diff` / `polkavm_resolc`. `polkavm_resolc`
# is additionally inert where resolc is unresolvable (is_available is PATH-only and
# never downloads): it is simply skipped, never a false "clean".
POLKAVM_TOOLS: List[str] = [*QUICK_TOOLS, "polkavm_diff", "polkavm_resolc"]

# Cairo / Starknet tools: the Caracal external analyzer (semantic, Sierra-level)
# plus the built-in pattern analyzer as its correlation pair. Used when `miesc
# scan` is pointed at a .cairo file or a Cairo/Scarb project (EVM tools do not
# apply to Cairo and are skipped by can_analyze).
CAIRO_TOOLS: List[str] = ["caracal", "cairo"]

# Solana / Anchor tools (Experimental): the Radar external analyzer (AST-based,
# Docker) plus the built-in pattern analyzer as its correlation pair. Used when
# `miesc scan` is pointed at an Anchor/Solana .rs file or project (an
# Anchor.toml, or Rust sources that import anchor_lang/solana_program). Neither
# is in any LAYERS entry, so they never run on an EVM contract.
SOLANA_TOOLS: List[str] = ["radar", "solana"]

# Adapter class mapping (tool name -> adapter class name)
ADAPTER_MAP: Dict[str, str] = {
    # Layer 1: Static Analysis
    "slither": "SlitherAdapter",
    "aderyn": "AderynAdapter",
    "solhint": "SolhintAdapter",
    # PolkaVM / pallet-revive difference-with-EVM checks (built-in, source-level)
    "polkavm_diff": "PolkaVMDiffAdapter",
    # PolkaVM / pallet-revive class (A) compile-time rejections (runs resolc)
    "polkavm_resolc": "PolkaVMResolcAdapter",
    "wake": "WakeAdapter",
    "semgrep": "SemgrepAdapter",
    "fouranalyzer": "FourAnalyzerAdapter",
    "vyper": "VyperAdapter",
    "caracal": "CaracalAdapter",  # Cairo / Starknet static analysis (Sierra-level)
    "cairo": "CairoPatternAdapter",  # Cairo / Starknet pattern analyzer (correlation pair)
    "radar": "RadarAdapter",  # Solana / Anchor static analysis (Auditware Radar, Docker)
    "solana": "SolanaPatternAdapter",  # Solana / Anchor pattern analyzer (correlation pair)
    # Layer 2: Dynamic Testing
    "echidna": "EchidnaAdapter",
    "medusa": "MedusaAdapter",
    "foundry": "FoundryAdapter",
    "dogefuzz": "DogeFuzzAdapter",
    "vertigo": "VertigoAdapter",
    "hardhat": "HardhatAdapter",
    # Layer 3: Symbolic Execution
    "mythril": "MythrilAdapter",
    "manticore": "ManticoreAdapter",
    "halmos": "HalmosAdapter",
    "oyente": "OyenteAdapter",
    "pakala": "PakalaAdapter",
    # Layer 4: Formal Verification
    "certora": "CertoraAdapter",
    "smtchecker": "SMTCheckerAdapter",
    "propertygpt": "PropertyGPTAdapter",
    "scribble": "ScribbleAdapter",
    "solcmc": "SolCMCAdapter",
    # Layer 5: AI Analysis
    "smartllm": "SmartLLMAdapter",
    "gptscan": "GPTScanAdapter",
    "llmsmartaudit": "LLMSmartAuditAdapter",
    "gptlens": "GPTLensAdapter",
    "llamaaudit": "LlamaAuditAdapter",
    "iaudit": "IAuditAdapter",
    "frontier_llm": "FrontierLLMAdapter",
    # Layer 6: ML Detection
    "dagnn": "DAGNNAdapter",
    "smartbugs_ml": "SmartBugsMLAdapter",
    "smartbugs_detector": "SmartBugsDetectorAdapter",
    "smartguard": "SmartGuardAdapter",
    "peculiar": "PeculiarAdapter",
    # Layer 7: Specialized Analysis
    "threat_model": "ThreatModelAdapter",
    "gas_analyzer": "GasAnalyzerAdapter",
    "mev_detector": "MEVDetectorAdapter",
    "contract_clone_detector": "ContractCloneDetectorAdapter",
    "defi": "DeFiAdapter",
    "advanced_detector": "AdvancedDetectorAdapter",
    "upgradability_checker": "UpgradabilityCheckerAdapter",
    # Layer 8: Cross-Chain & ZK Security
    "crosschain": "CrossChainAdapter",
    "zk_circuit": "ZKCircuitAdapter",
    "bridge_monitor": "BridgeMonitorAdapter",
    "l2_validator": "L2ValidatorAdapter",
    "circom_analyzer": "CircomAnalyzerAdapter",
    # Layer 9: Advanced AI Ensemble
    "llmbugscanner": "LLMBugScannerAdapter",
    "audit_consensus": "AuditConsensusAdapter",
    "exploit_synthesizer": "ExploitSynthesizerAdapter",
    "vuln_verifier": "VulnVerifierAdapter",
    "remediation_validator": "RemediationValidatorAdapter",
}

# Available profiles for CLI help
AVAILABLE_PROFILES: List[str] = [
    "fast",
    "balanced",
    "thorough",
    "security",
    "ci",
    "audit",
    "defi",
    "token",
]

# Severity levels for findings
SEVERITY_LEVELS: List[str] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Default timeout for tool execution (seconds)
DEFAULT_TIMEOUT: int = 300

# Output format options
OUTPUT_FORMATS: List[str] = ["json", "sarif", "html", "pdf", "markdown"]

# Report templates
REPORT_TEMPLATES: List[str] = ["standard", "premium", "executive", "technical", "ci"]
