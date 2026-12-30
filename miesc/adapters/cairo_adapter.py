"""
Cairo (Starknet) Adapter
========================

⚠️  EXPERIMENTAL — pattern-based (regex/heuristic) detection only.
This non-EVM adapter complements the Caracal adapter (semantic, Sierra-level):
it is registered as ``cairo`` and serves as the low-confidence correlation pair
for Caracal in the intelligence engine's cross-tool dedup. EVM analysis remains
the production-ready surface; Cairo/Starknet support is experimental. See
docs/MULTICHAIN.md.

Adapter for analyzing Cairo smart contracts on Starknet.

Features:
- Parse Cairo module source code
- Detect Cairo-specific vulnerabilities:
  - Felt/u256 overflow (252-bit field element, custom u256)
  - Missing L1<->L2 message validation
  - Storage var collisions in components
  - Unchecked external calls to L1
  - Caller address spoofing (tx.caller vs get_caller_address)
  - Proxy upgrade issues (replace_class_syscall)
  - Pragma oracle staleness (zkLend Feb 2025 root cause)
  - Unchecked syscall results
  - Initializer / reinit vulnerabilities
  - Signature replay in account abstraction

References:
- https://book.starknet.io/
- https://docs.starknet.io/documentation/
- https://github.com/crytic/caracal (Cairo static analyzer)

Real-world exploits informing patterns:
- zkLend (Feb 2025, $9.6M) → PRAGMA_ORACLE_STALE + UNCHECKED_U256
- Braavos (2023)            → SIGNATURE_REPLAY + UPGRADE_NO_INIT_GUARD
- Nostra (2024)             → ACCESS_CONTROL

Author: Fernando Boiero <fboiero@frvm.utn.edu.ar>
Date: April 2026
Version: 1.1.0
License: AGPL-3.0
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

from miesc.core.tool_protocol import (
    ToolAdapter,
    ToolCapability,
    ToolCategory,
    ToolMetadata,
    ToolStatus,
)

logger = logging.getLogger(__name__)


class CairoVulnType(Enum):
    """Cairo-specific vulnerability categories."""

    FELT_OVERFLOW = "felt_overflow"
    L1_L2_MESSAGE = "l1_l2_message"
    STORAGE_COLLISION = "storage_collision"
    UNCHECKED_L1_CALL = "unchecked_l1_call"
    CALLER_SPOOFING = "caller_spoofing"
    PROXY_UPGRADE = "proxy_upgrade"
    REENTRANCY = "reentrancy"
    ACCESS_CONTROL = "access_control"
    ARITHMETIC = "arithmetic"
    # New in v1.1.0 — based on 2024-2026 real-world Starknet exploits
    UNCHECKED_U256 = "unchecked_u256"
    PRAGMA_ORACLE_STALE = "pragma_oracle_stale"
    UPGRADE_NO_INIT_GUARD = "upgrade_no_init_guard"
    UNCHECKED_SYSCALL_RESULT = "unchecked_syscall_result"
    SIGNATURE_REPLAY = "signature_replay"


@dataclass
class CairoFinding:
    """A vulnerability finding in Cairo code."""

    vuln_type: CairoVulnType
    severity: str
    title: str
    description: str
    line: int = 0
    function: Optional[str] = None
    recommendation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "miesc-cairo",
            "type": self.vuln_type.value,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "location": {"line": self.line, "function": self.function or "unknown"},
            "recommendation": self.recommendation,
            "chain": "starknet",
        }


# =============================================================================
# Cairo vulnerability patterns
# =============================================================================


CAIRO_PATTERNS: Dict[CairoVulnType, Dict[str, Any]] = {
    CairoVulnType.FELT_OVERFLOW: {
        "patterns": [
            r"let\s+\w+\s*=\s*\w+\s*\*\s*\w+",  # multiplication without check
            r"\w+\s*\+\s*\w+(?!\s*;\s*assert)",  # addition without assert
        ],
        "severity": "High",
        "title": "Potential felt overflow",
        "description": (
            "Cairo felts are 252-bit field elements. Operations can wrap around "
            "silently. Use `SafeUint256` or explicit range checks."
        ),
        "recommendation": "Use `uint256_check` or `assert_le_felt` to bound values.",
    },
    CairoVulnType.L1_L2_MESSAGE: {
        "patterns": [
            r"#\[l1_handler\]",
        ],
        "severity": "High",
        "title": "L1<->L2 message without validation",
        "description": (
            "L1-to-L2 messages must validate the sender. Unvalidated l1_handlers "
            "can be called by any L1 contract."
        ),
        "recommendation": "Validate `from_address` parameter against expected L1 sender.",
    },
    CairoVulnType.CALLER_SPOOFING: {
        "patterns": [
            r"get_caller_address\(\)(?!.*assert)",
        ],
        "severity": "Medium",
        "title": "Caller address used without validation",
        "description": (
            "get_caller_address() returns the direct caller but not the transaction "
            "origin. Don't use for authentication of transaction-level intent."
        ),
        "recommendation": "Use get_caller_address() for access control, not get_tx_info().account_contract_address.",
    },
    CairoVulnType.STORAGE_COLLISION: {
        "patterns": [
            r"#\[storage\]\s*struct\s+Storage\s*\{",
        ],
        "severity": "Medium",
        "title": "Storage variable collision risk",
        "description": (
            "If this contract is upgradeable, storage slots must not change "
            "positions between versions. Review storage layout carefully."
        ),
        "recommendation": "Use explicit storage slots or StorageBase pattern for upgradeable contracts.",
    },
    CairoVulnType.UNCHECKED_L1_CALL: {
        "patterns": [
            r"send_message_to_l1\([^)]*\)(?!.*assert)",
        ],
        "severity": "High",
        "title": "Unchecked L1 message send",
        "description": "L1 message payload should be validated before sending.",
        "recommendation": "Validate payload size and content. Consider rate-limiting.",
    },
    CairoVulnType.REENTRANCY: {
        "patterns": [
            r"(IStarknet\w+Dispatcher|\.dispatcher\()",
        ],
        "severity": "High",
        "title": "Potential cross-contract reentrancy",
        "description": (
            "External calls via dispatchers can re-enter if state updates happen "
            "after the call. Follow checks-effects-interactions."
        ),
        "recommendation": "Update state before external calls. Use ReentrancyGuard component.",
    },
    CairoVulnType.ACCESS_CONTROL: {
        "patterns": [
            r"#\[external\]\s*fn\s+\w+\(",
        ],
        "severity": "Medium",
        "title": "External function may lack access control",
        "description": (
            "External Cairo functions are callable by anyone. Verify that sensitive "
            "operations check the caller."
        ),
        "recommendation": "Add OwnableComponent or assert(get_caller_address() == owner).",
    },
    CairoVulnType.PROXY_UPGRADE: {
        "patterns": [
            r"replace_class_syscall\s*\(",
        ],
        "severity": "High",
        "title": "Contract class replacement without access control",
        "description": (
            "replace_class_syscall changes the contract's implementation. If "
            "unprotected, any caller can replace the logic."
        ),
        "recommendation": "Guard with onlyOwner or Upgradeable component.",
    },
    # -----------------------------------------------------------------------
    # New patterns informed by 2024-2026 real-world Starknet exploits
    # -----------------------------------------------------------------------
    CairoVulnType.UNCHECKED_U256: {
        "patterns": [
            # u256 arithmetic without overflowing_add / checked_add
            r"u256\s*\{[^}]*\}\s*\+\s*u256",
            r"let\s+\w+:\s*u256\s*=\s*\w+\s*[+\-*]\s*\w+(?!.*checked_|overflowing_)",
        ],
        "severity": "High",
        "title": "Unchecked u256 arithmetic",
        "description": (
            "Cairo 1.0 u256 arithmetic can still produce silent overflows in "
            "low-level operations. zkLend (Feb 2025, $9.6M) was partially "
            "caused by unchecked u256 math in lending accumulator updates."
        ),
        "recommendation": (
            "Prefer `integer::u256_checked_add`, `checked_sub`, or use the "
            "`core::num::traits::CheckedAdd` trait. Avoid raw `+` / `-` on u256."
        ),
    },
    CairoVulnType.PRAGMA_ORACLE_STALE: {
        "patterns": [
            # Pragma oracle calls without freshness validation
            r"IPragmaOracle\w*Dispatcher.*\.get_data_median",
            r"PragmaPricesResponse",
            r"\.get_data\(DataType::",
        ],
        "severity": "High",
        "title": "Pragma oracle price used without staleness check",
        "description": (
            "Reading Pragma oracle prices without validating `last_updated_timestamp` "
            "or `num_sources_aggregated` exposes the contract to stale-price "
            "manipulation. zkLend Feb 2025 exploit leveraged stale empty-market "
            "state to drain funds."
        ),
        "recommendation": (
            "Assert `get_block_timestamp() - response.last_updated_timestamp < MAX_AGE` "
            "and `response.num_sources_aggregated >= MIN_SOURCES` before using prices."
        ),
    },
    CairoVulnType.UPGRADE_NO_INIT_GUARD: {
        "patterns": [
            r"fn\s+initializ(e|er)\s*\([^)]*\)",
            r"fn\s+__validate_deploy__",
        ],
        "severity": "High",
        "title": "Initializer function may be callable more than once",
        "description": (
            "Initializer / validate_deploy functions must include a reinit guard. "
            "Braavos account contracts (2023) were re-initialized after deployment "
            "when the guard was missing, allowing full account takeover."
        ),
        "recommendation": (
            "Track initialization in a bool storage var and assert it's false "
            "at the start of the initializer (`assert(!self.initialized.read(), 'already initialized')`)."
        ),
    },
    CairoVulnType.UNCHECKED_SYSCALL_RESULT: {
        "patterns": [
            # call_contract_syscall / library_call_syscall without .unwrap_syscall()
            r"(call_contract_syscall|library_call_syscall)\([^)]*\)(?!\s*[.?])",
            r"send_message_to_l1_syscall\([^)]*\)(?!\s*[.?])",
        ],
        "severity": "Medium",
        "title": "Syscall result not checked",
        "description": (
            "Cairo syscalls return a `SyscallResult` that must be unwrapped or "
            "propagated. Ignoring failures leaves the contract in an inconsistent "
            "state (e.g. state written, external effect never happened)."
        ),
        "recommendation": (
            "Use `.unwrap_syscall()` or propagate with `?`. Never silently drop "
            "the result of a call_contract_syscall / library_call_syscall."
        ),
    },
    CairoVulnType.SIGNATURE_REPLAY: {
        "patterns": [
            # Account abstraction __execute__ / is_valid_signature missing nonce
            r"fn\s+is_valid_signature\s*\([^)]*\)(?!.*nonce)",
            r"fn\s+__execute__\s*\([^)]*\)(?!.*nonce)",
        ],
        "severity": "High",
        "title": "Account abstraction without nonce in signature scope",
        "description": (
            "Account contracts that validate signatures without binding a nonce "
            "(or chain_id) allow replay across transactions / networks. The "
            "Braavos account incident (2023) highlighted the criticality of "
            "nonce-bound signature validation."
        ),
        "recommendation": (
            "Include the current nonce and chain_id in the hashed payload before "
            "calling `is_valid_signature`. Enforce monotonicity of nonce storage."
        ),
    },
}


# =============================================================================
# Guard-aware refinement
#
# The regexes above only locate a construct (an #[l1_handler], an addition, ...).
# These helpers look at the enclosing function to discard a match when the guard
# the finding asks for is visibly there. They are lexical, not a parser, so they
# are written to discard only on positive evidence: anything unclear is reported.
# =============================================================================

_FN_RE = re.compile(r"\bfn\s+(\w+)\s*(?:<[^{;(]*>)?\s*\(")
_INT_TYPE = r"(?:u8|u16|u32|u64|u128|u256|usize|i8|i16|i32|i64|i128)"
_CALLER = r"get_caller_address\s*\(\s*\)"
_ACCESS_HELPER_RE = re.compile(
    r"\b(assert_only_\w+|assert_owner|assert_admin|only_owner|only_admin|only_role|only_governance)"
    r"\s*\("
)


@dataclass
class _Function:
    name: str
    start: int
    params: str
    body_start: int
    end: int
    body: str


def _blank_comments_and_strings(code: str) -> str:
    """Blank out comments and string contents, keeping every offset unchanged."""
    return re.sub(
        r"//[^\n]*|'[^'\n]*'|\"(?:\\.|[^\"\\])*\"",
        lambda m: re.sub(r"[^\n]", " ", m.group(0)),
        code,
    )


def _matching(code: str, start: int, opening: str, closing: str) -> int:
    """Offset of the bracket closing the one at ``start`` (end of code if none)."""
    depth = 0
    for i in range(start, len(code)):
        if code[i] == opening:
            depth += 1
        elif code[i] == closing:
            depth -= 1
            if depth == 0:
                return i
    return len(code)


def _functions(code: str) -> List[_Function]:
    out: List[_Function] = []
    for m in _FN_RE.finditer(code):
        close = _matching(code, m.end() - 1, "(", ")")
        brace = code.find("{", close)
        semi = code.find(";", close)
        if brace < 0 or (0 <= semi < brace):
            continue  # trait declaration, no body
        end = _matching(code, brace, "{", "}")
        out.append(
            _Function(
                m.group(1), m.start(), code[m.end() : close], brace, end, code[brace + 1 : end]
            )
        )
    return out


def _enclosing(functions: List[_Function], offset: int) -> Optional[_Function]:
    return next((f for f in functions if f.body_start <= offset <= f.end), None)


def _asserted_expressions(body: str) -> List[str]:
    """Conditions whose failure reverts: assert(..), assert!(..) and if .. { panic }."""
    out = []
    for m in re.finditer(r"\bassert(?:_eq|_ne)?!?\s*\(", body):
        out.append(body[m.end() : _matching(body, m.end() - 1, "(", ")")])
    for m in re.finditer(r"\bif\b([^{]*)\{", body):
        block = body[m.end() : _matching(body, m.end() - 1, "{", "}")]
        if re.search(r"\bpanic", block):
            out.append(m.group(1))
    return out


def _compares(expr: str, operand: str) -> bool:
    """True when ``operand`` takes part in an (in)equality inside ``expr``."""
    return bool(
        re.search(rf"{operand}[^&|]*?(?:==|!=)", expr)
        or re.search(rf"(?:==|!=)[^&|]*?{operand}", expr)
    )


def _checks_caller(body: str, functions: List[_Function], follow: bool = True) -> bool:
    """True when ``body`` reverts for unauthorized callers.

    Accepts a direct comparison of the caller, a local helper that does one, or
    a conventional helper (``assert_only_owner``) that is not defined in this file.
    """
    operands = [_CALLER] + [
        rf"\b{m.group(1)}\b"
        for m in re.finditer(rf"let\s+(\w+)\s*(?::[^=;]*)?=\s*{_CALLER}\s*;", body)
    ]
    if any(_compares(e, op) for e in _asserted_expressions(body) for op in operands):
        return True
    if not follow:
        return False
    local = {f.name: f for f in functions}
    for name, fn in local.items():
        if re.search(rf"\b{name}\s*\(", body) and _checks_caller(fn.body, functions, False):
            return True
    return any(m.group(1) not in local for m in _ACCESS_HELPER_RE.finditer(body))


def _l1_handler_is_guarded(code: str, offset: int, functions: List[_Function]) -> bool:
    fn = next((f for f in functions if f.start > offset), None)
    if fn is None:
        return False
    # The sender is the first parameter after self, whatever it is called.
    params = [p.strip() for p in fn.params.split(",") if p.strip()]
    if len(params) < 2:
        return False
    sender = params[1].split(":")[0].replace("mut ", "").strip()
    if not re.fullmatch(r"\w+", sender):
        return False
    return any(_compares(e, rf"\b{sender}\b") for e in _asserted_expressions(fn.body))


def _is_integer_arithmetic(code: str, match: "re.Match[str]", functions: List[_Function]) -> bool:
    """True when an operand is visibly a bounded integer (Cairo reverts on overflow).

    Both operands of an operator share a type, so one is enough. Unknown types
    return False and stay reported.
    """
    fn = _enclosing(functions, match.start())
    if fn is None:
        return False
    op = re.search(r"(\w+)\s*[*+]\s*(\w+)$", match.group(0))
    if op is None:
        return False
    before = fn.params + "\n" + code[fn.body_start : match.start()]
    for operand in op.groups():
        if re.fullmatch(rf"\d\w*_{_INT_TYPE}", operand):
            return True
        types = re.findall(rf"\b{operand}\s*:\s*@?(\w+)", before)
        if types and re.fullmatch(_INT_TYPE, types[-1]):
            return True
    return False


def _is_benign(
    vuln_type: CairoVulnType, code: str, match: "re.Match[str]", functions: List[_Function]
) -> bool:
    """True when the guard this finding asks for is visibly present."""
    if vuln_type == CairoVulnType.L1_L2_MESSAGE:
        return _l1_handler_is_guarded(code, match.start(), functions)
    if vuln_type == CairoVulnType.FELT_OVERFLOW:
        return _is_integer_arithmetic(code, match, functions)
    fn = _enclosing(functions, match.start())
    if fn is None:
        return False
    if vuln_type == CairoVulnType.PROXY_UPGRADE:
        # The check only protects the upgrade when it comes first.
        return _checks_caller(code[fn.body_start + 1 : match.start()], functions)
    if vuln_type == CairoVulnType.CALLER_SPOOFING:
        return _checks_caller(fn.body, functions, follow=False)
    return False


# =============================================================================
# Analyzer
# =============================================================================


class CairoAnalyzer:
    """Static analyzer for Cairo/Starknet smart contracts."""

    name = "miesc-cairo"
    description = "Cairo/Starknet static analyzer"
    version = "1.1.0"

    def analyze(self, contract_path: str) -> Dict[str, Any]:
        """Analyze a Cairo contract file and return findings."""
        path = Path(contract_path)

        if not path.exists():
            return {
                "success": False,
                "error": f"File not found: {contract_path}",
                "findings": [],
            }

        try:
            code = path.read_text()
        except Exception as e:
            return {"success": False, "error": str(e), "findings": []}

        findings = self._scan(code)

        return {
            "success": True,
            "tool": self.name,
            "chain": "starknet",
            "file": str(path),
            "findings": [f.to_dict() for f in findings],
            "summary": self._summarize(findings),
        }

    def analyze_source(self, source: str) -> Dict[str, Any]:
        """Analyze Cairo source code directly."""
        findings = self._scan(source)
        return {
            "success": True,
            "tool": self.name,
            "chain": "starknet",
            "findings": [f.to_dict() for f in findings],
            "summary": self._summarize(findings),
        }

    def _scan(self, code: str) -> List[CairoFinding]:
        """Run all patterns against code (block-level, not line-by-line).

        Scanning across line boundaries is necessary because many Cairo
        patterns span multiple lines — e.g. `#[external]` followed by
        `fn foo(...)` on the next line. The previous line-by-line
        implementation silently missed those matches.
        """
        findings: List[CairoFinding] = []
        code = _blank_comments_and_strings(code)
        functions = _functions(code)
        lines = code.split("\n")
        # Precompute cumulative line offsets so we can map match.start() -> line number.
        line_starts = [0]
        for line in lines:
            line_starts.append(line_starts[-1] + len(line) + 1)  # +1 for the newline

        def _line_from_offset(offset: int) -> int:
            # Binary search could be cleaner but N is small (hundreds of lines max).
            for i in range(len(line_starts) - 1):
                if line_starts[i] <= offset < line_starts[i + 1]:
                    return i + 1  # 1-indexed
            return len(lines)

        # STORAGE_COLLISION only matters for UPGRADEABLE contracts (the storage
        # layout must stay stable across implementations). Its pattern matches
        # `#[storage] struct Storage`, which every Starknet contract has, so gate
        # it on an upgrade marker to avoid a finding on every single contract.
        upgradeable = bool(re.search(r"replace_class", code))

        for vuln_type, cfg in CAIRO_PATTERNS.items():
            if vuln_type == CairoVulnType.STORAGE_COLLISION and not upgradeable:
                continue
            matched = False
            for pattern in cfg["patterns"]:
                if matched:
                    break  # One finding per vuln type per scan
                try:
                    # re.DOTALL lets `.` span newlines; `\s` already does.
                    # First match that is not visibly guarded.
                    m = next(
                        (
                            c
                            for c in re.finditer(pattern, code, re.DOTALL)
                            if not _is_benign(vuln_type, code, c, functions)
                        ),
                        None,
                    )
                except re.error:
                    # Defensive: a malformed pattern should not break the whole scan
                    continue
                if m:
                    line_num = _line_from_offset(m.start())
                    func = self._extract_function(lines, line_num)
                    findings.append(
                        CairoFinding(
                            vuln_type=vuln_type,
                            severity=cfg["severity"],
                            title=cfg["title"],
                            description=cfg["description"],
                            line=line_num,
                            function=func,
                            recommendation=cfg["recommendation"],
                        )
                    )
                    matched = True

        return findings

    def _extract_function(self, lines: List[str], line_num: int) -> Optional[str]:
        """Find the enclosing function name for a given line."""
        for i in range(line_num, max(0, line_num - 30), -1):
            if i - 1 < 0 or i - 1 >= len(lines):
                continue
            line = lines[i - 1]
            m = re.search(r"fn\s+(\w+)\s*\(", line)
            if m:
                return m.group(1)
        return None

    def _summarize(self, findings: List[CairoFinding]) -> Dict[str, int]:
        """Count findings by severity."""
        summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in findings:
            summary[f.severity] = summary.get(f.severity, 0) + 1
        return summary

    def is_available(self) -> bool:
        """Cairo analyzer is always available (pure Python)."""
        return True


def analyze_cairo_contract(contract_path: str) -> Dict[str, Any]:
    """Convenience function for Cairo analysis."""
    analyzer = CairoAnalyzer()
    return analyzer.analyze(contract_path)


# =============================================================================
# ToolAdapter wrapper (registered as "cairo")
# =============================================================================


class CairoPatternAdapter(ToolAdapter):
    """ToolAdapter wrapper around :class:`CairoAnalyzer`.

    Pure-Python, pattern-based (regex/heuristic) detection — no external binary,
    always available. It is the low-confidence correlation pair for the Caracal
    adapter: findings land with deliberately modest confidence so the semantic
    Caracal findings dominate and the intelligence engine can corroborate (a
    class flagged by BOTH tools gains cross-tool confidence) without the regex
    heuristics inflating precision on their own.
    """

    # Pattern-based findings are heuristic (e.g. the access-control rule fires on
    # any #[external] fn); keep confidence low so Caracal's semantic findings win.
    CONFIDENCE_BY_SEVERITY = {
        "Critical": 0.60,
        "High": 0.55,
        "Medium": 0.45,
        "Low": 0.40,
        "Info": 0.35,
    }

    # CairoVulnType.value -> (CWE, OWASP/Starknet label)
    ENRICHMENT: Dict[str, tuple] = {
        "felt_overflow": ("CWE-190", "SC03: Arithmetic"),
        "arithmetic": ("CWE-190", "SC03: Arithmetic"),
        "unchecked_u256": ("CWE-190", "SC03: Arithmetic"),
        "l1_l2_message": ("CWE-346", "Starknet: L1<->L2 Messaging"),
        "unchecked_l1_call": ("CWE-346", "Starknet: L1<->L2 Messaging"),
        "caller_spoofing": ("CWE-477", "SC02: Access Control"),
        "access_control": ("CWE-284", "SC02: Access Control"),
        "storage_collision": ("CWE-665", "Starknet: Upgrade/Storage"),
        "proxy_upgrade": ("CWE-829", "Starknet: Upgrade/Storage"),
        "upgrade_no_init_guard": ("CWE-665", "SC05: Uninitialized Storage"),
        "reentrancy": ("CWE-841", "SC01: Reentrancy"),
        "pragma_oracle_stale": ("CWE-20", "SC... Oracle Manipulation"),
        "unchecked_syscall_result": ("CWE-252", "SC04: Unchecked Return Values"),
        "signature_replay": ("CWE-347", "SC... Signature Verification"),
    }

    def __init__(self) -> None:
        self._analyzer = CairoAnalyzer()

    def get_metadata(self) -> ToolMetadata:
        return ToolMetadata(
            name="cairo",
            version=self._analyzer.version,
            category=ToolCategory.STATIC_ANALYSIS,
            author="Fernando Boiero",
            license="AGPL-3.0",
            homepage="https://github.com/fboiero/MIESC",
            repository="https://github.com/fboiero/MIESC",
            documentation="docs/guides/CAIRO.md",
            installation_cmd="built-in (pure Python, no install)",
            capabilities=[
                ToolCapability(
                    name="pattern_analysis",
                    description="Pattern-based Cairo/Starknet vulnerability detection",
                    supported_languages=["cairo", "starknet"],
                    detection_types=[vt.value for vt in CairoVulnType],
                )
            ],
            cost=0.0,
            requires_api_key=False,
            is_optional=True,
            requires_llm=False,
        )

    def is_available(self) -> ToolStatus:
        # Pure Python: always available.
        return ToolStatus.AVAILABLE

    def can_analyze(self, contract_path: str) -> bool:
        path = Path(contract_path)
        if path.is_file():
            return path.suffix == ".cairo"
        if path.is_dir():
            if (path / "Scarb.toml").is_file():
                return True
            return any(path.glob("**/*.cairo"))
        return contract_path.endswith(".cairo")

    def analyze(self, contract_path: str, **kwargs: Any) -> Dict[str, Any]:
        start_time = time.time()
        path = Path(contract_path)
        if not path.exists():
            return self.create_result(
                status="error",
                error=f"Contract path does not exist: {contract_path}",
                execution_time=time.time() - start_time,
                metadata={"contract_analyzed": contract_path},
            )

        # Collect .cairo targets: a single file, or every .cairo under a directory.
        if path.is_file():
            targets = [path]
        else:
            targets = sorted(path.glob("**/*.cairo"))

        raw: List[Dict[str, Any]] = []
        for target in targets:
            try:
                res = self._analyzer.analyze(str(target))
            except Exception as exc:  # noqa: BLE001 - one bad file must not sink the run
                logger.warning("CairoAnalyzer failed on %s: %s", target, exc)
                continue
            if not res.get("success"):
                continue
            for finding in res.get("findings", []):
                finding.setdefault("file", str(target))
                raw.append(finding)

        findings = self.normalize_findings(raw)
        return self.create_result(
            status="success",
            findings=findings,
            execution_time=time.time() - start_time,
            metadata={
                "contract_analyzed": contract_path,
                "files_scanned": len(targets),
                "raw_findings_count": len(raw),
                "normalized_findings_count": len(findings),
            },
        )

    def normalize_findings(self, raw_output: Any) -> List[Dict[str, Any]]:
        """Normalize :meth:`CairoFinding.to_dict` records to MIESC findings."""
        normalized: List[Dict[str, Any]] = []
        if not isinstance(raw_output, list):
            return normalized

        for idx, item in enumerate(raw_output):
            if not isinstance(item, dict):
                continue
            vtype = str(item.get("type", "unknown"))
            raw_sev = str(item.get("severity", "Medium"))
            severity = self.normalize_severity(raw_sev)
            confidence = self.CONFIDENCE_BY_SEVERITY.get(raw_sev, 0.45)
            loc = item.get("location", {}) if isinstance(item.get("location"), dict) else {}
            cwe, owasp = self.ENRICHMENT.get(vtype, (None, None))

            normalized.append(
                {
                    "id": f"cairo-{vtype}-{idx}",
                    "type": vtype,
                    "severity": severity,
                    "confidence": max(0.0, min(1.0, confidence)),
                    "location": {
                        "file": str(item.get("file", "")),
                        "line": int(loc.get("line", 0) or 0),
                        "function": str(loc.get("function", "") or ""),
                    },
                    "message": str(item.get("title", vtype)),
                    "description": str(item.get("description", "")),
                    "recommendation": str(item.get("recommendation", "")),
                    "swc_id": None,
                    "cwe_id": cwe,
                    "owasp_category": owasp,
                    "chain": "starknet",
                    "_cairo_pattern": True,  # heuristic source (for correlation/FP weighting)
                }
            )

        return normalized

    def get_default_config(self) -> Dict[str, Any]:
        return {}


__all__ = ["CairoAnalyzer", "CairoFinding", "CairoVulnType", "CairoPatternAdapter"]
