"""
Move Language Adapter (Sui/Aptos)
=================================

⚠️  EXPERIMENTAL / ROADMAP — NOT production-validated.
This non-EVM adapter uses pattern-based (regex/heuristic) detection only and is
NOT registered in the active tool. EVM analysis is the production-ready surface.
Non-EVM chains are future work (in test/development). See docs/MULTICHAIN.md.

Adapter for analyzing Move smart contracts on Sui and Aptos.

Features:
- Parse Move module source code
- Detect Move-specific vulnerabilities:
  - Capability leaks
  - Object ownership issues
  - Unchecked aborts
  - Resource handling errors
  - Access control bypasses
  - Flash loan vulnerabilities

References:
- https://move-language.github.io/move/
- https://docs.sui.io/concepts/sui-move-concepts
- https://aptos.dev/move/move-on-aptos

Author: Fernando Boiero <fboiero@frvm.utn.edu.ar>
Date: January 2026
Version: 1.0.0
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from miesc.core.chain_abstraction import (
    AbstractChainAnalyzer,
    AbstractContract,
    AbstractEvent,
    AbstractFunction,
    AbstractVariable,
    ChainType,
    ContractLanguage,
    Location,
    Mutability,
    Parameter,
    SecurityProperty,
    TypeInfo,
    Visibility,
    register_chain_analyzer,
)

logger = logging.getLogger(__name__)


# ============================================================================
# Move-Specific Types
# ============================================================================


class MoveVulnerability(Enum):
    """Move-specific vulnerability types."""

    CAPABILITY_LEAK = "capability_leak"
    OBJECT_OWNERSHIP = "object_ownership"
    UNCHECKED_ABORT = "unchecked_abort"
    RESOURCE_LEAK = "resource_leak"
    MISSING_ACCESS_CONTROL = "missing_access_control"
    FLASH_LOAN_ATTACK = "flash_loan_attack"
    TYPE_CONFUSION = "type_confusion"
    REENTRANCY = "reentrancy"
    ORACLE_MANIPULATION = "oracle_manipulation"
    ARITHMETIC_OVERFLOW = "arithmetic_overflow"
    WITNESS_PATTERN_BYPASS = "witness_pattern_bypass"
    HOT_POTATO_ABUSE = "hot_potato_abuse"
    # v5.1.9: Sui/Aptos 2024-2025 patterns
    SHARED_OBJECT_RACE = "shared_object_race"
    DYNAMIC_FIELD_MANIPULATION = "dynamic_field_manipulation"
    PACKAGE_UPGRADE_ATTACK = "package_upgrade_attack"
    CAPABILITY_DELEGATION_CHAIN = "capability_delegation_chain"
    COIN_SPLIT_PRECISION = "coin_split_precision"
    CLOCK_MANIPULATION = "clock_manipulation"
    TRANSFER_POLICY_BYPASS = "transfer_policy_bypass"


class MoveChainVariant(Enum):
    """Move chain variants."""

    SUI = "sui"
    APTOS = "aptos"
    MOVEMENT = "movement"


@dataclass
class MoveModule:
    """Represents a Move module."""

    name: str
    address: Optional[str] = None
    variant: MoveChainVariant = MoveChainVariant.SUI
    structs: List["MoveStruct"] = field(default_factory=list)
    functions: List["MoveFunction"] = field(default_factory=list)
    constants: List[Dict[str, Any]] = field(default_factory=list)
    uses: List[str] = field(default_factory=list)
    friends: List[str] = field(default_factory=list)
    location: Optional[Location] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "address": self.address,
            "variant": self.variant.value,
            "structs": [s.to_dict() for s in self.structs],
            "functions": [f.to_dict() for f in self.functions],
        }


@dataclass
class MoveStruct:
    """Represents a Move struct/resource."""

    name: str
    has_key: bool = False
    has_store: bool = False
    has_drop: bool = False
    has_copy: bool = False
    fields: List[Dict[str, str]] = field(default_factory=list)
    type_params: List[str] = field(default_factory=list)
    location: Optional[Location] = None

    @property
    def is_resource(self) -> bool:
        """Check if struct is a resource (no copy/drop)."""
        return self.has_key and not (self.has_copy and self.has_drop)

    @property
    def is_capability(self) -> bool:
        """Check if struct looks like a capability."""
        name_lower = self.name.lower()
        return any(cap in name_lower for cap in ["cap", "admin", "owner", "authority"])

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "abilities": {
                "key": self.has_key,
                "store": self.has_store,
                "drop": self.has_drop,
                "copy": self.has_copy,
            },
            "is_resource": self.is_resource,
            "is_capability": self.is_capability,
            "fields": self.fields,
        }


@dataclass
class MoveFunction:
    """Represents a Move function."""

    name: str
    visibility: str = "private"  # public, public(friend), entry, private
    is_entry: bool = False
    parameters: List[Parameter] = field(default_factory=list)
    return_types: List[str] = field(default_factory=list)
    type_params: List[str] = field(default_factory=list)
    acquires: List[str] = field(default_factory=list)
    location: Optional[Location] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "visibility": self.visibility,
            "is_entry": self.is_entry,
            "parameters": [{"name": p.name, "type": str(p.type_info)} for p in self.parameters],
            "return_types": self.return_types,
            "acquires": self.acquires,
        }


# ============================================================================
# Move Pattern Detector
# ============================================================================


class MovePatternDetector:
    """Detects vulnerability patterns in Move code."""

    # Capability/Access patterns
    CAPABILITY_PATTERNS = [
        (r"struct\s+\w*[Cc]ap\w*\s+has", "capability_struct"),
        (r"struct\s+\w*[Aa]dmin\w*\s+has", "admin_struct"),
        (r"struct\s+\w*[Oo]wner\w*\s+has", "owner_struct"),
        (r"&mut\s+\w*[Cc]ap", "mutable_cap_ref"),
        (r"public\s+fun\s+\w+\s*\([^)]*\w*[Cc]ap", "public_cap_param"),
    ]

    # Object/Resource patterns (Sui specific)
    OBJECT_PATTERNS = [
        (r"transfer::\w+\s*\(", "object_transfer"),
        (r"object::new\s*\(", "object_creation"),
        (r"object::delete\s*\(", "object_deletion"),
        (r"dynamic_field::", "dynamic_field"),
        (r"dynamic_object_field::", "dynamic_object_field"),
        (r"&mut\s+UID", "mutable_uid"),
    ]

    # Entry function patterns
    ENTRY_PATTERNS = [
        (r"public\s+entry\s+fun", "public_entry"),
        (r"entry\s+fun", "entry_function"),
        (r"public\s+fun\s+\w+\s*<", "public_generic"),
    ]

    # Dangerous patterns
    DANGEROUS_PATTERNS = [
        (r"abort\s+\d+", "abort_code"),
        (r"assert!\s*\(", "assert_macro"),
        (r"borrow_global_mut\s*<", "borrow_global_mut"),
        (r"move_to\s*<", "move_to"),
        (r"move_from\s*<", "move_from"),
    ]

    # Arithmetic patterns
    ARITHMETIC_PATTERNS = [
        (r"\+\s*(?!.*checked)", "unchecked_add"),
        (r"-\s*(?!.*checked)", "unchecked_sub"),
        (r"\*\s*(?!.*checked)", "unchecked_mul"),
        (r"as\s+u\d+", "type_cast"),
    ]

    # Witness pattern (one-time type for authorization)
    WITNESS_PATTERNS = [
        (r"struct\s+\w+\s+has\s+drop", "witness_candidate"),
        (r"fun\s+init\s*\(witness:", "init_with_witness"),
    ]

    # Flash loan patterns
    FLASH_LOAN_PATTERNS = [
        (r"flash_\w+", "flash_function"),
        (r"hot_potato", "hot_potato"),
        (r"struct\s+\w+\s*\{[^}]*\}\s*//.*no\s+drop", "no_drop_struct"),
    ]

    def detect_patterns(
        self,
        source_code: str,
        file_path: str,
    ) -> List[Dict[str, Any]]:
        """
        Detect vulnerability patterns in source code.

        Args:
            source_code: Move source code
            file_path: Path for reporting

        Returns:
            List of pattern matches
        """
        findings: List[Dict[str, Any]] = []
        lines = source_code.split("\n")

        all_patterns = [
            (self.CAPABILITY_PATTERNS, "access_control", "Medium"),
            (self.OBJECT_PATTERNS, "state_handling", "info"),
            (self.ENTRY_PATTERNS, "access_control", "info"),
            (self.DANGEROUS_PATTERNS, "error_handling", "Medium"),
            (self.ARITHMETIC_PATTERNS, "arithmetic", "Medium"),
            (self.WITNESS_PATTERNS, "access_control", "info"),
            # Name-only flash matches are leads, not findings: they fire on correct
            # receipt-based loans too. The semantic checks in MoveAnalyzer
            # (_check_flash_loans) report the actual flaws.
            (self.FLASH_LOAN_PATTERNS, "flash_loan", "info"),
        ]

        for patterns, category, severity in all_patterns:
            for pattern, pattern_name in patterns:
                for i, line in enumerate(lines, 1):
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append(
                            {
                                "pattern": pattern_name,
                                "category": category,
                                "severity": severity,
                                "line": i,
                                "file": file_path,
                                "code": line.strip(),
                            }
                        )

        return findings


# ============================================================================
# Move Analyzer
# ============================================================================


class MoveAnalyzer(AbstractChainAnalyzer):
    """
    Analyzer for Move smart contracts (Sui/Aptos).

    Provides parsing and vulnerability detection for Move modules.
    """

    def __init__(self, variant: MoveChainVariant = MoveChainVariant.SUI):
        chain = ChainType.SUI if variant == MoveChainVariant.SUI else ChainType.APTOS
        super().__init__(chain, ContractLanguage.MOVE)
        self.variant = variant
        self.pattern_detector = MovePatternDetector()

    @property
    def name(self) -> str:
        return f"move-analyzer-{self.variant.value}"

    @property
    def version(self) -> str:
        return "1.0.0"

    @property
    def supported_extensions(self) -> List[str]:
        return [".move"]

    def parse(self, source_path: Union[str, Path]) -> AbstractContract:
        """
        Parse Move module source.

        Args:
            source_path: Path to .move file

        Returns:
            AbstractContract representation
        """
        path = Path(source_path)
        source_code = path.read_text()

        # Detect chain variant from imports
        if "sui::" in source_code or "sui_framework" in source_code:
            self.variant = MoveChainVariant.SUI
            self.chain_type = ChainType.SUI
        elif "aptos_" in source_code or "aptos::" in source_code:
            self.variant = MoveChainVariant.APTOS
            self.chain_type = ChainType.APTOS

        contract = AbstractContract(
            name=path.stem,
            chain_type=self.chain_type,
            language=ContractLanguage.MOVE,
            source_path=str(path),
            source_code=source_code,
        )

        # Extract module info
        module_match = re.search(r"module\s+(\w+)::(\w+)\s*\{", source_code)
        if module_match:
            contract.name = module_match.group(2)
            contract.compiler_version = module_match.group(1)  # Using address as version

        # Extract uses/imports
        use_pattern = r"use\s+([\w:]+)"
        contract.imports = re.findall(use_pattern, source_code)

        # Extract friend declarations
        friend_pattern = r"friend\s+([\w:]+)"
        friends = re.findall(friend_pattern, source_code)
        if friends:
            contract.inherits_from = friends  # Using inherits_from for friends

        # Extract structs
        contract.variables = self._extract_structs(source_code, str(path))

        # Extract functions
        contract.functions = self._extract_functions(source_code, str(path))

        # Extract events (Sui events)
        contract.events = self._extract_events(source_code, str(path))

        return contract

    def _extract_structs(self, source_code: str, file_path: str) -> List[AbstractVariable]:
        """Extract Move structs."""
        variables = []

        # Pattern for struct extraction
        struct_pattern = r"""
            struct\s+(\w+)                    # Struct name
            (?:<([^>]+)>)?                    # Optional type params
            \s+has\s+([^{]+)                  # Abilities
            \s*\{([^}]*)\}                    # Fields
        """

        for match in re.finditer(struct_pattern, source_code, re.VERBOSE):
            name = match.group(1)
            type_params = match.group(2) or ""
            abilities_str = match.group(3)
            fields_str = match.group(4)
            line = source_code[: match.start()].count("\n") + 1

            # Parse abilities
            abilities = abilities_str.lower().split(",")
            abilities = [a.strip() for a in abilities]

            # Create metadata
            metadata = {
                "has_key": "key" in abilities,
                "has_store": "store" in abilities,
                "has_drop": "drop" in abilities,
                "has_copy": "copy" in abilities,
                "type_params": type_params.split(",") if type_params else [],
                "is_resource": "key" in abilities and "drop" not in abilities,
                "is_capability": any(cap in name.lower() for cap in ["cap", "admin", "owner"]),
            }

            # Parse fields
            fields = []
            for field_match in re.finditer(r"(\w+)\s*:\s*([^,\n}]+)", fields_str):
                fields.append(
                    {
                        "name": field_match.group(1),
                        "type": field_match.group(2).strip(),
                    }
                )
            metadata["fields"] = fields

            var = AbstractVariable(
                name=name,
                type_info=TypeInfo(name="struct"),
                visibility=Visibility.PUBLIC,
                location=Location(file=file_path, line=line),
                metadata=metadata,
            )
            variables.append(var)

        return variables

    def _extract_functions(self, source_code: str, file_path: str) -> List[AbstractFunction]:
        """Extract Move functions."""
        functions = []

        # Pattern for function extraction
        func_pattern = r"""
            (?P<vis>public(?:\s*\(\s*friend\s*\))?\s+)?  # Visibility
            (?P<entry>entry\s+)?                         # Entry modifier
            fun\s+(?P<name>\w+)                          # Function name
            (?:<(?P<tparams>[^>]+)>)?                    # Type params
            \s*\((?P<params>[^)]*)\)                     # Parameters
            (?:\s*:\s*(?P<ret>[^{]+))?                   # Return type
            (?:\s+acquires\s+(?P<acq>[^{]+))?           # Acquires
            \s*\{                                        # Body start
        """

        for match in re.finditer(func_pattern, source_code, re.VERBOSE):
            vis = match.group("vis") or ""
            is_entry = match.group("entry") is not None
            name = match.group("name")
            params_str = match.group("params") or ""
            ret_type = match.group("ret")
            acquires = match.group("acq")
            line = source_code[: match.start()].count("\n") + 1

            # Determine visibility
            if "public(friend)" in vis:
                visibility = Visibility.INTERNAL
            elif "public" in vis:
                visibility = Visibility.PUBLIC
            else:
                visibility = Visibility.PRIVATE

            # Parse parameters
            parameters = []
            for param_match in re.finditer(r"(\w+)\s*:\s*([^,]+)", params_str):
                param_name = param_match.group(1)
                param_type = param_match.group(2).strip()
                parameters.append(
                    Parameter(
                        name=param_name,
                        type_info=TypeInfo(name=param_type),
                    )
                )

            func = AbstractFunction(
                name=name,
                visibility=visibility,
                mutability=Mutability.MUTABLE,
                parameters=parameters,
                return_types=[TypeInfo(name=ret_type.strip())] if ret_type else [],
                modifiers=["entry"] if is_entry else [],
                location=Location(file=file_path, line=line),
                chain_metadata={
                    "is_entry": is_entry,
                    "acquires": acquires.split(",") if acquires else [],
                    "variant": self.variant.value,
                },
            )

            functions.append(func)

        return functions

    def _extract_events(self, source_code: str, file_path: str) -> List[AbstractEvent]:
        """Extract Move events."""
        events = []

        # Sui events use emit
        event_pattern = r"event::emit\s*\(\s*(\w+)\s*\{"
        for match in re.finditer(event_pattern, source_code):
            event_name = match.group(1)
            line = source_code[: match.start()].count("\n") + 1

            events.append(
                AbstractEvent(
                    name=event_name,
                    location=Location(file=file_path, line=line),
                )
            )

        return events

    def detect_vulnerabilities(
        self,
        contract: AbstractContract,
        properties: Optional[List[SecurityProperty]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Detect Move-specific vulnerabilities.

        Args:
            contract: Parsed contract
            properties: Security properties to check

        Returns:
            List of findings
        """
        findings: List[Dict[str, Any]] = []
        source_code = contract.source_code

        if not source_code:
            return findings

        properties = properties or list(SecurityProperty)

        # Run pattern detector
        pattern_matches = self.pattern_detector.detect_patterns(source_code, contract.source_path)

        # Convert patterns to findings
        for match in pattern_matches:
            finding = self._pattern_to_finding(match, contract)
            if finding:
                findings.append(finding)

        # Semantic checks
        if SecurityProperty.ACCESS_CONTROL in properties:
            findings.extend(self._check_capability_minting(contract))

        if SecurityProperty.STATE_HANDLING in properties:
            findings.extend(self._check_object_safety(contract))

        if SecurityProperty.ARITHMETIC in properties:
            findings.extend(self._check_shift_overflow(contract))

        if SecurityProperty.FLASH_LOAN in properties:
            findings.extend(self._check_flash_loans(contract))

        if SecurityProperty.STATE_HANDLING in properties:
            findings.extend(self._check_mutating_queries(contract))

        return findings

    def _pattern_to_finding(
        self,
        match: Dict[str, Any],
        contract: AbstractContract,
    ) -> Optional[Dict[str, Any]]:
        """Convert pattern match to finding."""
        pattern = match["pattern"]
        severity = match["severity"]

        if severity == "info":
            return None

        messages = {
            # `public_cap_param` / `mutable_cap_ref` are not reported: taking `&Cap` or
            # `&mut Cap` is how Sui code enforces access control (only the owner can pass it).
            # On the Sui framework and DeepBook they produced 79 findings, none a flaw. The
            # actual leak, a capability created without authority, is _check_capability_minting.
            # `abort_code` is not reported: aborting is Move's standard error mechanism, and
            # on the Sui framework and DeepBook it produced 30 findings with no flaw behind them.
            "flash_function": (
                "Flash loan pattern detected",
                "Ensure proper validation before and after flash operations",
            ),
            "hot_potato": (
                "Hot potato pattern detected",
                "Verify the struct cannot be stored to prevent abuse",
            ),
            # `unchecked_add` is intentionally not reported: Move aborts on +, - and *
            # overflow, so these matches are false positives by language semantics.
            # The unchecked case in Move is `<<`; see _check_shift_overflow.
        }

        if pattern not in messages:
            return None

        message, recommendation = messages[pattern]

        return self.normalize_finding(
            vuln_type=pattern,
            severity=severity,
            message=message,
            location=Location(file=match["file"], line=match["line"]),
            description=f"Pattern: {pattern}\nCode: {match.get('code', '')}",
            recommendation=recommendation,
            confidence=0.7,
        )

    # ------------------------------------------------------------------
    # Left-shift overflow (Cetus / integer-mate `checked_shlw`, May 2025)
    # ------------------------------------------------------------------
    # Move aborts on +, - and * overflow but NOT on `<<`: bits shifted past the
    # integer width are silently dropped. Overflow guards for shifts are
    # therefore hand-written, and the Cetus exploit (~US$223M) came from one
    # whose bound was an all-ones mask shifted left (0xff..ff << 192 ==
    # 2^256 - 2^192) instead of 2^192.
    _FUN_HEADER = re.compile(r"\bfun\s+(\w+)\s*(?:<[^>]*>)?\s*\(")
    _ALL_ONES_SHL = re.compile(r"\b0x[fF]{2,}\s*<<\s*\d+")
    _POW2_BOUND = re.compile(r"\blet\s+(?:mut\s+)?(\w+)\s*(?::\s*\w+)?\s*=\s*1\s*<<\s*\d+\s*;")
    _POW2_CONST = re.compile(r"\bconst\s+(\w+)\s*:\s*\w+\s*=\s*1\s*<<\s*\d+\s*;")
    _STRICT_GT = re.compile(r"\b(\w+)\s*>(?![=>])\s*(\(?\s*1\s*<<\s*\d+\s*\)?|\w+)")
    _VAR_SHL = re.compile(r"(?<![\w)])([A-Za-z_]\w*)\s*<<\s*(?:\d+|[A-Za-z_]\w*)")

    @classmethod
    def _module_pow2_consts(cls, code: str) -> set:
        return {m.group(1) for m in cls._POW2_CONST.finditer(code)}

    @staticmethod
    def _function_bodies(source: str):
        """Yield (name, body_start_offset, body_text) for each `fun` with a body."""
        for m in MoveAnalyzer._FUN_HEADER.finditer(source):
            brace = source.find("{", m.end())
            semi = source.find(";", m.end())
            if brace == -1 or (semi != -1 and semi < brace):
                continue  # native / declaration without body
            depth, i = 0, brace
            while i < len(source):
                if source[i] == "{":
                    depth += 1
                elif source[i] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            yield m.group(1), brace, source[brace : i + 1]

    def _check_shift_overflow(self, contract: AbstractContract) -> List[Dict[str, Any]]:
        """Flag left shifts whose overflow guard is wrong or missing."""
        findings: List[Dict[str, Any]] = []
        source = contract.source_code or ""
        # Strip line comments so documentation does not trigger findings.
        code = self._strip_comments(source)

        def line_of(offset: int) -> int:
            return code.count("\n", 0, offset) + 1

        for name, start, body in self._function_bodies(code):
            shifts = list(self._VAR_SHL.finditer(body))
            if not shifts:
                continue

            mask = self._ALL_ONES_SHL.search(body)
            if mask:
                findings.append(
                    self.normalize_finding(
                        vuln_type=MoveVulnerability.ARITHMETIC_OVERFLOW.value,
                        severity="High",
                        message=(
                            f"Shift overflow guard in '{name}' uses an all-ones mask shifted left"
                        ),
                        location=Location(
                            file=contract.source_path, line=line_of(start + mask.start())
                        ),
                        description=(
                            "Pattern: shift_overflow_guard_mask\n"
                            f"Code: {mask.group(0)}\n"
                            "Move does not abort when `<<` overflows. The guard compares the "
                            "operand against `0xff..ff << k`, which equals 2^bits - 2^k, so values "
                            "in [2^k, 2^bits - 2^k] pass the check and the shift silently drops "
                            "their high bits. This is the root cause of the Cetus exploit "
                            "(integer-mate checked_shlw, May 2025)."
                        ),
                        recommendation=(
                            "Bound the operand by 2^(bits - shift): e.g. for `n << 64` on u256 "
                            "use `if (n >= 1 << 192) { overflow }`."
                        ),
                        confidence=0.9,
                    )
                )
                continue

            # Off-by-one: operand compared with `> 2^k` (strict) instead of `>= 2^k`,
            # so the boundary value 2^k passes and `x << (bits - k)` wraps to 0. This was
            # the state of integer-mate after the first Cetus patch (commit ffb2292).
            bounds = {m.group(1) for m in self._POW2_BOUND.finditer(body)}
            bounds |= self._module_pow2_consts(code)
            shifted = {sh.group(1) for sh in shifts}
            for cmp in self._STRICT_GT.finditer(body):
                lhs, rhs = cmp.group(1), cmp.group(2).strip()
                is_bound = rhs in bounds or re.fullmatch(r"\(?\s*1\s*<<\s*\d+\s*\)?", rhs)
                if lhs not in shifted or not is_bound:
                    continue
                findings.append(
                    self.normalize_finding(
                        vuln_type=MoveVulnerability.ARITHMETIC_OVERFLOW.value,
                        severity="High",
                        message=(f"Shift overflow guard in '{name}' uses '>' where '>=' is needed"),
                        location=Location(
                            file=contract.source_path, line=line_of(start + cmp.start())
                        ),
                        description=(
                            "Pattern: shift_overflow_guard_off_by_one\n"
                            f"Code: {cmp.group(0).strip()}\n"
                            "The guard rejects only values strictly greater than 2^k, so the "
                            "boundary value 2^k passes and the following left shift wraps to 0 "
                            "(Move does not abort on `<<` overflow). The first public patch of "
                            "the Cetus integer-mate checked_shlw (May 2025) had this form."
                        ),
                        recommendation=f"Use `{lhs} >= {rhs}` so that 2^k itself is rejected.",
                        confidence=0.85,
                    )
                )
            # A plain "unchecked left shift" rule was evaluated on the Sui framework and
            # DeepBook (benchmarks/sui_move_realworld_eval.py): all 12 hits were intentional
            # (bit packing, widening casts, round-trip checks), so it is not reported.
        return findings

    # ------------------------------------------------------------------
    # Flash loans and hot potatoes (Nemo, Sep 2025; receipt-drop class)
    # ------------------------------------------------------------------
    _STRUCT_DECL = re.compile(r"\bstruct\s+(\w+)\s*(?:<[^>{]*>)?\s*(?:has\s+([\w\s,]+?))?\s*[{(;]")
    _FUN_SIG = re.compile(
        r"(?P<vis>\bpublic\s*(?:\(\s*(?:package|friend)\s*\))?\s+)?(?:entry\s+)?"
        r"fun\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\((?P<params>[^)]*)\)\s*(?::\s*(?P<ret>[^{;]+))?\{"
    )
    _FLASH_NAME = re.compile(r"flash", re.IGNORECASE)
    # Suffix match keeps events such as `FlashLoanBorrowed` or `LoanRepaidEvent` out.
    _RECEIPT_NAME = re.compile(
        r"(?:Receipt|Potato|FlashLoan|Loan|Debt|Ticket|Promise|IOU)$", re.IGNORECASE
    )

    _QUERY_NAME = re.compile(r"^(get|query|preview|quote|calc|calculate|compute|view|peek)_?")

    @staticmethod
    def _strip_comments(source: str) -> str:
        source = re.sub(
            r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), source, flags=re.S
        )
        return re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), source)

    def _struct_abilities(self, code: str) -> Dict[str, set]:
        out: Dict[str, set] = {}
        for m in self._STRUCT_DECL.finditer(code):
            abilities = {a.strip() for a in (m.group(2) or "").split(",") if a.strip()}
            out[m.group(1)] = abilities
        return out

    _pkg_cache: Dict[str, Dict[str, set]] = {}

    def _package_struct_abilities(self, source_path: Optional[str]) -> Dict[str, set]:
        """Struct abilities for every module in the Move package containing source_path."""
        if not source_path:
            return {}
        path = Path(source_path).resolve()
        root = next((p for p in path.parents if (p / "Move.toml").is_file()), None)
        if root is None:
            return {}
        key = str(root)
        if key not in self._pkg_cache:
            table: Dict[str, set] = {}
            for f in root.rglob("*.move"):
                if "build" in f.relative_to(root).parts:
                    continue
                try:
                    table.update(
                        self._struct_abilities(self._strip_comments(f.read_text(errors="ignore")))
                    )
                except OSError:
                    continue
            self._pkg_cache[key] = table
        return self._pkg_cache[key]

    @staticmethod
    def _is_test_only(code: str, offset: int) -> bool:
        """True if the item at offset (or its module) carries #[test_only] / #[test]."""
        head = code[:offset]
        cut = max(head.rfind("}"), head.rfind(";"))
        if re.search(r"#\[\s*test(?:_only)?\b", head[cut + 1 :]):
            return True
        mod = re.search(r"#\[\s*test_only\s*\]\s*module\b", code)
        return bool(mod and mod.start() < offset)

    def _signatures(self, code: str):
        for m in self._FUN_SIG.finditer(code):
            if self._is_test_only(code, m.start()):
                continue  # test helpers are not deployed
            vis = (m.group("vis") or "").replace(" ", "")
            yield {
                "name": m.group("name"),
                "public": vis == "public",  # plain `public`, not public(package/friend)
                "params": m.group("params") or "",
                "ret": (m.group("ret") or "").strip(),
                "offset": m.start("name"),
                "body_start": m.end() - 1,
            }

    def _check_flash_loans(self, contract: AbstractContract) -> List[Dict[str, Any]]:
        """Receipt-free public flash loans and droppable flash receipts."""
        findings: List[Dict[str, Any]] = []
        code = self._strip_comments(contract.source_code or "")
        structs = self._struct_abilities(code)
        # Receipts are often declared in a sibling module (e.g. DeepBook's vault.move);
        # resolve struct abilities across the whole Move package.
        package_structs = {**self._package_struct_abilities(contract.source_path), **structs}
        hot_potatoes = {
            n for n, ab in package_structs.items() if "drop" not in ab and "store" not in ab
        }

        def line_of(offset: int) -> int:
            return code.count("\n", 0, offset) + 1

        empty = {m.group(1) for m in re.finditer(r"\bstruct\s+(\w+)[^{;]*\{\s*\}", code)}
        for name, abilities in structs.items():
            if (
                "drop" in abilities
                and name not in empty  # field-less structs are witnesses, not receipts
                and "copy" not in abilities  # copy+drop structs are events/data, not receipts
                and not name.endswith("Event")
                and self._RECEIPT_NAME.search(name)
            ):
                decl = re.search(rf"\bstruct\s+{re.escape(name)}\b", code)
                findings.append(
                    self.normalize_finding(
                        vuln_type=MoveVulnerability.HOT_POTATO_ABUSE.value,
                        severity="High",
                        message=f"Flash-loan receipt '{name}' has the drop ability",
                        location=Location(file=contract.source_path, line=line_of(decl.start())),
                        description=(
                            "Pattern: droppable_flash_receipt\n"
                            f"Abilities: {', '.join(sorted(abilities))}\n"
                            "Sui flash loans force repayment with a hot-potato receipt that has no "
                            "abilities and can only be consumed by the repay function. With `drop`, "
                            "the borrower can discard the receipt and keep the funds."
                        ),
                        recommendation=f"Remove `drop` (and `store`, `copy`) from '{name}'.",
                        confidence=0.85,
                    )
                )

        for sig in self._signatures(code):
            if not sig["public"]:
                continue
            ret = sig["ret"]
            if "&mut" not in sig["params"] or not ret or ret.lstrip().startswith("&"):
                continue  # not a lender entry point (or returns a reference, e.g. borrow_mut)
            # Only flash-named functions: a plain `borrow` returning Coin is usually a
            # collateralised loan whose debt lives in an obligation (e.g. Suilend), not a
            # flash loan, and needs no receipt.
            if not self._FLASH_NAME.search(sig["name"]):
                continue
            returned = set(re.findall(r"\b([A-Z]\w*)\b", ret))
            if returned & hot_potatoes:
                continue
            if any(self._RECEIPT_NAME.search(t) for t in returned):
                continue  # a receipt type: reported (if droppable) by droppable_flash_receipt
            findings.append(
                self.normalize_finding(
                    vuln_type=MoveVulnerability.FLASH_LOAN_ATTACK.value,
                    severity="High",
                    message=f"Public flash loan '{sig['name']}' returns no hot-potato receipt",
                    location=Location(file=contract.source_path, line=line_of(sig["offset"])),
                    description=(
                        "Pattern: public_flash_loan_without_receipt\n"
                        f"Returns: {sig['ret']}\n"
                        "The function is callable from any package and nothing it returns forces "
                        "the borrowed value back within the transaction. In the Nemo exploit "
                        "(Sui, Sep 2025) an internal flash-loan function deployed as public was "
                        "one of the two root causes."
                    ),
                    recommendation=(
                        "Make it `public(package)` if internal, or return a receipt struct with no "
                        "abilities that only the repay function can unpack."
                    ),
                    confidence=0.8,
                )
            )
        return findings

    def _check_mutating_queries(self, contract: AbstractContract) -> List[Dict[str, Any]]:
        """Getter/query-named functions that write state through a `&mut` parameter."""
        findings: List[Dict[str, Any]] = []
        code = self._strip_comments(contract.source_code or "")

        def line_of(offset: int) -> int:
            return code.count("\n", 0, offset) + 1

        bodies = {start: body for _, start, body in self._function_bodies(code)}
        for sig in self._signatures(code):
            if not (sig["public"] and self._QUERY_NAME.match(sig["name"])):
                continue
            body = bodies.get(sig["body_start"], "")
            for pm in re.finditer(r"(\w+)\s*:\s*&mut\s+(\w+)", sig["params"]):
                param, ptype = pm.groups()
                if ptype in ("TxContext", "Random", "Clock"):
                    continue
                write = re.search(rf"\b{re.escape(param)}\.\w+(?:\.\w+)*\s*=(?!=)", body)
                if not write:
                    continue
                findings.append(
                    self.normalize_finding(
                        vuln_type=MoveVulnerability.ORACLE_MANIPULATION.value,
                        severity="Medium",
                        message=f"Query '{sig['name']}' writes state through '&mut {ptype}'",
                        location=Location(
                            file=contract.source_path,
                            line=line_of(sig["body_start"] + write.start()),
                        ),
                        description=(
                            "Pattern: mutating_query\n"
                            f"Code: {write.group(0).strip()}\n"
                            "A function named as a query takes the object mutably and writes to it. "
                            "Callers and integrators treat queries as side-effect free; in the Nemo "
                            "exploit such a query let the attacker refresh cached pricing state "
                            "after manipulating reserves."
                        ),
                        recommendation=(
                            f"Take '&{ptype}' and compute the value without caching it, or rename "
                            "and restrict the function if the write is intended."
                        ),
                        confidence=0.7,
                    )
                )
        return findings

    _CAP_NAME = re.compile(r"(?:Cap|Capability)$")
    # Caps whose name signals a global privilege. Per-user or per-object caps that are open
    # by design (DeepBook's SupplierCap, Kiosk/Strategy *OwnerCap, TokenPolicyCap) are not
    # leaks when minted publicly.
    _PRIVILEGED_CAP = re.compile(
        r"Admin|Treasury|Upgrade|Mint|Governance|Gov|Manager|Operator|Pause|Root|Super"
    )

    def _check_capability_minting(self, contract: AbstractContract) -> List[Dict[str, Any]]:
        """Public functions that create a capability object without holding any authority.

        A Sui capability (a `key` struct named *Cap) is meant to be created once, in `init`
        or by a function that already requires another capability or a one-time witness.
        A plain-public function that packs one for any caller leaks the privilege.
        """
        findings: List[Dict[str, Any]] = []
        code = self._strip_comments(contract.source_code or "")
        structs = self._struct_abilities(code)
        caps = {
            n
            for n, ab in structs.items()
            if "key" in ab and self._CAP_NAME.search(n) and self._PRIVILEGED_CAP.search(n)
        }
        if not caps:
            return findings

        def line_of(offset: int) -> int:
            return code.count("\n", 0, offset) + 1

        bodies = {start: body for _, start, body in self._function_bodies(code)}
        for sig in self._signatures(code):
            if not sig["public"] or sig["name"] == "init":
                continue
            params = sig["params"]
            # Authority already required: any capability/witness/publisher parameter.
            if re.search(
                r":\s*&?\s*(?:mut\s+)?\w*(?:Cap|Capability|Publisher|Witness|OTW)\b", params
            ):
                continue
            if re.search(r":\s*[A-Z]\b", params):  # generic witness parameter, e.g. `otw: T`
                continue
            body = bodies.get(sig["body_start"], "")
            # An owner cap for an object created in the same call (e.g. kiosk::new returns
            # a Kiosk and its KioskOwnerCap) is the intended pattern, not a leak.
            if len(re.findall(r"\bobject::new\s*\(|\.new\s*\(\s*ctx\s*\)", body)) >= 2:
                continue
            for cap in caps:
                pack = re.search(rf"\b{re.escape(cap)}\s*\{{", body)
                if not pack:
                    continue
                findings.append(
                    self.normalize_finding(
                        vuln_type=MoveVulnerability.CAPABILITY_LEAK.value,
                        severity="High",
                        message=f"Public function '{sig['name']}' creates '{cap}' for any caller",
                        location=Location(
                            file=contract.source_path,
                            line=line_of(sig["body_start"] + pack.start()),
                        ),
                        description=(
                            "Pattern: capability_minted_publicly\n"
                            f"Code: {cap} {{ ... }}\n"
                            "The function is callable from any package, takes no capability or "
                            "one-time witness, and packs a capability object. Any caller can "
                            "obtain the privilege the capability grants."
                        ),
                        recommendation=(
                            f"Create '{cap}' only in `init`, or require an existing capability "
                            "or witness, or make the function `public(package)`."
                        ),
                        confidence=0.8,
                    )
                )
        return findings

    def _check_capability_handling(self, contract: AbstractContract) -> List[Dict[str, Any]]:
        """Check for capability handling issues."""
        findings: List[Dict[str, Any]] = []

        # Find capability structs
        cap_structs = []
        for var in contract.variables:
            metadata = var.metadata or {}
            if metadata.get("is_capability"):
                cap_structs.append(var.name)

        if not cap_structs:
            return findings

        # Check if capabilities are properly protected

        for func in contract.functions:
            if func.visibility != Visibility.PUBLIC:
                continue

            # Check if function takes capability as parameter
            for param in func.parameters:
                param_type = str(param.type_info)
                for cap in cap_structs:
                    if cap in param_type and "&mut" in param_type:
                        findings.append(
                            self.normalize_finding(
                                vuln_type=MoveVulnerability.CAPABILITY_LEAK.value,
                                severity="High",
                                message=f"Public function '{func.name}' takes mutable capability reference",
                                location=func.location,
                                description=(
                                    f"The function '{func.name}' accepts a mutable reference to "
                                    f"capability '{cap}', which could allow unauthorized modifications."
                                ),
                                recommendation=(
                                    "Use immutable references for capabilities or restrict "
                                    "function visibility with friend declarations."
                                ),
                            )
                        )

        return findings

    def _check_object_safety(self, contract: AbstractContract) -> List[Dict[str, Any]]:
        """Check for object safety issues (Sui specific)."""
        findings: List[Dict[str, Any]] = []

        if self.variant != MoveChainVariant.SUI:
            return findings

        source = contract.source_code

        # Check for shared object mutations without proper checks
        for func in contract.functions:
            metadata = func.chain_metadata or {}
            if not metadata.get("is_entry"):
                continue

            if func.location:
                func_start = source.find(f"fun {func.name}")
                if func_start != -1:
                    # Find function body
                    brace_start = source.find("{", func_start)
                    if brace_start != -1:
                        # Simple body extraction
                        depth = 1
                        end = brace_start + 1
                        while depth > 0 and end < len(source):
                            if source[end] == "{":
                                depth += 1
                            elif source[end] == "}":
                                depth -= 1
                            end += 1

                        func_body = source[brace_start:end]

                        # Check for shared object access
                        if (
                            "&mut" in func_body
                            and "shared" in source[func_start:brace_start].lower()
                        ):
                            findings.append(
                                self.normalize_finding(
                                    vuln_type=MoveVulnerability.OBJECT_OWNERSHIP.value,
                                    severity="Medium",
                                    message=f"Entry function '{func.name}' mutates shared object",
                                    location=func.location,
                                    description=(
                                        "Entry functions that mutate shared objects need careful "
                                        "consideration for concurrent access."
                                    ),
                                    recommendation=(
                                        "Ensure proper access control and consider using "
                                        "owned objects where possible."
                                    ),
                                )
                            )

        return findings


# ============================================================================
# Registration
# ============================================================================


def register_move_analyzer(variant: MoveChainVariant = MoveChainVariant.SUI) -> MoveAnalyzer:
    """Create and register the Move analyzer."""
    analyzer = MoveAnalyzer(variant)
    register_chain_analyzer(analyzer)
    return analyzer


# ============================================================================
# Convenience Functions
# ============================================================================


def analyze_move_module(
    source_path: Union[str, Path],
    variant: MoveChainVariant = MoveChainVariant.SUI,
    properties: Optional[List[SecurityProperty]] = None,
) -> Dict[str, Any]:
    """
    Analyze a Move module.

    Args:
        source_path: Path to .move file
        variant: Chain variant (Sui/Aptos)
        properties: Security properties to check

    Returns:
        Analysis result
    """
    analyzer = MoveAnalyzer(variant)
    return analyzer.analyze(source_path, properties)


# ============================================================================
# Export
# ============================================================================

__all__ = [
    "MoveAnalyzer",
    "MoveVulnerability",
    "MoveChainVariant",
    "MovePatternDetector",
    "MoveModule",
    "MoveStruct",
    "MoveFunction",
    "register_move_analyzer",
    "analyze_move_module",
]
