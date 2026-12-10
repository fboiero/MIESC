"""
Radar Static Analyzer Adapter — Solana / Anchor (Layer 1)
=========================================================

⚠️  EXPERIMENTAL — Solana support is experimental; EVM analysis remains the
production-ready surface. See docs/MULTICHAIN.md.

Integrates Radar (Auditware's open-source static analyzer for Rust smart
contracts) into MIESC for Solana/Anchor programs. Radar parses Rust with ``syn``
and runs YAML rule templates over the AST; its built-in set covers the
sealevel-attacks classes (missing signer/owner checks, arbitrary CPI, bump seed
canonicalization, type cosplay, insecure closing, reinitialization, ...).

Tool:    Radar (https://github.com/auditware/radar) — Auditware — GPL-3.0.
         Runs as a Docker stack driven by the ``radar`` shell wrapper.
Adapter: Fernando Boiero <fboiero@frvm.utn.edu.ar>

Invocation (verified against the wrapper's ``--help`` and source):
    radar -p <path> -o <out>.json --fail-on none

Honest-error contract (from the wrapper and controller source):
    exit 0 -> analysis ran; ``<out>.json`` holds a JSON array of findings
              (``[]`` when clean)
    exit 1 -> findings at/above ``--fail-on`` (we pass ``none``, so not expected)
    exit 2 -> operational error (template errors, Docker/compose failure)
Any exit code other than 0/1, a missing output file or unparsable JSON is
reported as ``status="error"`` — never as ``success`` with 0 findings.

Radar needs a running Docker daemon. ``is_available`` therefore checks both the
binary and ``docker info``; without Docker the tool is reported as not usable
and the scan says so instead of reading the pattern adapter's output as "clean".
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from miesc.adapters.solana_adapter import SOLANA_CLASS_ENRICHMENT, is_solana_target
from miesc.core.tool_protocol import (
    ToolAdapter,
    ToolCapability,
    ToolCategory,
    ToolMetadata,
    ToolStatus,
)

logger = logging.getLogger(__name__)

_VERSION = "1.0.0"


class RadarAdapter(ToolAdapter):
    """Radar adapter for Solana / Anchor static analysis.

    The ``radar`` wrapper is resolved, in order, from the ``RADAR_BIN``
    environment variable, then ``~/.radar/radar`` (the install script's
    location), then ``PATH``.
    """

    # Radar "certainty" -> MIESC confidence float.
    CONFIDENCE_MAP = {"high": 0.9, "medium": 0.75, "low": 0.55}

    # Radar template name -> MIESC Solana class (shared with the pattern adapter).
    # Templates not listed keep a slug of their name as the class and fall back to
    # Radar's own severity, with no CWE.
    TEMPLATE_TO_CLASS: Dict[str, str] = {
        "Missing Signer Check": "missing_signer",
        "Missing Owner Check": "missing_owner",
        "Unchecked Token Account Owner": "missing_owner",
        "Arbitrary Cross-Program Invocation": "arbitrary_cpi",
        "Unchecked CPI Program Invoke": "arbitrary_cpi",
        "Unvalidated CPI Context Program": "arbitrary_cpi",
        "Missing Bump Seed Canonicalization": "bump_canonicalization",
        "Invoke Signed Unvalidated Seeds": "pda_seeds",
        "PDA Sharing": "pda_sharing",
        "Type Cosplay": "type_cosplay",
        "Closing Accounts Insecurely": "closing_accounts",
        "Unchecked Close Target": "closing_accounts",
        "Account Data Matching": "unchecked_account",
        "Unconstrained UncheckedAccount": "unchecked_account",
        "Missing has_one Constraint": "unchecked_account",
        "Duplicate Mutable Accounts": "duplicate_mutable",
        "Account Reinitialization": "reinitialization",
        "Init If Needed Reinitialization": "reinitialization",
        "Anchor Reward Overflow": "arithmetic",
        "Unvalidated Sysvar Account": "sysvar",
        "Insecure Clock Randomness": "bad_randomness",
        "Missing Pyth Confidence Interval": "oracle",
        "Unvalidated Price Data Account": "oracle",
        "Anchor Spot Price Oracle": "oracle",
        "Missing Token Authority Constraint": "token_constraint",
        "Missing Token Mint Constraint": "token_constraint",
        "SPL Token Mint Consistency": "token_constraint",
    }

    # Radar writes locations as ``<file>:<line>:<start_col>-<end_col>`` for Rust
    # (``<file>:<line>:<start>:<end>`` is also accepted by its own parser).
    _LOCATION = re.compile(r"^(?P<file>.+?):(?P<line>\d+):(?P<start>\d+)(?:[-:](?P<end>\d+))?$")

    def __init__(self) -> None:
        self._binary: Optional[str] = None

    # ------------------------------------------------------------------ metadata

    def get_metadata(self) -> ToolMetadata:
        return ToolMetadata(
            name="radar",
            version=_VERSION,
            category=ToolCategory.STATIC_ANALYSIS,
            author="Auditware (adapter: Fernando Boiero)",
            license="GPL-3.0",
            homepage="https://github.com/auditware/radar",
            repository="https://github.com/auditware/radar",
            documentation="https://github.com/auditware/radar#readme",
            installation_cmd=(
                "Install and start Docker, then: "
                "git clone https://github.com/auditware/radar ~/.radar && "
                "bash ~/.radar/install-radar.sh"
            ),
            capabilities=[
                ToolCapability(
                    name="static_analysis",
                    description="AST-based Solana/Anchor vulnerability detection (Rust)",
                    supported_languages=["rust", "anchor", "solana"],
                    detection_types=sorted(set(self.TEMPLATE_TO_CLASS.values())),
                )
            ],
            cost=0.0,
            requires_api_key=False,
            is_optional=True,
            requires_llm=False,
        )

    # -------------------------------------------------------------- availability

    def _resolve_binary(self) -> Optional[str]:
        if self._binary and Path(self._binary).is_file():
            return self._binary
        candidates: List[str] = []
        env = os.environ.get("RADAR_BIN")
        if env:
            candidates.append(env)
        base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home())
        candidates.append(str(Path(base) / ".radar" / "radar"))
        on_path = shutil.which("radar")
        if on_path:
            candidates.append(on_path)
        for cand in candidates:
            if Path(cand).is_file() and os.access(cand, os.X_OK):
                self._binary = cand
                return cand
        return None

    @staticmethod
    def _docker_running() -> bool:
        if shutil.which("docker") is None:
            return False
        try:
            res = subprocess.run(
                ["docker", "info"], capture_output=True, text=True, timeout=15, check=False
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return res.returncode == 0

    def is_available(self) -> ToolStatus:
        if self._resolve_binary() is None:
            return ToolStatus.NOT_INSTALLED
        if not self._docker_running():
            # The wrapper is installed but cannot run without a Docker daemon.
            return ToolStatus.CONFIGURATION_ERROR
        return ToolStatus.AVAILABLE

    def can_analyze(self, contract_path: str) -> bool:
        return is_solana_target(Path(contract_path))

    # ------------------------------------------------------------------ analysis

    def analyze(self, contract_path: str, **kwargs: Any) -> Dict[str, Any]:
        start_time = time.time()
        path = Path(contract_path)
        meta: Dict[str, Any] = {"contract_analyzed": contract_path}

        if not path.exists():
            return self.create_result(
                status="error",
                error=f"Contract path does not exist: {contract_path}",
                execution_time=time.time() - start_time,
                metadata=meta,
            )

        binary = self._resolve_binary()
        if binary is None:
            return self.create_result(
                status="error",
                error="radar not installed (set RADAR_BIN or run install-radar.sh)",
                execution_time=time.time() - start_time,
                metadata={**meta, "reason": "not_installed"},
            )
        if not self._docker_running():
            return self.create_result(
                status="error",
                error="radar needs a running Docker daemon ('docker info' failed)",
                execution_time=time.time() - start_time,
                metadata={**meta, "reason": "docker_unavailable"},
            )

        timeout = int(kwargs.get("timeout") or 600)
        with tempfile.TemporaryDirectory(prefix="miesc-radar-") as tmp:
            out_file = Path(tmp) / "radar.json"
            cmd = [binary, "-p", str(path.resolve()), "-o", str(out_file), "--fail-on", "none"]
            try:
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=timeout, check=False
                )
            except subprocess.TimeoutExpired:
                return self.create_result(
                    status="error",
                    error=f"radar timed out after {timeout}s",
                    execution_time=time.time() - start_time,
                    metadata=meta,
                )
            except OSError as exc:
                return self.create_result(
                    status="error",
                    error=f"radar could not be executed: {exc}",
                    execution_time=time.time() - start_time,
                    metadata=meta,
                )

            result = self.parse_run(
                proc.returncode, out_file, proc.stdout or "", proc.stderr or "", str(path)
            )
        result["execution_time"] = time.time() - start_time
        result.setdefault("metadata", {}).update(meta)
        return result

    def parse_run(
        self,
        returncode: int,
        out_file: Path,
        stdout: str,
        stderr: str,
        scan_root: str,
    ) -> Dict[str, Any]:
        """Turn one radar run into a MIESC result (separated for testing)."""
        if returncode not in (0, 1):
            tail = (stderr or stdout).strip().splitlines()[-5:]
            return self.create_result(
                status="error",
                error=f"radar exited {returncode}: {' | '.join(tail) or 'no output'}",
                metadata={"returncode": returncode},
            )
        if not out_file.is_file():
            return self.create_result(
                status="error",
                error="radar produced no output file",
                metadata={"returncode": returncode},
            )
        try:
            raw = json.loads(out_file.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            return self.create_result(
                status="error",
                error=f"radar output is not valid JSON: {exc}",
                metadata={"returncode": returncode},
            )
        if not isinstance(raw, list):
            return self.create_result(
                status="error",
                error="radar output is not a JSON array",
                metadata={"returncode": returncode},
            )

        findings = self.normalize_findings(raw, scan_root=scan_root)
        return self.create_result(
            status="success",
            findings=findings,
            metadata={
                "returncode": returncode,
                "templates_matched": len(raw),
                "normalized_findings_count": len(findings),
            },
        )

    # ------------------------------------------------------------- normalization

    @classmethod
    def parse_location(cls, location: str) -> Tuple[str, int]:
        match = cls._LOCATION.match(location.strip())
        if not match:
            return location, 0
        return match.group("file"), int(match.group("line"))

    @staticmethod
    def _slug(name: str) -> str:
        return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")

    def normalize_findings(
        self, raw_output: Any, scan_root: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """One MIESC finding per (template, location) from radar's JSON array.

        Each radar entry is ``{name, description, severity, certainty,
        locations: ["file:line:start-end", ...]}``.
        """
        normalized: List[Dict[str, Any]] = []
        if not isinstance(raw_output, list):
            return normalized

        root = Path(scan_root) if scan_root else None
        for entry in raw_output:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", "unknown"))
            slug = self._slug(name)
            sclass = self.TEMPLATE_TO_CLASS.get(name, slug.replace("-", "_"))
            severity = self.normalize_severity(str(entry.get("severity", "Medium")))
            certainty = str(entry.get("certainty", "low")).lower()
            confidence = self.CONFIDENCE_MAP.get(certainty, 0.55)
            cwe, owasp = SOLANA_CLASS_ENRICHMENT.get(sclass, (None, None))
            for location in entry.get("locations", []) or []:
                file_path, line = self.parse_location(str(location))
                if root is not None and not Path(file_path).is_absolute():
                    base = root if root.is_dir() else root.parent
                    file_path = str(base / file_path)
                normalized.append(
                    {
                        "id": f"radar-{slug}-{len(normalized)}",
                        "type": slug,
                        "solana_class": sclass,
                        "severity": severity,
                        "confidence": confidence,
                        "location": {"file": file_path, "line": line, "function": ""},
                        "message": name,
                        "description": str(entry.get("description", "")),
                        "recommendation": "",
                        "swc_id": None,
                        "cwe_id": cwe,
                        "owasp_category": owasp,
                        "chain": "solana",
                        "radar_certainty": certainty,
                    }
                )
        return normalized

    def get_default_config(self) -> Dict[str, Any]:
        return {"timeout": 600}


__all__ = ["RadarAdapter"]
