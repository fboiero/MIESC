"""
MIESC Test Configuration
Shared fixtures and configuration for pytest.
"""

import os
import subprocess
import sys
import tempfile
from importlib import import_module
from pathlib import Path

import pytest

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

# Keep tests hermetic: components that default to ~/.miesc should write to a
# sandbox-friendly temp directory unless an individual test overrides them.
_miesc_test_home = Path(tempfile.gettempdir()) / "miesc_pytest_state"
os.environ.setdefault("MIESC_HOME", str(_miesc_test_home))
os.environ.setdefault("MIESC_FEEDBACK_DIR", str(_miesc_test_home / "feedback"))
os.environ.setdefault(
    "MIESC_INVARIANT_CACHE_DIR",
    str(_miesc_test_home / "invariant_cache"),
)


@pytest.fixture(autouse=True)
def _neutralize_resolc_unless_live(request, monkeypatch):
    """Keep ``polkavm_resolc`` from shelling out to ``resolc`` / ``npx`` in tests.

    ``polkavm_resolc`` is in ``POLKAVM_TOOLS``, so any ``--target polkavm`` path
    would otherwise compile each contract via ``npx @parity/resolc`` — a network
    fetch and a real compile on CI. Force the adapter 'not installed' by default so
    the whole suite stays hermetic; set ``MIESC_RESOLC_LIVE=1`` to run it for real.

    Tests that assert the real availability logic carry ``@pytest.mark.resolc_logic``
    and are exempt (they patch ``shutil.which`` deterministically themselves).
    """
    if os.environ.get("MIESC_RESOLC_LIVE") or request.node.get_closest_marker("resolc_logic"):
        yield
        return
    try:
        from miesc.adapters.polkavm_resolc_adapter import PolkaVMResolcAdapter

        monkeypatch.setattr(PolkaVMResolcAdapter, "_resolc_base_cmd", lambda self: None)
    except Exception:
        pass
    yield


@pytest.fixture(autouse=True)
def _neutralize_provenance_version_probes(request, monkeypatch):
    """Keep provenance tool and solc version lookups offline."""
    if request.node.get_closest_marker("real_version_probe"):
        return

    from miesc.core import provenance

    monkeypatch.setattr(provenance, "probe_version", lambda command, timeout=None: "unknown")
    monkeypatch.setattr(provenance, "_TOOL_VERSION_CACHE", {})


# While True, version probes run for real. MIESC_REAL_TOOL_PROBES=1 turns the
# stub off for the whole session (CI jobs that install the real toolchain, e.g.
# .github/workflows/cairo.yml, whose skipif probes caracal at import time); the
# ``real_tools`` marker turns it off for a single test.
_REAL_TOOL_PROBES_DEFAULT = os.environ.get("MIESC_REAL_TOOL_PROBES") == "1"
_REAL_TOOL_PROBES = _REAL_TOOL_PROBES_DEFAULT


class _OfflineVersionSubprocess:
    """Provide subprocess to a module without launching tool version commands.

    Tests marked ``real_tools`` (e.g. tests/test_pipeline_e2e.py, which runs the
    real Slither/Aderyn pipeline in CI) need the adapters' ``--version`` probes:
    a blocked probe makes ``is_available()`` report NOT_INSTALLED and the
    pipeline silently returns 0 findings.
    """

    def __init__(self):
        self._real_run = subprocess.run

    def __getattr__(self, name):
        return getattr(subprocess, name)

    def run(self, *args, **kwargs):
        command = args[0] if args else kwargs.get("args")
        run = subprocess.run
        if (
            not _REAL_TOOL_PROBES
            and run is self._real_run
            and isinstance(command, (list, tuple))
            and any(arg in ("--version", "-version", "version", "-V") for arg in command[1:])
        ):
            raise FileNotFoundError(f"Version probes are disabled in tests: {command[0]}")
        return run(*args, **kwargs)


def _neutralize_tool_version_probes(config):
    """Keep external tool probes offline, including during collection."""
    adapters = (
        "aderyn",
        "certora",
        "dagnn",
        "dogefuzz",
        "echidna",
        "foundry",
        "halmos",
        "hardhat",
        "manticore",
        "medusa",
        "mythril",
        "semgrep",
        "slither",
        "smtchecker",
        "solcmc",
        "solhint",
        "vertigo",
        "wake",
    )
    agents = ("aderyn", "halmos", "smtchecker", "wake")
    modules = [
        *(f"miesc.adapters.{name}_adapter" for name in adapters),
        *(f"miesc.agents.{name}_agent" for name in agents),
        "miesc.cli.commands.doctor",
        "miesc.core.orchestrator",
        "miesc.core.tool_protocol",
        "miesc.ml.slither_validator",
        "miesc.poc.validators.foundry_runner",
    ]

    patch = pytest.MonkeyPatch()
    config.add_cleanup(patch.undo)
    for name in modules:
        patch.setattr(import_module(name), "subprocess", _OfflineVersionSubprocess())


@pytest.fixture
def polkavm_adapter_loader(monkeypatch):
    """Exercise real adapter loading with only the registered PolkaVM adapters."""
    from miesc.cli import utils

    names = ("polkavm_diff", "polkavm_resolc")
    monkeypatch.setattr(utils, "ADAPTER_MAP", {name: utils.ADAPTER_MAP[name] for name in names})
    monkeypatch.setattr(utils.AdapterLoader, "_adapters", {})
    monkeypatch.setattr(utils.AdapterLoader, "_loaded", False)
    return utils.AdapterLoader


@pytest.fixture
def offline_scan(monkeypatch):
    """Run the built-in PolkaVM analyzer with external execution and probes stubbed."""
    from importlib import import_module

    from miesc.adapters.polkavm_diff_adapter import PolkaVMDiffAdapter
    from miesc.core.tool_protocol import ToolStatus

    scan_module = import_module("miesc.cli.commands.scan")

    def run_tool(tool, contract, timeout, **kwargs):
        if tool == "polkavm_diff":
            return PolkaVMDiffAdapter().analyze(contract, timeout=timeout, **kwargs)
        return {
            "tool": tool,
            "contract": contract,
            "status": "skipped",
            "reason": ToolStatus.NOT_INSTALLED.value,
            "findings": [],
            "execution_time": 0.0,
        }

    monkeypatch.setattr(scan_module, "run_tool", run_tool)
    monkeypatch.setattr(scan_module, "_preflight_syntax_check", lambda contract, quiet: None)
    monkeypatch.setattr(scan_module, "build_provenance", lambda *args, **kwargs: {})


@pytest.fixture(autouse=True)
def _allow_real_tool_probes(request):
    """Let tests marked ``real_tools`` probe external tool versions for real."""
    global _REAL_TOOL_PROBES
    if not request.node.get_closest_marker("real_tools"):
        yield
        return
    _REAL_TOOL_PROBES = True
    try:
        yield
    finally:
        _REAL_TOOL_PROBES = _REAL_TOOL_PROBES_DEFAULT


@pytest.fixture(scope="session", autouse=True)
def _prewarm_tool_discovery_singleton():
    """Populate the global tool-discovery singleton once, before any test runs.

    ``miesc.core.tool_discovery`` caches a process-wide singleton whose tool
    availability is resolved the first time ``discover()`` is triggered and then
    frozen for the rest of the session. Many unit tests legitimately mock
    ``subprocess.run`` / ``shutil.which`` / adapter ``is_available`` while
    exercising the orchestrator. Under ``pytest-randomly`` the shuffle can place
    one of those mocking tests as the *first* consumer of the singleton, which
    freezes real tools (slither, aderyn) as unavailable for the whole session.
    Downstream pipeline e2e tests then see an empty tool set and get 0 findings.

    Resolving the singleton here — before any test (and therefore any mock) runs
    — locks in availability with version probes disabled, making the whole
    suite order-independent. Best-effort: never let a discovery hiccup break
    collection.
    """
    try:
        from miesc.core.tool_discovery import get_tool_discovery

        get_tool_discovery().discover()
    except Exception:
        pass
    yield


# Sample contracts for testing
SIMPLE_CONTRACT = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SimpleStorage {
    uint256 public value;

    function setValue(uint256 _value) public {
        value = _value;
    }

    function getValue() public view returns (uint256) {
        return value;
    }
}
"""

VULNERABLE_CONTRACT = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract VulnerableBank {
    mapping(address => uint256) public balances;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    // Reentrancy vulnerability
    function withdraw() public {
        uint256 balance = balances[msg.sender];
        require(balance > 0, "No balance");

        (bool success, ) = msg.sender.call{value: balance}("");
        require(success, "Transfer failed");

        balances[msg.sender] = 0;
    }

    function getBalance() public view returns (uint256) {
        return address(this).balance;
    }
}
"""

TOKEN_CONTRACT = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SimpleToken {
    string public name = "SimpleToken";
    string public symbol = "STK";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(uint256 _initialSupply) {
        totalSupply = _initialSupply * 10 ** uint256(decimals);
        balanceOf[msg.sender] = totalSupply;
    }

    function transfer(address _to, uint256 _value) public returns (bool) {
        require(balanceOf[msg.sender] >= _value, "Insufficient balance");
        balanceOf[msg.sender] -= _value;
        balanceOf[_to] += _value;
        emit Transfer(msg.sender, _to, _value);
        return true;
    }

    function approve(address _spender, uint256 _value) public returns (bool) {
        allowance[msg.sender][_spender] = _value;
        emit Approval(msg.sender, _spender, _value);
        return true;
    }

    function transferFrom(address _from, address _to, uint256 _value) public returns (bool) {
        require(balanceOf[_from] >= _value, "Insufficient balance");
        require(allowance[_from][msg.sender] >= _value, "Allowance exceeded");
        balanceOf[_from] -= _value;
        balanceOf[_to] += _value;
        allowance[_from][msg.sender] -= _value;
        emit Transfer(_from, _to, _value);
        return true;
    }
}
"""


@pytest.fixture
def simple_contract():
    """Create a temporary simple contract file."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".sol", delete=False) as f:
        f.write(SIMPLE_CONTRACT)
        yield f.name
    os.unlink(f.name)


@pytest.fixture
def vulnerable_contract():
    """Create a temporary vulnerable contract file."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".sol", delete=False) as f:
        f.write(VULNERABLE_CONTRACT)
        yield f.name
    os.unlink(f.name)


@pytest.fixture
def token_contract():
    """Create a temporary token contract file."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".sol", delete=False) as f:
        f.write(TOKEN_CONTRACT)
        yield f.name
    os.unlink(f.name)


@pytest.fixture
def contracts_directory():
    """Create a temporary directory with multiple contracts."""
    import shutil

    tmpdir = tempfile.mkdtemp()
    contracts = [
        ("Simple.sol", SIMPLE_CONTRACT),
        ("Vulnerable.sol", VULNERABLE_CONTRACT),
        ("Token.sol", TOKEN_CONTRACT),
    ]

    for name, content in contracts:
        path = os.path.join(tmpdir, name)
        with open(path, "w") as f:
            f.write(content)

    yield tmpdir
    shutil.rmtree(tmpdir)


@pytest.fixture
def nonexistent_file():
    """Return path to a non-existent file."""
    return "/tmp/miesc_test_nonexistent_12345.sol"


@pytest.fixture
def sample_findings():
    """Return sample findings for testing."""
    return [
        {
            "_id": "f1",
            "type": "reentrancy",
            "severity": "high",
            "message": "Reentrancy vulnerability in withdraw function",
            "location": {"file": "VulnerableBank.sol", "line": 15},
            "tool": "slither",
            "swc_id": "SWC-107",
            "cwe_id": "CWE-841",
        },
        {
            "_id": "f2",
            "type": "unchecked-call",
            "severity": "medium",
            "message": "Unchecked return value from external call",
            "location": {"file": "VulnerableBank.sol", "line": 18},
            "tool": "slither",
            "swc_id": "SWC-104",
            "cwe_id": "CWE-252",
        },
        {
            "_id": "f3",
            "type": "floating-pragma",
            "severity": "informational",
            "message": "Floating pragma version",
            "location": {"file": "VulnerableBank.sol", "line": 2},
            "tool": "solhint",
        },
        {
            "_id": "f4",
            "type": "integer-overflow",
            "severity": "high",
            "message": "Integer overflow possible",
            "location": {"file": "Token.sol", "line": 25},
            "tool": "mythril",
            "swc_id": "SWC-101",
            "cwe_id": "CWE-190",
        },
    ]


@pytest.fixture
def sample_tool_result():
    """Return sample tool result for testing."""
    return {
        "tool": "slither",
        "version": "0.9.0",
        "status": "success",
        "execution_time_ms": 1500,
        "findings": [
            {
                "type": "reentrancy",
                "severity": "high",
                "message": "Reentrancy vulnerability detected",
                "location": {"file": "test.sol", "line": 10},
            }
        ],
    }


@pytest.fixture
def cli_runner():
    """Click CLI test runner."""
    from click.testing import CliRunner

    return CliRunner()


@pytest.fixture
def multi_tool_findings():
    """Findings from multiple tools for the same contract."""
    return {
        "slither": [
            {
                "type": "reentrancy-eth",
                "severity": "high",
                "message": "Reentrancy in VulnerableBank.withdraw()",
                "location": {"file": "VulnerableBank.sol", "line": 15, "function": "withdraw"},
                "confidence": "high",
                "swc_id": "SWC-107",
                "cwe_id": "CWE-841",
            },
            {
                "type": "unchecked-lowlevel",
                "severity": "medium",
                "message": "Low level call in withdraw()",
                "location": {"file": "VulnerableBank.sol", "line": 18, "function": "withdraw"},
                "confidence": "medium",
                "swc_id": "SWC-104",
            },
        ],
        "mythril": [
            {
                "type": "reentrancy",
                "severity": "high",
                "message": "State change after external call in function withdraw",
                "location": {"file": "VulnerableBank.sol", "line": 15, "function": "withdraw"},
                "confidence": "high",
                "swc_id": "SWC-107",
            },
            {
                "type": "integer-overflow",
                "severity": "high",
                "message": "Integer overflow possible in deposit()",
                "location": {"file": "VulnerableBank.sol", "line": 8, "function": "deposit"},
                "confidence": "medium",
                "swc_id": "SWC-101",
                "cwe_id": "CWE-190",
            },
        ],
        "solhint": [
            {
                "type": "reentrancy",
                "severity": "high",
                "message": "Possible reentrancy vulnerability detected",
                "location": {"file": "VulnerableBank.sol", "line": 14, "function": "withdraw"},
                "confidence": "medium",
            },
            {
                "type": "pragma",
                "severity": "informational",
                "message": "Floating pragma version detected",
                "location": {"file": "VulnerableBank.sol", "line": 2},
                "confidence": "high",
            },
        ],
    }


@pytest.fixture
def correlation_engine():
    """Pre-configured correlation engine."""
    from miesc.ml.correlation_engine import SmartCorrelationEngine

    return SmartCorrelationEngine(min_tools_for_validation=2)


@pytest.fixture
def report_findings():
    """Findings suitable for report generation (using audit_report.Finding)."""
    from miesc.reports.audit_report import Finding

    return [
        Finding(
            id="MIESC-001",
            title="Reentrancy Vulnerability in withdraw()",
            severity="Critical",
            category="Reentrancy",
            description="The withdraw function makes an external call before updating state.",
            location="VulnerableBank.sol:15",
            line_number=15,
            tool="slither",
            layer=1,
            swc_id="SWC-107",
            cwe_id="CWE-841",
            remediation="Apply checks-effects-interactions pattern.",
        ),
        Finding(
            id="MIESC-002",
            title="Unchecked Return Value",
            severity="High",
            category="Unchecked Calls",
            description="Return value of external call is not checked.",
            location="VulnerableBank.sol:18",
            line_number=18,
            tool="slither",
            layer=1,
            swc_id="SWC-104",
            cwe_id="CWE-252",
            remediation="Check the return value of low-level calls.",
        ),
        Finding(
            id="MIESC-003",
            title="Floating Pragma",
            severity="Informational",
            category="Best Practices",
            description="Contract uses a floating pragma version.",
            location="VulnerableBank.sol:2",
            line_number=2,
            tool="solhint",
            layer=1,
        ),
    ]


@pytest.fixture
def report_metadata():
    """Pre-configured audit metadata for report tests."""
    from miesc.reports.audit_report import AuditMetadata

    return AuditMetadata(
        project_name="Test Project",
        contract_name="VulnerableBank.sol",
        version="1.0.0",
        auditor="Test Auditor",
        organization="MIESC Testing",
        audit_date="2026-01-27",
        report_id="TEST-20260127-001",
        contract_hash="abc123def456",
        solidity_version="0.8.0",
        lines_of_code=30,
    )


@pytest.fixture
def mock_orchestrator():
    """Create mock orchestrator for testing."""
    from unittest.mock import MagicMock

    orchestrator = MagicMock()
    orchestrator.analyze.return_value = MagicMock(
        original_findings=[],
        filtered_findings=[],
        clusters=[],
        execution_time_ms=100,
        ml_processing_time_ms=50,
        get_summary=lambda: {
            "total_findings": 0,
            "risk_level": "LOW",
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "fp_removed": 0,
            "reduction_rate": 0,
            "clusters": 0,
            "priority_actions": 0,
        },
    )
    return orchestrator


# Pytest configuration
def pytest_configure(config):
    """Configure pytest."""
    _neutralize_tool_version_probes(config)
    config.addinivalue_line(
        "markers", "slow: marks tests as slow (deselect with '-m \"not slow\"')"
    )
    config.addinivalue_line("markers", "integration: marks tests as integration tests")
    config.addinivalue_line("markers", "requires_tools: marks tests that require external tools")
    config.addinivalue_line(
        "markers", "resolc_logic: exempt from the polkavm_resolc neutralization fixture"
    )
    config.addinivalue_line(
        "markers", "real_version_probe: exercise provenance probe logic with mocked subprocesses"
    )
    config.addinivalue_line(
        "markers",
        "real_tools: run real external tools (Slither, Aderyn); version probes are not stubbed",
    )


def _check_foundry_available():
    """Check if Foundry (forge) is available."""
    import shutil

    return shutil.which("forge") is not None


def pytest_collection_modifyitems(config, items):
    """Modify test collection."""
    # Skip slow tests unless explicitly requested
    if not config.getoption("-m"):
        skip_slow = pytest.mark.skip(reason="use -m slow to run")
        for item in items:
            if "slow" in item.keywords:
                item.add_marker(skip_slow)

    # Skip requires_tools tests if Foundry is not available
    if not _check_foundry_available():
        skip_tools = pytest.mark.skip(reason="Foundry not installed")
        for item in items:
            if "requires_tools" in item.keywords:
                item.add_marker(skip_tools)
