"""
MIESC CLI - Report Commands

Commands for generating formatted security reports from audit results.

Author: Fernando Boiero
License: AGPL-3.0
"""

import hashlib
import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Match, cast

import click

from miesc import __version__ as VERSION
from miesc.cli.utils import (
    RICH_AVAILABLE,
    console,
    error,
    finding_list,
    get_data_path,
    get_root_dir,
    info,
    print_banner,
    success,
    warning,
)
from miesc.core.advisory_plans_io import MAX_AGENT_ITEMS, read_governance_plans
from miesc.core.finding_taxonomy import CanonicalCategory, normalize_finding_type
from miesc.core.fuzz_campaign_io import read_fuzz_campaign

# Import Rich components if available
if RICH_AVAILABLE:
    pass  # Rich imports handled via console

logger = logging.getLogger(__name__)

# Get ROOT_DIR for template paths
ROOT_DIR = get_root_dir()

# Finding sources whose counterexamples were reproduced by running the call under
# Foundry (revert-invariant SDD, see ``miesc.llm.revert_invariant_findings``). These
# are DYNAMIC, execution-reproduced PoCs -- never formal proofs. The report labels
# them "Execution-reproduced (Foundry)" and must never call them "proven" or
# "formally verified" (that is the overclaim class PR 0 removed).
_EXECUTION_SOURCES = {"revert_invariant_executor", "revert_invariant_reasoning"}

# Layer 4 formal-verification tools (mirrors the TOOL_LAYER_MAP entries built per
# report run). Used to derive §4.4.1 straight from the same tool execution data
# that feeds ``layer4_coverage`` in §2.3, so the two can never disagree.
_LAYER4_TOOLS = {"certora", "scribble", "pyrometer", "smtchecker", "propertygpt"}

# Phase 3 — §4.5 Trust Model & Privileged Roles. A finding is "trust-relevant" when its
# canonical category concerns who holds privileged power over the contract. The
# taxonomy already routes ``suicidal`` / ``selfdestruct-identifier`` / ``tx-origin`` to
# ACCESS_CONTROL, so no per-type special-casing is needed here.
_TRUST_FINDING_CATEGORIES = {
    CanonicalCategory.ACCESS_CONTROL.value,
    CanonicalCategory.CENTRALIZATION.value,
    CanonicalCategory.PROXY_UPGRADE.value,
}


def _guarded_functions(edges: list[Any], source_id: str) -> str:
    """Join the (de-duplicated) functions an actor or role guards, from the edges."""
    targets = [
        str(e.get("target") or "")
        for e in edges
        if isinstance(e, dict) and e.get("source") == source_id and e.get("relation") == "guards"
    ]
    return ", ".join(t for t in dict.fromkeys(targets) if t)


def _build_trust_model_vars(
    results: Dict[str, Any], formatted_findings: list[dict[str, Any]]
) -> Dict[str, Any]:
    """Build the §4.5 template variables from the advisory-plan inventory + findings.

    Two blocks, both honest and additive — a role is a trust *assumption*, never a
    ``Finding`` (it must not change any count or the risk score):

    (a) ``governance_plans`` — the deterministic privileged-role inventory, when the
        agentic audit persisted it. ``trust_inventory_ran`` distinguishes "not
        extracted" (key absent) from "extraction found nothing" (key present, empty).
    (b) ``trust_findings`` — existing findings whose canonical category is access
        control / centralization / proxy-upgrade, cross-referenced by F-id. This is the
        findings-based floor that works even for directory audits (which carry no
        per-file advisory phase).

    Nothing here is inferred about key custody or off-chain governance; the inventory is
    rendered exactly as the static miner declared it.
    """
    plans = read_governance_plans(results)
    trust_inventory_ran = plans is not None

    governance_plans: list[dict[str, Any]] = []
    for plan in plans or []:
        graph = plan.get("authority_graph") or {}
        actors_raw = graph.get("actors") or []
        roles_raw = graph.get("roles") or []
        edges_raw = graph.get("edges") or []

        actors = [
            {
                "id": str(a.get("id") or ""),
                "kind": str(a.get("kind") or "unknown"),
                "source": str(a.get("source") or "unknown"),
                "anchors": ", ".join(str(x) for x in (a.get("source_anchors") or [])),
                "guards": _guarded_functions(edges_raw, str(a.get("id") or "")),
            }
            for a in actors_raw
            if isinstance(a, dict) and a.get("id")
        ]
        roles = [
            {
                "name": str(r.get("name") or ""),
                "admin_role": str(r.get("admin_role") or ""),
                "grant_functions": ", ".join(str(x) for x in (r.get("grant_functions") or [])),
                "revoke_functions": ", ".join(str(x) for x in (r.get("revoke_functions") or [])),
                "guards": _guarded_functions(edges_raw, str(r.get("name") or "")),
            }
            for r in roles_raw
            if isinstance(r, dict) and r.get("name")
        ]
        truncated = (
            len(actors_raw) >= MAX_AGENT_ITEMS
            or len(roles_raw) >= MAX_AGENT_ITEMS
            or len(edges_raw) >= MAX_AGENT_ITEMS
        )
        governance_plans.append(
            {
                "id": str(plan.get("id") or ""),
                "objective": str(plan.get("objective") or ""),
                "actors": actors,
                "roles": roles,
                "truncated": truncated,
            }
        )

    trust_findings = [
        {
            "id": f.get("id", ""),
            "title": f.get("title", ""),
            "severity_badge": f.get("severity_badge", ""),
            "category": f.get("canonical_category") or f.get("category") or "",
        }
        for f in formatted_findings
        if (f.get("canonical_category") or "") in _TRUST_FINDING_CATEGORIES
    ]

    return {
        "trust_inventory_ran": trust_inventory_ran,
        "governance_plans": governance_plans,
        "trust_findings": trust_findings,
    }


# Phase 4 — §4.6 Dynamic Testing & Fuzzing. The tools whose campaign statistics the
# writer (``collect_fuzz_campaign``) knows how to preserve. Rendering per tool is keyed
# off the entry's own ``tool`` field, not this set, so the two cannot disagree.
_FUZZING_DISPLAY = {"foundry": "Foundry", "echidna": "Echidna", "medusa": "Medusa"}


def _fuzzer_finding_ids(tool: str, formatted_findings: list[dict[str, Any]]) -> list[str]:
    """F-ids of findings attributed to ``tool`` (raw ``tool`` field or a confirming
    tool). This is a cross-reference by id — the findings are already counted in
    §1/§4, so §4.6 never re-counts them."""
    key = tool.lower().strip()
    ids: list[str] = []
    for f in formatted_findings:
        attributed = str(f.get("tool") or "").lower() == key or key in {
            str(c).lower().strip() for c in (f.get("confirming_tools") or [])
        }
        if attributed and f.get("id"):
            ids.append(str(f["id"]))
    return ids


def _build_dynamic_testing_vars(
    tool_results: list[dict[str, Any]],
    formatted_findings: list[dict[str, Any]],
    layer_summary: Dict[str, Any],
) -> Dict[str, Any]:
    """Build the §4.6 template variables — a three-state, honest dynamic-testing view.

    A fuzzing-campaign statistic is NOT a finding: the counts here (tests run,
    configured limits, violations reported) change no §1/§4 total and no risk score;
    the renderer cross-references real fuzzer findings by F-id instead of re-counting.

    Three states, so §4.6 never contradicts §2.3's Layer-2 line or §4.4:

    * ``fuzzing_tools`` non-empty → at least one Layer-2 tool carried a campaign block;
      render its metrics with the tool and scope named.
    * else ``dynamic_layer_ran`` → a Layer-2 (dynamic-testing) tool ran but recorded no
      campaign statistics (e.g. revert-invariant execution); point at §4.4.
    * else → no dynamic/fuzzing testing was performed (the common static-only case).

    ``dynamic_layer_ran`` is read from the SAME ``layer_summary`` that feeds
    ``layer2_coverage`` in §2.3, so the two can never disagree. ``coverage`` and
    ``gas_report`` are never read here (see ``fuzz_campaign_io``).
    """
    fuzzing_tools: list[dict[str, Any]] = []
    for entry in tool_results:
        campaign = read_fuzz_campaign(entry)
        if campaign is None:
            continue
        tool_name = str(entry.get("tool") or "").lower().strip()
        display = _FUZZING_DISPLAY.get(tool_name, tool_name or "unknown")
        finding_ids = _fuzzer_finding_ids(tool_name, formatted_findings)
        # Foundry reports observed test counts; a success with zero parsed tests means
        # the statistics could not be read, which we state rather than printing "0/0".
        tests_run = campaign.get("tests_run")
        stats_unparsed = tool_name == "foundry" and (
            not isinstance(tests_run, int) or tests_run <= 0
        )
        fuzzing_tools.append(
            {
                "tool": tool_name,
                "display": display,
                "is_foundry": tool_name == "foundry",
                "tests_run": tests_run,
                "tests_passed": campaign.get("tests_passed"),
                "tests_failed": campaign.get("tests_failed"),
                "fuzz_runs": campaign.get("fuzz_runs"),
                "test_limit": campaign.get("test_limit"),
                "property_violations": campaign.get("property_violations"),
                "finding_ids": ", ".join(finding_ids),
                "stats_unparsed": stats_unparsed,
            }
        )

    return {
        "fuzzing_tools": fuzzing_tools,
        "dynamic_layer_ran": "dynamic_testing" in layer_summary,
    }


def _verification_method(source: str, detected_by: str) -> str:
    """Honest per-finding verification label (Phase 2, Piece A).

    A counterexample reproduced by a Foundry probe is ``"Execution-reproduced
    (Foundry)"`` -- reproduced by execution, never "proven"/"formally verified".
    Everything else is static analysis attributed to the detecting tool. This is
    the honest replacement for PR-0's removed "Manual Review" step; it changes no
    counts and no scores.
    """
    if source in _EXECUTION_SOURCES:
        return "Execution-reproduced (Foundry)"
    tool = (detected_by or "").strip() or "unknown"
    return f"Static analysis ({tool})"


# =============================================================================
# Helper Functions
# =============================================================================


# Canonical-category -> human impact description. Keyed by CanonicalCategory so
# the prose is selected from the normalized category rather than a raw tool
# string (which frequently missed). Categories without a dedicated entry fall
# back to the legacy keyword table and then to the severity-based text.
_CANONICAL_IMPACTS: Dict[CanonicalCategory, str] = {
    CanonicalCategory.PROXY_UPGRADE: "An unchecked delegatecall or upgradeable-proxy flaw lets an attacker execute arbitrary code in the contract's storage context, potentially overwriting critical state (owner, implementation address) and seizing full control of the contract and its funds.",
    CanonicalCategory.CENTRALIZATION: "A single privileged account (owner/admin) can perform sensitive operations unilaterally. If that key is compromised or acts maliciously, it can drain funds, freeze the contract, or alter critical parameters, concentrating trust in one party.",
    CanonicalCategory.SIGNATURE_VERIFICATION: "Flawed signature handling (malleability, missing zero-address or nonce checks) allows an attacker to forge or replay signed messages, bypassing authorization or double-spending signed approvals.",
    CanonicalCategory.TIME_MANIPULATION: "Relying on block.timestamp/block.number for critical logic lets miners/validators nudge these values within consensus bounds, skewing time-dependent behavior such as deadlines, vesting, or auctions.",
    CanonicalCategory.DENIAL_OF_SERVICE: "An attacker can make a critical function permanently revert or exhaust gas (e.g., unbounded loops, failing external calls in a loop), locking funds or blocking legitimate users from interacting with the contract.",
    CanonicalCategory.INPUT_VALIDATION: "Missing validation of function inputs (ranges, zero addresses, array lengths) can place the contract into an inconsistent state or send funds to unintended destinations.",
}

# Canonical category -> keyword present in the legacy prose tables, so the
# existing impact/recommendation text is reused for categories not listed in the
# dedicated canonical tables above.
_CANONICAL_KEYWORD = {
    CanonicalCategory.REENTRANCY: "reentrancy",
    CanonicalCategory.ACCESS_CONTROL: "access control",
    CanonicalCategory.ORACLE_MANIPULATION: "oracle",
    CanonicalCategory.FLASH_LOAN: "flash loan",
    CanonicalCategory.ARITHMETIC: "integer overflow",
    CanonicalCategory.UNCHECKED_CALL: "unchecked send",
    CanonicalCategory.INITIALIZATION: "uninitialized state",
    CanonicalCategory.BAD_RANDOMNESS: "weak randomness",
    CanonicalCategory.FRONT_RUNNING: "front running",
}


# Spanish mirrors of the impact prose, selected when the report template is a
# ``*-es`` variant. Kept as a separate path so the English text above stays
# byte-for-byte unchanged (no regression risk for the English templates).
_CANONICAL_IMPACTS_ES: Dict[CanonicalCategory, str] = {
    CanonicalCategory.PROXY_UPGRADE: "Un delegatecall sin verificar o una falla de proxy actualizable permite a un atacante ejecutar código arbitrario en el contexto de almacenamiento del contrato, sobrescribiendo estado crítico (owner, dirección de implementación) y tomando el control total del contrato y sus fondos.",
    CanonicalCategory.CENTRALIZATION: "Una única cuenta privilegiada (owner/admin) puede realizar operaciones sensibles de forma unilateral. Si esa llave se compromete o actúa de forma maliciosa, puede drenar fondos, congelar el contrato o alterar parámetros críticos, concentrando la confianza en una sola parte.",
    CanonicalCategory.SIGNATURE_VERIFICATION: "Un manejo defectuoso de firmas (maleabilidad, falta de chequeos de dirección cero o de nonce) permite a un atacante falsificar o reutilizar mensajes firmados, eludiendo la autorización o gastando dos veces aprobaciones firmadas.",
    CanonicalCategory.TIME_MANIPULATION: "Depender de block.timestamp/block.number para lógica crítica permite a los mineros/validadores ajustar esos valores dentro de los límites del consenso, sesgando comportamientos dependientes del tiempo como deadlines, vesting o subastas.",
    CanonicalCategory.DENIAL_OF_SERVICE: "Un atacante puede hacer que una función crítica revierta permanentemente o agote el gas (p. ej., bucles sin cota, llamadas externas que fallan dentro de un bucle), bloqueando fondos o impidiendo que usuarios legítimos interactúen con el contrato.",
    CanonicalCategory.INPUT_VALIDATION: "La falta de validación de las entradas de las funciones (rangos, direcciones cero, longitudes de arreglos) puede dejar al contrato en un estado inconsistente o enviar fondos a destinos no deseados.",
}

_CATEGORY_IMPACTS_ES: Dict[str, str] = {
    "reentrancy": "Un atacante puede llamar recursivamente a la función vulnerable antes de que se completen las actualizaciones de estado, drenando los fondos del contrato en una sola transacción. Es una de las clases de vulnerabilidad más explotadas en DeFi (p. ej., el hackeo de The DAO, US$60M perdidos).",
    "selfdestruct": "Un selfdestruct sin protección permite a cualquier llamante destruir permanentemente el contrato y redirigir todo el ETH restante a una dirección arbitraria. Tras EIP-6780 (upgrade Dencun), selfdestruct solo envía ETH sin destruir el almacenamiento, pero el riesgo de pérdida de fondos persiste.",
    "uninitialized state": "Las variables de estado sin inicializar toman valores cero por defecto, lo que para los tipos address significa address(0). Los fondos enviados a direcciones sin inicializar se pierden de forma permanente. Para banderas booleanas, sin inicializar significa false, pudiendo eludir controles de acceso.",
    "unchecked send": "Las llamadas de bajo nivel (send, call) pueden fallar silenciosamente sin revertir la transacción. Si no se verifica el valor de retorno, el estado del contrato avanza como si la transferencia hubiera tenido éxito, generando inconsistencias contables y potencial pérdida de fondos.",
    "weak randomness": "Usar block.timestamp, block.number o blockhash como fuente de aleatoriedad es predecible para mineros/validadores. Un atacante puede manipular o predecir estos valores para ganar loterías de forma consistente, eludir chequeos aleatorios o hacer front-running de lógica dependiente del azar.",
    "tx origin": "Usar tx.origin para autenticación habilita ataques de phishing: si el owner del contrato interactúa con un contrato malicioso, ese contrato puede llamar a la función vulnerable y pasar el chequeo de tx.origin. Use siempre msg.sender para autenticación.",
    "access control": "Un control de acceso ausente o incorrecto permite a usuarios no autorizados ejecutar funciones privilegiadas como acuñar tokens, modificar estado, transferir la propiedad o retirar fondos.",
    "integer overflow": "El desbordamiento aritmético (overflow/underflow) puede hacer que los balances se envuelvan, permitiendo a los atacantes acuñar tokens o manipular la contabilidad. Solidity 0.8+ tiene protección incorporada contra overflow, pero los bloques unchecked y el ensamblador la eluden.",
    "front running": "Las transacciones pendientes en el mempool son visibles para cualquiera. Un atacante puede observar una transacción rentable y enviar la suya con mayor gas para que se ejecute primero, extrayendo valor (ataques sándwich, arbitraje en DEX).",
    "oracle": "La manipulación del oráculo de precios permite a los atacantes distorsionar los precios de activos que usa el protocolo, habilitando exploits como ataques de préstamo flash que drenan pools de préstamo o manipulan los ratios de colateral.",
    "flash loan": "Los ataques de préstamo flash permiten tomar prestado capital ilimitado sin colateral dentro de una sola transacción. Combinados con otras vulnerabilidades (manipulación de oráculo, reentrada), habilitan un drenaje catastrófico de fondos.",
}

_SEVERITY_IMPACTS_ES: Dict[str, str] = {
    "critical": "Pérdida total de fondos o toma de control del contrato posible. Riesgo de explotación inmediato con alta probabilidad de explotación activa.",
    "high": "Pérdida financiera significativa o compromiso del contrato posible. La explotación requiere esfuerzo moderado pero el impacto es severo.",
    "medium": "Impacto financiero limitado o requiere condiciones previas específicas para explotarse. Debería atenderse antes del despliegue en mainnet.",
    "low": "Impacto menor en la funcionalidad del contrato, la eficiencia de gas o la calidad del código. Bajo riesgo pero recomendable corregir por buenas prácticas.",
    "info": "Hallazgo informativo para mejorar la calidad del código. Sin impacto de seguridad directo.",
}


def _get_impact_description(
    severity: str,
    category: str = "",
    canonical: CanonicalCategory | None = None,
    lang: str = "en",
) -> str:
    """Get impact description based on canonical category, then severity.

    ``canonical`` (from :func:`normalize_finding_type`) is consulted first so the
    description matches the normalized category. ``category`` and ``severity``
    remain as fallbacks for hygiene detectors and the uncategorized case.
    ``lang="es"`` selects the Spanish prose (for ``*-es`` templates).
    """
    if lang == "es":
        if canonical is not None and canonical is not CanonicalCategory.OTHER:
            canon_text = _CANONICAL_IMPACTS_ES.get(canonical)
            if canon_text:
                return canon_text
            category = _CANONICAL_KEYWORD.get(canonical, canonical.value)
        cat = category.lower().replace("-", " ").replace("_", " ") if category else ""
        for key, desc in _CATEGORY_IMPACTS_ES.items():
            if key in cat:
                return desc
        return _SEVERITY_IMPACTS_ES.get(severity, "Evaluación de impacto pendiente.")
    if canonical is not None and canonical is not CanonicalCategory.OTHER:
        canon_text = _CANONICAL_IMPACTS.get(canonical)
        if canon_text:
            return canon_text
        # Fall through to the keyword table using a known keyword so the
        # existing prose (reentrancy, access control, …) is reused.
        category = _CANONICAL_KEYWORD.get(canonical, canonical.value)
    cat = category.lower().replace("-", " ").replace("_", " ") if category else ""
    # Category-specific impact descriptions
    category_impacts = {
        "reentrancy": "An attacker can recursively call the vulnerable function before state updates complete, draining contract funds in a single transaction. This is one of the most exploited vulnerability classes in DeFi (e.g., The DAO hack, $60M lost).",
        "selfdestruct": "An unprotected selfdestruct allows any caller to permanently destroy the contract and redirect all remaining ETH to an arbitrary address. Post-EIP-6780 (Dencun upgrade), selfdestruct only sends ETH without destroying storage, but the funds loss risk remains.",
        "uninitialized state": "Uninitialized state variables default to zero values, which for address types means address(0). Funds sent to uninitialized addresses are permanently lost. For boolean flags, uninitialized means false, potentially bypassing access controls.",
        "unchecked send": "Low-level calls (send, call) can silently fail without reverting the transaction. If the return value is not checked, the contract state advances as if the transfer succeeded, leading to accounting inconsistencies and potential fund loss.",
        "weak randomness": "Using block.timestamp, block.number, or blockhash for randomness is predictable by miners/validators. An attacker can manipulate or predict these values to consistently win lotteries, bypass random checks, or front-run randomness-dependent logic.",
        "tx origin": "Using tx.origin for authentication allows phishing attacks: if the contract owner interacts with a malicious contract, that contract can call the vulnerable function and pass the tx.origin check. Always use msg.sender for authentication.",
        "access control": "Missing or incorrect access control allows unauthorized users to execute privileged functions such as minting tokens, modifying state, transferring ownership, or withdrawing funds.",
        "integer overflow": "Arithmetic overflow/underflow can cause balances to wrap around, enabling attackers to mint tokens or manipulate accounting. Solidity 0.8+ has built-in overflow protection, but unchecked blocks and assembly bypass this.",
        "front running": "Pending transactions in the mempool are visible to anyone. An attacker can observe a profitable transaction and submit their own with higher gas to be executed first, extracting value (sandwich attacks, DEX arbitrage).",
        "oracle": "Price oracle manipulation allows attackers to distort asset prices used by the protocol, enabling exploits such as flash loan attacks that drain lending pools or manipulate collateral ratios.",
        "flash loan": "Flash loan attacks allow borrowing unlimited capital with zero collateral within a single transaction. Combined with other vulnerabilities (oracle manipulation, reentrancy), this enables catastrophic fund drainage.",
    }
    for key, desc in category_impacts.items():
        if key in cat:
            return desc
    # Fallback to severity-based
    severity_impacts = {
        "critical": "Complete loss of funds or contract takeover possible. Immediate exploitation risk with high likelihood of active exploitation.",
        "high": "Significant financial loss or contract compromise possible. Exploitation requires moderate effort but impact is severe.",
        "medium": "Limited financial impact or requires specific pre-conditions to exploit. Should be addressed before mainnet deployment.",
        "low": "Minor impact on contract functionality, gas efficiency, or code quality. Low risk but recommended to fix for best practices.",
        "info": "Informational finding for code quality improvement. No direct security impact.",
    }
    return severity_impacts.get(severity, "Impact assessment pending.")


# Canonical-category -> remediation recommendation for categories whose prose is
# not already covered by the legacy keyword table below.
_CANONICAL_RECOMMENDATIONS: Dict[CanonicalCategory, str] = {
    CanonicalCategory.PROXY_UPGRADE: "Validate and allow-list delegatecall targets, never derive them from untrusted input. For upgradeable contracts use OpenZeppelin's UUPS/Transparent proxy with a storage gap and restrict upgrade authorization behind a timelock or multisig.",
    CanonicalCategory.CENTRALIZATION: "Reduce single-key trust: move privileged operations behind a multisig and/or timelock, split roles with OpenZeppelin AccessControl, and emit events on every privileged action so changes are auditable.",
    CanonicalCategory.SIGNATURE_VERIFICATION: "Use OpenZeppelin ECDSA (which rejects malleable signatures), include a per-signer nonce and domain separator (EIP-712), and reject the zero address returned by ecrecover on malformed input.",
    CanonicalCategory.TIME_MANIPULATION: "Avoid using block.timestamp/block.number as a precise clock or entropy source. Widen tolerances, use block-number ranges where appropriate, and source randomness from Chainlink VRF.",
    CanonicalCategory.DENIAL_OF_SERVICE: "Favor pull-over-push payments, bound all loops, and never let a single external call failure revert a batch. Isolate untrusted calls and cap gas where appropriate.",
    CanonicalCategory.INPUT_VALIDATION: "Validate all external inputs with require() checks: non-zero addresses, sane numeric ranges, and matching array lengths before mutating state or transferring funds.",
}


# Spanish mirrors of the recommendation prose (for ``*-es`` templates). Separate
# path so the English text above is byte-for-byte unchanged.
_CANONICAL_RECOMMENDATIONS_ES: Dict[CanonicalCategory, str] = {
    CanonicalCategory.PROXY_UPGRADE: "Valide y mantenga en allow-list los destinos de delegatecall; nunca los derive de entradas no confiables. Para contratos actualizables use los proxies UUPS/Transparent de OpenZeppelin con un storage gap y restrinja la autorización de actualización detrás de un timelock o multisig.",
    CanonicalCategory.CENTRALIZATION: "Reduzca la confianza en una sola llave: mueva las operaciones privilegiadas detrás de un multisig y/o timelock, separe roles con AccessControl de OpenZeppelin y emita eventos en cada acción privilegiada para que los cambios sean auditables.",
    CanonicalCategory.SIGNATURE_VERIFICATION: "Use ECDSA de OpenZeppelin (que rechaza firmas maleables), incluya un nonce por firmante y un separador de dominio (EIP-712), y rechace la dirección cero que ecrecover devuelve ante entradas malformadas.",
    CanonicalCategory.TIME_MANIPULATION: "Evite usar block.timestamp/block.number como reloj preciso o fuente de entropía. Amplíe las tolerancias, use rangos de número de bloque donde corresponda y obtenga aleatoriedad de Chainlink VRF.",
    CanonicalCategory.DENIAL_OF_SERVICE: "Prefiera el patrón pull sobre push para pagos, acote todos los bucles y nunca permita que el fallo de una sola llamada externa revierta un lote. Aísle las llamadas no confiables y limite el gas donde corresponda.",
    CanonicalCategory.INPUT_VALIDATION: "Valide todas las entradas externas con chequeos require(): direcciones no cero, rangos numéricos razonables y longitudes de arreglos coincidentes antes de mutar estado o transferir fondos.",
}

_RECOMMENDATIONS_ES: Dict[str, str] = {
    "reentrancy": "Aplique el patrón Checks-Effects-Interactions: verifique condiciones, actualice el estado y luego haga las llamadas externas. Considere usar el modificador ReentrancyGuard de OpenZeppelin.",
    "selfdestruct": "Elimine selfdestruct por completo (obsoleto desde Solidity 0.8.24). Si necesita limpieza del contrato, implemente un patrón de migración con control de acceso adecuado.",
    "uninitialized state": "Inicialice explícitamente todas las variables de estado en el constructor o en la declaración. Use chequeos require() para asegurar que las direcciones sean no cero antes de transferir fondos.",
    "unchecked send": "Verifique siempre el valor de retorno de las llamadas de bajo nivel. Use Address.sendValue() de OpenZeppelin o SafeERC20 para transferencias de tokens, que manejan los fallos automáticamente.",
    "weak randomness": "Use Chainlink VRF o un esquema commit-reveal para aleatoriedad criptográficamente segura. Nunca use block.timestamp, block.number o blockhash como fuentes de entropía.",
    "tx origin": "Reemplace tx.origin por msg.sender en todos los chequeos de autenticación. tx.origin solo debería usarse para verificar que el llamante es una EOA (no un contrato), nunca para autorización.",
    "access control": "Implemente control de acceso basado en roles usando AccessControl u Ownable2Step de OpenZeppelin. Use chequeos con modificadores y emita eventos en todas las operaciones privilegiadas.",
    "unspecific solidity pragma": "Fije la versión de Solidity a un release específico (p. ej., pragma solidity 0.8.20;) en lugar de un rango (^0.8.0). Esto garantiza una compilación consistente y evita comportamientos inesperados por actualizaciones del compilador.",
    "zero address check": "Agregue validación require(addr != address(0)) para todos los parámetros de dirección en funciones que asignan variables de estado o transfieren fondos.",
    "unindexed events": "Agregue la palabra clave indexed a los parámetros de evento que se usarán para filtrar (típicamente direcciones e IDs). Cada evento puede tener hasta 3 parámetros indexados.",
    "unsafe erc20": "Use la librería SafeERC20 de OpenZeppelin, que maneja implementaciones de ERC20 no estándar (tokens que no devuelven bool en transfer).",
    "push zero opcode": "Configure el target del compilador de Solidity a >= 0.8.20 para aprovechar el opcode PUSH0 (EIP-3855), que ahorra gas en el despliegue del contrato.",
    "solc version": "Actualice a una versión estable reciente de Solidity (0.8.20+) para obtener las últimas correcciones de seguridad, optimizaciones de gas y características del lenguaje.",
}

_GENERIC_RECOMMENDATION_ES = "Revise y corrija según las buenas prácticas de seguridad de contratos inteligentes. Consulte el Registro SWC para una guía de remediación detallada."


def _get_recommendation(
    category: str,
    severity: str = "",
    canonical: CanonicalCategory | None = None,
    lang: str = "en",
) -> str:
    """Get specific recommendation based on canonical category.

    ``canonical`` (from :func:`normalize_finding_type`) is consulted first, then
    the legacy keyword table, then a generic best-practice recommendation.
    ``lang="es"`` selects the Spanish prose (for ``*-es`` templates).
    """
    if lang == "es":
        if canonical is not None and canonical is not CanonicalCategory.OTHER:
            canon_text = _CANONICAL_RECOMMENDATIONS_ES.get(canonical)
            if canon_text:
                return canon_text
            category = _CANONICAL_KEYWORD.get(canonical, canonical.value)
        cat = category.lower().replace("-", " ").replace("_", " ") if category else ""
        for key, rec in _RECOMMENDATIONS_ES.items():
            if key in cat:
                return rec
        return _GENERIC_RECOMMENDATION_ES
    if canonical is not None and canonical is not CanonicalCategory.OTHER:
        canon_text = _CANONICAL_RECOMMENDATIONS.get(canonical)
        if canon_text:
            return canon_text
        category = _CANONICAL_KEYWORD.get(canonical, canonical.value)
    cat = category.lower().replace("-", " ").replace("_", " ") if category else ""
    recommendations = {
        "reentrancy": "Apply the Checks-Effects-Interactions pattern: verify conditions, update state, then make external calls. Consider using OpenZeppelin's ReentrancyGuard modifier.",
        "selfdestruct": "Remove selfdestruct entirely (deprecated since Solidity 0.8.24). If contract cleanup is needed, implement a migration pattern with proper access control instead.",
        "uninitialized state": "Explicitly initialize all state variables in the constructor or at declaration. Use require() checks to ensure addresses are non-zero before transferring funds.",
        "unchecked send": "Always check the return value of low-level calls. Use OpenZeppelin's Address.sendValue() or SafeERC20 for token transfers which handle failures automatically.",
        "weak randomness": "Use Chainlink VRF or a commit-reveal scheme for cryptographically secure randomness. Never use block.timestamp, block.number, or blockhash as entropy sources.",
        "tx origin": "Replace tx.origin with msg.sender for all authentication checks. tx.origin should only be used to verify that the caller is an EOA (not a contract), never for authorization.",
        "access control": "Implement role-based access control using OpenZeppelin's AccessControl or Ownable2Step. Use modifier-based checks and emit events on all privileged operations.",
        "unspecific solidity pragma": "Pin the Solidity version to a specific release (e.g., pragma solidity 0.8.20;) instead of a range (^0.8.0). This ensures consistent compilation and avoids unexpected behavior from compiler updates.",
        "zero address check": "Add require(addr != address(0)) validation for all address parameters in functions that assign state variables or transfer funds.",
        "unindexed events": "Add the indexed keyword to event parameters that will be used for filtering (typically addresses and IDs). Each event can have up to 3 indexed parameters.",
        "unsafe erc20": "Use OpenZeppelin's SafeERC20 library which handles non-standard ERC20 implementations (tokens that don't return bool on transfer).",
        "push zero opcode": "Set the Solidity compiler target to >= 0.8.20 to take advantage of the PUSH0 opcode (EIP-3855) which saves gas on contract deployment.",
        "solc version": "Update to a recent stable Solidity version (0.8.20+) for the latest security fixes, gas optimizations, and language features.",
    }
    for key, rec in recommendations.items():
        if key in cat:
            return rec
    return "Review and fix according to smart contract security best practices. See SWC Registry for detailed remediation guidance."


# Curated Spanish descriptions keyed by raw detector check id (not canonical
# category, so variants like weak-prng vs weak-randomness keep their distinction).
# Each says WHAT the check flags; the WHERE/exact code stays in the Location field
# and the embedded Vulnerable Code snippet, so no technical specifics are lost.
# An unrecognized check falls back to the detector's own English text plus a
# visible note (see ``_localized_description``) — never a silent mix.
_REENTRANCY_ES = (
    "Reentrada: una llamada externa ocurre antes de actualizar el estado, permitiendo "
    "reingresar a la función y repetir operaciones."
)
_ORACLE_STALE_ES = (
    "Oráculo de precios potencialmente obsoleto: falta validación de frescura/antigüedad "
    "del dato, lo que permite operar con un precio desactualizado."
)
_LOOP_CALL_ES = (
    "Llamada externa dentro de un bucle: puede agotar el gas o ser bloqueada por un "
    "elemento que falla, derivando en denegación de servicio."
)
_ARITH_ES = (
    "Desbordamiento aritmético (overflow/underflow): una operación puede envolver el "
    "valor y corromper la contabilidad o los balances."
)
_UNCHECKED_ES = (
    "Valor de retorno de una llamada de bajo nivel o transferencia sin verificar: el "
    "estado avanza aunque la operación haya fallado."
)
_UNINIT_ES = (
    "Variable sin inicializar: toma el valor cero por defecto, pudiendo apuntar a "
    "address(0) o dejar banderas de control en false."
)
_SIG_MALLEABLE_ES = (
    "Firma maleable: ecrecover acepta firmas maleables, lo que permite falsificar o "
    "reutilizar mensajes firmados."
)
_FLASH_LOAN_ES = (
    "Exposición a préstamos flash: la lógica puede manipularse con capital sin colateral "
    "dentro de una única transacción."
)

_CHECK_DESCRIPTIONS_ES: Dict[str, str] = {
    "access-control": "Falta o es incorrecto el control de acceso: una función sensible puede ser invocada por cuentas no autorizadas.",
    "access-control-missing": "Falta control de acceso: una función privilegiada no restringe quién puede invocarla.",
    "missing-access-control": "Falta control de acceso: una función privilegiada no restringe quién puede invocarla.",
    "arbitrary-send-erc20": "Transferencia de tokens ERC20 desde una dirección arbitraria: permite mover fondos de terceros sin su autorización.",
    "arbitrary-send-erc20-permit": "Uso de permit() con parámetros controlables que habilita transferir tokens de terceros.",
    "arbitrary-send-eth": "Envío de ETH a un destino controlable por el atacante o desde un origen arbitrario.",
    "bad-randomness": "Aleatoriedad insegura: la fuente de entropía es predecible o manipulable en cadena.",
    "weak-prng": "Generador pseudoaleatorio débil: se usa una fuente predecible en cadena (p. ej. block.timestamp) como semilla.",
    "weak-randomness": "Aleatoriedad débil: se usan valores predecibles (block.timestamp/number, blockhash), incluido keccak256 sobre ellos, como entropía.",
    "block-other-parameters": "Uso de parámetros de bloque (block.*) para lógica crítica, ajustables por mineros/validadores dentro del consenso.",
    "calls-loop": _LOOP_CALL_ES,
    "delegatecall-loop": _LOOP_CALL_ES,
    "msg-value-loop": "Uso de msg.value dentro de un bucle: la contabilización repetida del valor enviado es incorrecta.",
    "gas-limit-loop": "Bucle sin cota que puede superar el límite de gas del bloque y bloquear la función (denegación de servicio).",
    "centralization-risk": "Riesgo de centralización: una cuenta privilegiada puede realizar acciones sensibles de forma unilateral.",
    "owner-privileged": "El propietario tiene derechos privilegiados para operar el contrato y debe ser confiable para no abusar de ellos.",
    "incorrect-owner": "Propietario mal asignado o incorrecto para una operación privilegiada.",
    "protected-vars": "Variables que deberían estar protegidas por control de acceso y no lo están.",
    "chainlink-stale": _ORACLE_STALE_ES,
    "stale-oracle": _ORACLE_STALE_ES,
    "stale-price": _ORACLE_STALE_ES,
    "pragma_oracle_stale": _ORACLE_STALE_ES,
    "twap-missing": "Falta un TWAP: se usa un precio spot manipulable en lugar de un promedio ponderado por tiempo.",
    "spot-price": "Uso de precio spot manipulable (por ejemplo, mediante préstamos flash) en lugar de un precio robusto.",
    "price-oracle": "Dependencia de un oráculo de precios sin las validaciones adecuadas.",
    "oracle-manipulation": "Manipulación de oráculo: el precio o dato externo puede distorsionarse para explotar el protocolo.",
    "controlled-delegatecall": "delegatecall con destino o datos controlables: permite ejecutar código arbitrario en el contexto de almacenamiento del contrato.",
    "delegate-call-unchecked-address": "delegatecall a una dirección sin validar.",
    "reentrancy": _REENTRANCY_ES,
    "reentrancy-eth": "Reentrada con ETH en juego: los fondos pueden drenarse por reingreso antes de actualizar el estado.",
    "reentrancy-no-eth": "Reentrada sin transferencia de ETH: el estado puede manipularse por reingreso.",
    "reentrancy-benign": "Patrón de reentrada de bajo impacto, sin consecuencia directa aparente.",
    "reentrancy-events": "Reentrada que altera el orden de emisión de eventos.",
    "reentrancy-unlimited-gas": "Reentrada a través de una llamada con gas ilimitado (call), que no limita el gas como transfer/send.",
    "cross-function-reentrancy": "Reentrada entre funciones: el reingreso ocurre a través de otra función que comparte el mismo estado.",
    "read-only-reentrancy": "Reentrada de solo lectura: una función de vista devuelve estado inconsistente durante una llamada externa.",
    "divide-before-multiply": "División antes de multiplicación: pérdida de precisión por el orden de las operaciones.",
    "dos": "Denegación de servicio: una función crítica puede quedar permanentemente bloqueada o agotar el gas.",
    "race-condition": "Condición de carrera / dependencia del orden de transacciones: el resultado depende del orden de minado y es explotable por front-running.",
    "tod": "Dependencia del orden de transacciones (TOD): el resultado cambia según el orden de minado.",
    "ecrecover-malleable": _SIG_MALLEABLE_ES,
    "signature-malleability": _SIG_MALLEABLE_ES,
    "signature_replay": "Reutilización de firma (replay): falta un nonce o separador de dominio que impida reusar una firma válida.",
    "merkle-proof-forge": "Prueba de Merkle falsificable por una validación insuficiente de la prueba.",
    "single-tx-vote": "Voto en una sola transacción: permite manipular una votación con poder adquirido y devuelto en la misma transacción (préstamo flash).",
    "ecrecover-no-zero-check": "Falta verificar la dirección cero que ecrecover devuelve ante una firma malformada.",
    "external-call-before-state-change": "Llamada externa antes de actualizar el estado, violando el patrón Checks-Effects-Interactions.",
    "flash-loan": _FLASH_LOAN_ES,
    "flash-loan-attack": _FLASH_LOAN_ES,
    "flash-loan-governance": "Gobernanza manipulable con préstamos flash: el poder de voto puede adquirirse temporalmente en una sola transacción.",
    "front-running": "Front-running: una transacción pendiente visible en el mempool puede ser adelantada para extraer valor.",
    "integer-overflow": _ARITH_ES,
    "integer-underflow": _ARITH_ES,
    "overflow": _ARITH_ES,
    "underflow": _ARITH_ES,
    "unchecked_u256": _ARITH_ES,
    "missing-initializer-guard": "Falta el guard del inicializador: la función de inicialización puede ser invocada por un atacante en un contrato actualizable.",
    "upgrade_no_init_guard": "Falta el guard del inicializador tras la actualización, dejando el contrato reinicializable.",
    "unprotected-upgrade": "Función de actualización sin la restricción de acceso adecuada.",
    "storage-collision": "Colisión de almacenamiento entre el proxy y la implementación.",
    "proxy_upgrade": "Falla de proxy/actualización: posible ejecución de código arbitrario o toma de control del contrato.",
    "suicidal": "selfdestruct desprotegido: cualquiera puede destruir el contrato y redirigir el ETH restante a una dirección arbitraria.",
    "selfdestruct-identifier": "Uso de la instrucción obsoleta selfdestruct, desaconsejada.",
    "time-manipulation": "Dependencia de block.timestamp/number para lógica crítica, ajustable por mineros/validadores dentro del consenso.",
    "timestamp": "Dependencia de block.timestamp para lógica crítica, manipulable dentro de los límites del consenso.",
    "tx-origin": "Uso de tx.origin para autenticación: vulnerable a phishing; debe usarse msg.sender.",
    "unchecked-call": _UNCHECKED_ES,
    "unchecked-low-level-calls": _UNCHECKED_ES,
    "unchecked-lowlevel": _UNCHECKED_ES,
    "unchecked-return": _UNCHECKED_ES,
    "unchecked-send": _UNCHECKED_ES,
    "unchecked-transfer": "Transferencia de tokens sin verificar su valor de retorno: algunos ERC20 no revierten ante fallo.",
    "unchecked_syscall_result": _UNCHECKED_ES,
    "unused-return": "Valor de retorno ignorado: no se verifica el resultado de una llamada que puede fallar.",
    "uninitialized-local": "Variable local sin inicializar: toma el valor cero por defecto.",
    "uninitialized-state": _UNINIT_ES,
    "uninitialized-storage": "Puntero de almacenamiento sin inicializar que puede sobrescribir otras variables de estado.",
}


def _localized_description(finding: dict[str, Any], lang: str) -> str:
    """Finding description in the report language.

    English (``lang != 'es'``) returns the detector's own text unchanged. Spanish
    returns the curated description for the check id; an unrecognized check keeps
    the detector's English text plus a visible note, so a reader always knows which
    descriptions are curated and which are raw detector output (never a silent mix).
    """
    raw = finding.get("description", finding.get("message", "")) or ""
    if lang != "es":
        return raw
    check = str(finding.get("type") or finding.get("check") or "").strip().lower()
    for key in (check, check.replace("_", "-"), check.replace("-", "_")):
        if key in _CHECK_DESCRIPTIONS_ES:
            return _CHECK_DESCRIPTIONS_ES[key]
    if not raw:
        return ""
    return (
        f"{raw}\n\n> _Descripción provista por el detector (sin traducción curada "
        f"para `{check or 'desconocido'}`)._"
    )


def _extract_attack_scenarios(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract attack scenarios from intelligence-enhanced findings."""
    scenarios = []
    for f in findings:
        exploit = f.get("exploit_scenario", [])
        if exploit:
            scenarios.append(
                {
                    "title": f.get("type", "Unknown"),
                    "severity": f.get("severity", "Medium"),
                    "steps": exploit if isinstance(exploit, list) else [str(exploit)],
                    "confidence": f.get("confidence", 0.5),
                }
            )
    return scenarios[:10]


def _extract_remediations(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract code remediations from intelligence-enhanced findings."""
    remediations = []
    for f in findings:
        fix = f.get("fix_code") or f.get("recommendation", "")
        if fix and len(fix) > 20:
            remediations.append(
                {
                    "finding": f.get("type", "Unknown"),
                    "severity": f.get("severity", "Medium"),
                    "fix": fix,
                    "canonical_category": f.get("canonical_category", ""),
                }
            )
    return remediations[:10]


def _extract_category_summary(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build per-category summary from intelligence metadata."""
    from collections import Counter

    cats = Counter(f.get("canonical_category", "other") for f in findings)
    return [{"category": cat, "count": count} for cat, count in cats.most_common()]


def _extract_confidence_level(findings: list[dict[str, Any]]) -> str:
    """Overall confidence level from intelligence scores."""
    if not findings:
        return "N/A"
    confs = [
        f.get("confidence", 0.5) for f in findings if isinstance(f.get("confidence"), (int, float))
    ]
    if not confs:
        return "Medium"
    avg = sum(confs) / len(confs)
    if avg >= 0.85:
        return "High"
    if avg >= 0.60:
        return "Medium"
    return "Low"


def _finding_list(value: Any) -> list[dict[str, Any]]:
    """Findings from either result-file shape; see ``miesc.cli.utils.finding_list``."""
    return finding_list(value)


def _coverage_and_provenance_variables(
    results: dict[str, Any], results_file: str | None = None
) -> dict[str, Any]:
    """Template variables describing coverage gaps and run provenance.

    Works for both the scan JSON (``tools`` / ``tools_failed``) and the audit JSON
    (``tools_run`` / ``tools_success`` / ``tools_skipped`` / ``tools_fallback`` /
    ``tool_status``). Everything degrades to empty lists when a key is absent.

    When ``results_file`` is given, a SHA-256 integrity attestation is added: the
    hash is computed over the *raw bytes* of that file as read from disk (never a
    re-serialized dict), so it matches ``shasum -a 256 <results.json>``. The
    attestation covers only the correspondence between this report and that input
    file — it is not a cryptographic signature and does not attest how the scan
    itself was run.
    """
    tool_status = results.get("tool_status") or {}
    tools_run = list(results.get("tools_run") or results.get("tools") or tool_status.keys())
    skipped = list(
        results.get("tools_skipped") or [t for t, s in tool_status.items() if s == "skipped"]
    )
    fallback = list(
        results.get("tools_fallback") or [t for t, s in tool_status.items() if "fallback" in str(s)]
    )
    failed = list(
        results.get("tools_failed")
        or [t for t, s in tool_status.items() if s in ("error", "timeout")]
    )
    failed = [t if isinstance(t, str) else str(t) for t in failed]
    ran_clean = [t for t in tools_run if t not in skipped and t not in fallback and t not in failed]

    prov = results.get("provenance") or {}
    miesc_info = prov.get("miesc") or {}
    python_info = prov.get("python") or {}
    platform_info = prov.get("platform") or {}
    solc_info = prov.get("solc") or {}
    config_info = prov.get("config") or {}
    tool_versions = prov.get("tools") or {}
    rows: list[tuple[str, str]] = []
    if prov:
        version = miesc_info.get("version") or results.get("version") or VERSION
        sha = miesc_info.get("git_sha")
        if sha:
            version = f"{version} ({sha[:12]}{', dirty' if miesc_info.get('git_dirty') else ''})"
        rows.append(("MIESC", version))
        rows.append(("Run timestamp", str(prov.get("timestamp") or results.get("timestamp") or "")))
        if python_info:
            rows.append(
                (
                    "Python",
                    f"{python_info.get('version', '?')} ({python_info.get('implementation', '')})".strip(),
                )
            )
        if platform_info:
            rows.append(
                (
                    "Platform",
                    " ".join(
                        str(platform_info.get(k, "")) for k in ("system", "release", "machine")
                    ).strip(),
                )
            )
        per_contract = solc_info.get("per_contract") or {}
        if per_contract:
            rows.append(
                (
                    "solc per contract",
                    "; ".join(f"{Path(k).name} → {v}" for k, v in sorted(per_contract.items())),
                )
            )
        if config_info.get("sha256"):
            rows.append(("Config sha256", str(config_info["sha256"])[:16] + "…"))
        if "llm_free" in prov:
            rows.append(
                (
                    "LLM adapters",
                    "disabled (--no-llm)" if prov.get("llm_free") else "enabled where available",
                )
            )
        if prov.get("command_line"):
            rows.append(("Command", str(prov["command_line"])))
    known_tool_versions = sorted(
        (t, v)
        for t, v in tool_versions.items()
        if v and str(v).lower() != "unknown" and len(str(v)) < 80
    )
    # Report-integrity attestation: SHA-256 of the input file's raw bytes (not a
    # re-serialized dict), the generator version and a UTC generation timestamp.
    input_sha256: str | None = None
    if results_file:
        try:
            input_sha256 = hashlib.sha256(Path(results_file).read_bytes()).hexdigest()
        except Exception:
            input_sha256 = None
    generated_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return {
        "coverage_tools_run": tools_run,
        "coverage_tools_clean": ran_clean,
        "coverage_tools_skipped": sorted(skipped),
        "coverage_tools_fallback": sorted(fallback),
        "coverage_tools_failed": sorted(failed),
        "coverage_llm_free": bool(prov.get("llm_free")) if prov else None,
        "provenance_rows": rows,
        "provenance_tool_versions": known_tool_versions,
        "has_provenance": bool(prov),
        "input_sha256": input_sha256,
        "generated_at_utc": generated_at_utc,
        "generator_version": VERSION,
    }


def _get_swc_references(category: str, swc_id: str = "") -> list[str]:
    """Auto-generate references based on SWC/CWE classification."""
    refs = []
    cat = category.lower().replace("-", " ").replace("_", " ") if category else ""
    # SWC mapping
    swc_map = {
        "reentrancy": ("SWC-107", "https://swcregistry.io/docs/SWC-107"),
        "selfdestruct": ("SWC-106", "https://swcregistry.io/docs/SWC-106"),
        "unchecked": ("SWC-104", "https://swcregistry.io/docs/SWC-104"),
        "tx origin": ("SWC-115", "https://swcregistry.io/docs/SWC-115"),
        "weak random": ("SWC-120", "https://swcregistry.io/docs/SWC-120"),
        "integer overflow": ("SWC-101", "https://swcregistry.io/docs/SWC-101"),
        "access control": ("SWC-105", "https://swcregistry.io/docs/SWC-105"),
        "front running": ("SWC-114", "https://swcregistry.io/docs/SWC-114"),
        "dos": ("SWC-113", "https://swcregistry.io/docs/SWC-113"),
        "uninitialized": ("SWC-109", "https://swcregistry.io/docs/SWC-109"),
    }
    # If explicit SWC ID provided
    if swc_id and swc_id.startswith("SWC"):
        num = swc_id.replace("SWC-", "").replace("SWC", "")
        refs.append(f"[{swc_id}](https://swcregistry.io/docs/SWC-{num})")
    else:
        for key, (swc, _url) in swc_map.items():
            if key in cat:
                refs.append(f"[{swc}](https://swcregistry.io/docs/{swc})")
                break
    # Always add OWASP SC Top 10
    refs.append(
        "[OWASP Smart Contract Top 10](https://owasp.org/www-project-smart-contract-top-10/)"
    )
    return refs


def _resolve_source_path(
    contract_path: str,
    base_dir: str = "",
    extra_dirs: list[str] | None = None,
) -> Path | None:
    """Locate a contract source file on disk, or return ``None``.

    Single source of truth for source-file resolution, shared by the §5
    source-snippet embedding (:func:`_extract_source_code`) and the §2.2 scope
    line count. Searches, in order: the path as given, the audited source paths
    (``extra_dirs``) and the results-file directory, the ``base_dir`` and its
    parent, the CWD, and finally ``/contracts`` / ``/tmp``. For each base both
    ``base/contract_path`` and ``base/<basename>`` are tried, so a finding whose
    location is just ``Foo.sol`` (or an absolute ``/contracts/Foo.sol`` that no
    longer exists) is still located next to the results JSON.
    """
    if not contract_path or contract_path == "unknown":
        return None
    try:
        path = Path(contract_path)
        if path.exists() and path.is_file():
            return path
        # Build the ordered list of directories to search.
        search_dirs: list[Path] = []
        for extra in extra_dirs or []:
            if extra:
                ed = Path(extra)
                search_dirs.append(ed.parent if ed.is_file() else ed)
        if base_dir:
            bd = Path(base_dir)
            search_dirs.append(bd.parent if bd.is_file() else bd)
        search_dirs.append(Path.cwd())
        search_dirs.extend(
            [
                Path("/contracts"),
                Path(
                    "/tmp"
                ),  # fixed scratch path used only as a fallback/search location  # nosec B108
            ]  # fixed scratch path used only as a fallback/search location  # nosec B108
        )  # fixed scratch path used only as a fallback/search location  # nosec B108

        basename = Path(contract_path).name
        for base in search_dirs:
            for candidate in (base / contract_path, base / basename):
                if candidate.exists() and candidate.is_file():
                    return candidate
    except Exception:
        return None
    return None


def _extract_source_code(
    contract_path: str,
    line_number: int,
    context: int = 5,
    base_dir: str = "",
    extra_dirs: list[str] | None = None,
) -> str:
    """Extract actual source code lines from the contract file.

    Uses :func:`_resolve_source_path` to locate the file, then returns a snippet
    centred on ``line_number`` (empty string when the file cannot be located).
    """
    if not contract_path or contract_path == "unknown" or not line_number:
        return ""
    try:
        path = _resolve_source_path(contract_path, base_dir, extra_dirs)
        if path is None:
            return ""
        lines = path.read_text(encoding="utf-8").splitlines()
        start = max(0, line_number - context - 1)
        end = min(len(lines), line_number + context)
        snippet_lines = []
        for i in range(start, end):
            marker = " >> " if i == line_number - 1 else "    "
            snippet_lines.append(f"{marker}{i + 1:4d} | {lines[i]}")
        return "\n".join(snippet_lines)
    except Exception:
        return ""


# Layer key → human capability name for the derived §2.2 out-of-scope list.
# Only layers that tools are actually mapped to in ``TOOL_LAYER_MAP`` belong
# here: a layer no tool can populate (e.g. ``property_testing``, which has no
# mapped tool) would render unconditionally and become boilerplate in disguise.
_LAYER_SCOPE_LABEL: dict[str, str] = {
    "dynamic_testing": "Dynamic testing / fuzzing",
    "symbolic_execution": "Symbolic execution",
    "formal_verification": "Formal verification",
    "ai_analysis": "AI/LLM-assisted review",
    "ml_detection": "ML-based detection",
    "specialized": "Specialized analysis (gas, threat modeling, clone detection)",
}


def _derive_out_of_scope(
    layer_summary: dict[str, Any],
    tools_execution_summary: list[dict[str, Any]],
    coverage_tools_skipped: list[str],
) -> list[str]:
    """Out-of-scope boundaries derived from what this run did NOT exercise.

    Honest and run-specific: a boundary appears only when the matching analysis
    layer produced no successful tool in *this* run, or a tool was present but
    did not run cleanly. Nothing is asserted as a pre-decided engagement
    exclusion. Returns an empty list when nothing could be derived, in which case
    the template renders an explicit "not explicitly assessed" sentence instead
    of boilerplate.
    """
    out: list[str] = []
    ran_layers = {lk for lk, ls in layer_summary.items() if (ls or {}).get("tools_success", 0) > 0}

    # Analysis layers with no successful tool this run.
    for lk, label in _LAYER_SCOPE_LABEL.items():
        if lk not in ran_layers:
            out.append(f"{label} — no tool from this layer produced results in this run")

    # Economic / tokenomics (DeFi) analysis: in scope only if a DeFi-economic
    # detector actually ran and succeeded. Checked against both the layer map and
    # explicit tool names (defi_detectors / economic_invariants / mev) so a tool
    # mapped outside the "defi" layer is still honoured.
    econ_markers = ("defi", "economic", "tokenomics", "mev")
    econ_ran = "defi" in ran_layers or any(
        t.get("status") == "Success"
        and any(m in str(t.get("name", "")).lower() for m in econ_markers)
        for t in tools_execution_summary
    )
    if not econ_ran:
        out.append(
            "Economic / tokenomics (DeFi) analysis — no economic detector "
            "produced results in this run"
        )

    # Tools that were present but did not run cleanly (skipped / unavailable /
    # failed), so their coverage is explicitly excluded.
    not_clean = sorted(
        {
            str(t.get("name"))
            for t in tools_execution_summary
            if t.get("status")
            in ("Skipped", "Not Available", "Not Run", "Failed", "Error", "Timeout")
        }
        | set(coverage_tools_skipped)
    )
    if not_clean:
        out.append("Tools not executed or unavailable at run time: " + ", ".join(not_clean))

    return out


def _interactive_wizard(variables: dict[str, Any], console: Any) -> dict[str, Any]:
    """
    Interactive wizard for report metadata.
    Only asks for client and auditor info - everything else comes from audit data.
    """
    from rich.prompt import Prompt

    def is_missing(value: Any) -> bool:
        if value is None:
            return True
        if isinstance(value, str):
            return value.strip() == "" or value.lower() in ("n/a", "unknown", "none")
        return False

    fields_to_ask = []

    if is_missing(variables.get("client_name")):
        fields_to_ask.append(("client_name", "Client/Project Name"))

    if is_missing(variables.get("auditor_name")):
        fields_to_ask.append(("auditor_name", "Auditor Name"))

    if not fields_to_ask:
        console.print("[green]✓ Report metadata complete.[/green]")
        return variables

    console.print("\n[bold cyan]MIESC Report Wizard[/bold cyan]")
    console.print("[dim]Press Enter to skip.[/dim]\n")

    changes = 0
    for key, label in fields_to_ask:
        value = Prompt.ask(f"[yellow]{label}[/yellow]", default="")
        if value.strip():
            variables[key] = value.strip()
            changes += 1

    if changes:
        console.print(f"[green]✓ {changes} field(s) updated.[/green]\n")

    return variables


def _coverage_label(success_count: int, failed_count: int) -> str:
    """Single source of truth for a layer's coverage status label.

    Used by both §2.3 (methodology) and §4.3 (layer coverage) so the two
    sections never disagree. A layer with no successes and no failures was not
    run (e.g. a ``not_available`` tool) — that is NOT a failure.
    """
    if success_count > 0 and failed_count == 0:
        return "✅ Complete"
    if success_count > 0:
        return "⚠️ Partial"
    if failed_count > 0:
        return "❌ Failed"
    return "⏭️ Not Run"


def _calculate_risk_level(summary: dict[str, Any]) -> str:
    """Calculate overall risk level from summary."""
    critical = summary.get("critical", 0)
    high = summary.get("high", 0)
    medium = summary.get("medium", 0)

    if critical > 0:
        return "CRITICAL"
    elif high > 2:
        return "HIGH"
    elif high > 0 or medium > 3:
        return "MEDIUM"
    elif medium > 0:
        return "LOW"
    return "MINIMAL"


def _render_template(template: str, variables: dict[str, Any]) -> str:
    """Render template using Jinja2 if available, otherwise simple replacement."""
    try:
        from jinja2 import BaseLoader, Environment

        # Create Jinja2 environment with proper settings
        env = Environment(
            loader=BaseLoader()
        )  # renders markdown/text report templates, not HTML  # nosec B701
        jinja_template = env.from_string(template)
        return cast(str, jinja_template.render(**variables))
    except ImportError:
        # Fallback to simple rendering
        return _simple_render_template(template, variables)


def _simple_render_template(template: str, variables: dict[str, Any]) -> str:
    """Simple template rendering fallback without Jinja2."""
    output = template

    # Replace variables with default values {{ var | default('value') }}
    def replace_with_default(match: Match[str]) -> str:
        var_name = match.group(1).strip()
        default_val = match.group(2).strip().strip("'\"")
        return str(variables.get(var_name, default_val))

    output = re.sub(
        r"\{\{\s*(\w+)\s*\|\s*default\s*\(\s*['\"]?([^'\")\s]+)['\"]?\s*\)\s*\}\}",
        replace_with_default,
        output,
    )

    # Replace simple variables {{ var }}
    for key, value in variables.items():
        if not isinstance(value, (list, dict)):
            output = output.replace("{{ " + key + " }}", str(value))
            output = output.replace("{{" + key + "}}", str(value))

    # Handle generic for loops (including {%- and -%} whitespace control)
    loop_pattern = r"\{%-?\s*for\s+(\w+)\s+in\s+(\w+)\s*-?%\}(.*?)\{%-?\s*endfor\s*-?%\}"

    def replace_loop(match: Match[str]) -> str:
        item_name = match.group(1)
        list_name = match.group(2)
        loop_body = match.group(3)

        items = variables.get(list_name, [])
        if not items:
            return ""

        result = ""
        for item in items:
            item_output = loop_body
            if isinstance(item, dict):
                for key, value in item.items():
                    if isinstance(value, list):
                        value = ", ".join(str(v) for v in value)
                    item_output = item_output.replace(f"{{{{ {item_name}.{key} }}}}", str(value))
                    item_output = item_output.replace(f"{{{{{item_name}.{key}}}}}", str(value))
            else:
                item_output = item_output.replace(f"{{{{ {item_name} }}}}", str(item))
            result += item_output
        return result

    # Process all loops (may need multiple passes for nested loops)
    for _ in range(5):  # Max 5 passes for nested loops
        new_output = re.sub(loop_pattern, replace_loop, output, flags=re.DOTALL)
        if new_output == output:
            break
        output = new_output

    # Handle conditionals (including {%- and -%} whitespace control)
    # Remove entire if/else/endif blocks that weren't processed
    output = re.sub(r"\{%-?\s*if\s+[^%]+%\}.*?\{%-?\s*endif\s*-?%\}", "", output, flags=re.DOTALL)

    # Clean up any remaining Jinja2 syntax
    output = re.sub(r"\{%-?\s*else\s*-?%\}", "", output)
    output = re.sub(r"\{%-?\s*elif\s+[^%]+%\}", "", output)

    # Remove leftover unprocessed variables with defaults
    output = re.sub(r"\{\{\s*\w+\s*\|\s*default\s*\([^)]+\)\s*\}\}", "", output)

    # Remove leftover unprocessed simple variables
    output = re.sub(r"\{\{\s*\w+\s*\}\}", "", output)

    # Clean up multiple blank lines
    output = re.sub(r"\n{4,}", "\n\n\n", output)

    return output


def _markdown_to_html(
    markdown: str,
    title: str,
    use_premium_css: bool = True,
    css_name: str = "profesional.css",
    html_lang: str = "en",
) -> str:
    """Convert markdown to HTML with professional styling.

    ``css_name`` selects the stylesheet (``profesional-es.css`` carries the
    Spanish running header/footer); ``html_lang`` sets the ``<html lang>``.
    """
    try:
        import markdown as md  # type: ignore[import-untyped]

        html_body = md.markdown(markdown, extensions=["tables", "fenced_code", "toc", "attr_list"])
    except ImportError:
        # Fallback: wrap in pre tag
        html_body = f"<pre>{markdown}</pre>"

    # Try to load premium CSS
    css_content = ""
    if use_premium_css:
        css_path = ROOT_DIR / "docs" / "templates" / "reports" / css_name
        if not css_path.exists():
            css_path = ROOT_DIR / "docs" / "templates" / "reports" / "profesional.css"
        if css_path.exists():
            css_content = css_path.read_text(encoding="utf-8")

    # Fallback to basic CSS if premium not available
    if not css_content:
        css_content = """
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 900px; margin: 0 auto; padding: 2rem; line-height: 1.6; }
        h1, h2, h3 { color: #1a1a2e; }
        table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #1a1a2e; color: white; }
        tr:nth-child(even) { background-color: #f9f9f9; }
        code { background-color: #f4f4f4; padding: 2px 6px; border-radius: 3px; }
        pre { background-color: #f4f4f4; padding: 1rem; border-radius: 5px; overflow-x: auto; }
        .critical { color: #dc3545; font-weight: bold; }
        .high { color: #fd7e14; font-weight: bold; }
        .medium { color: #ffc107; }
        .low { color: #17a2b8; }
        """

    # Enhance HTML with severity badges
    html_body = _enhance_html_severity(html_body)

    return f"""<!DOCTYPE html>
<html lang="{html_lang}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <style>
{css_content}
    </style>
</head>
<body>
{html_body}
    <script>
        // Auto-enhance severity badges
        document.querySelectorAll('td, strong').forEach(el => {{
            const text = el.textContent.trim();
            if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(text)) {{
                el.innerHTML = '<span class="severity-' + text.toLowerCase() + '">' + text + '</span>';
            }}
        }});
    </script>
</body>
</html>"""


def _enhance_html_severity(html: str) -> str:
    """Add CSS classes to severity indicators in HTML."""
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        # Wrap **SEVERITY** in spans
        html = re.sub(
            rf"\*\*({sev})\*\*", rf'<span class="severity-{sev.lower()}">{sev}</span>', html
        )
        # Also handle plain text in tables
        html = re.sub(
            rf"<td>({sev})</td>",
            rf'<td><span class="severity-{sev.lower()}">{sev}</span></td>',
            html,
        )

    return html


# =============================================================================
# Report Command
# =============================================================================


@click.command()
@click.argument("results_file", type=click.Path(exists=True))
@click.option(
    "--template",
    "-t",
    type=click.Choice(
        [
            "professional",
            "executive",
            "technical",
            "github-pr",
            "simple",
            "profesional",
            "profesional-es",
            "premium",
        ]
    ),
    default="simple",
    help="Report template to use (premium/profesional include CVSS scores, attack scenarios, and deployment recommendations)",
)
@click.option("--output", "-o", type=click.Path(), help="Output file path")
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(["markdown", "html", "pdf"]),
    default="markdown",
    help="Output format",
)
@click.option("--client", type=str, help="Client name for the report")
@click.option("--auditor", type=str, help="Auditor name for the report")
@click.option("--title", type=str, help="Custom report title")
@click.option("--contract-name", type=str, help="Contract name (overrides auto-detected)")
@click.option("--repository", type=str, help="Repository URL or path")
@click.option("--commit", type=str, help="Commit hash for the audited code")
@click.option(
    "--network",
    type=str,
    default="Ethereum Mainnet",
    help="Target network (e.g., Ethereum Mainnet, Polygon)",
)
@click.option(
    "--classification",
    type=str,
    default="CONFIDENTIAL",
    help="Report classification (CONFIDENTIAL, PUBLIC, etc.)",
)
@click.option(
    "--llm-interpret",
    is_flag=True,
    default=False,
    help="Use LLM to interpret findings and generate executive insights (requires Ollama)",
)
@click.option(
    "--interactive",
    "-i",
    is_flag=True,
    default=False,
    help="Interactive wizard mode: prompt for missing/unknown values before generating report",
)
def report(
    results_file: str,
    template: str,
    output: str | None,
    output_format: str,
    client: str | None,
    auditor: str | None,
    title: str | None,
    contract_name: str | None,
    repository: str | None,
    commit: str | None,
    network: str,
    classification: str,
    llm_interpret: bool,
    interactive: bool,
) -> None:
    """Generate formatted security reports from audit results.

    Takes JSON audit results and applies a template to generate
    professional security reports.

    Examples:

      miesc report results.json -t professional -o report.md

      miesc report results.json -t executive --client "Acme" -o summary.md

      miesc report results.json -t premium --client "Acme Corp" --auditor "Security Team" \\
          --contract-name "TokenV2.sol" --repository "github.com/acme/token" \\
          --network "Polygon" -o audit.pdf -f pdf

      miesc report results.json -t premium -i  # Interactive wizard mode

      miesc report results.json -t github-pr  # Output to stdout
    """
    print_banner()

    # Load results
    try:
        with open(results_file, encoding="utf-8") as results_handle:
            results: dict[str, Any] = json.load(results_handle)
    except json.JSONDecodeError as e:
        error(f"Invalid JSON in {results_file}: {e}")
        sys.exit(1)
    except Exception as e:
        error(f"Failed to read {results_file}: {e}")
        sys.exit(1)

    info(f"Loaded results from {results_file}")

    # Locate template (package data first, repo root fallback)
    template_file = get_data_path("templates", "reports", f"{template}.md")
    if not template_file.exists():
        template_file = get_data_path("docs", "templates", "reports", f"{template}.md")
    if not template_file.exists():
        error(f"Template not found: {template_file}")
        info("Available templates: professional, executive, technical, github-pr, simple, premium")
        sys.exit(1)

    # Load template
    template_content = template_file.read_text(encoding="utf-8")

    # Extract data from results
    summary = results.get("summary", {})

    # For batch results, use aggregated_summary if available
    if not summary and "aggregated_summary" in results:
        summary = results.get("aggregated_summary", {})

    # Extract findings from results (can be at root level, within tool results, or in batch format)
    findings: list[dict[str, Any]] = results.get("findings", [])

    # Smart audit format: prefer ML-enhanced findings (adjusted severities) over raw
    if not findings:
        ml_enhanced = results.get("ml_enhanced", {})
        if (
            isinstance(ml_enhanced, dict)
            and isinstance(ml_enhanced.get("findings"), list)
            and ml_enhanced["findings"]
        ):
            findings = ml_enhanced["findings"]
        elif (
            isinstance(ml_enhanced, dict)
            and isinstance(ml_enhanced.get("top_findings"), list)
            and ml_enhanced["top_findings"]
        ):
            findings = ml_enhanced["top_findings"]
        elif "raw_findings" in results and results["raw_findings"].get("findings"):
            findings = results["raw_findings"]["findings"]

    if not findings:
        # Extract from tool results (single contract format)
        for tool_result in results.get("results", []):
            tool_findings = tool_result.get("findings", [])
            for f in tool_findings:
                f["tool"] = tool_result.get("tool", "unknown")
            findings.extend(tool_findings)

    if not findings:
        # Extract from batch format: contracts[].results[].findings
        for contract_data in results.get("contracts", []):
            contract_file = contract_data.get("contract", "unknown")
            for tool_result in contract_data.get("results", []):
                tool_findings = tool_result.get("findings", [])
                for f in tool_findings:
                    f["tool"] = tool_result.get("tool", "unknown")
                    f["source_contract"] = contract_file
                findings.extend(tool_findings)

    # Recall-safe triage: if findings carry a P(real) triage_score (from scan/audit --rank),
    # surface the most-likely-real first. Pure reordering — nothing is dropped.
    if findings and any("triage_score" in f for f in findings):
        findings.sort(key=lambda f: f.get("triage_score", -1.0), reverse=True)

    # Normalize summary keys (can be uppercase or lowercase)
    if summary:
        summary = {k.lower(): v for k, v in summary.items()}

    # Calculate severity counts from summary or from findings
    if summary:
        critical_count = summary.get("critical", 0)
        high_count = summary.get("high", 0)
        medium_count = summary.get("medium", 0)
        low_count = summary.get("low", 0)
        info_count = summary.get("info", summary.get("informational", 0))
    else:
        # Calculate from findings if summary is not available
        critical_count = sum(1 for f in findings if f.get("severity", "").lower() == "critical")
        high_count = sum(1 for f in findings if f.get("severity", "").lower() == "high")
        medium_count = sum(1 for f in findings if f.get("severity", "").lower() == "medium")
        low_count = sum(1 for f in findings if f.get("severity", "").lower() == "low")
        info_count = sum(
            1 for f in findings if f.get("severity", "").lower() in ("info", "informational")
        )

    def get_status(count: int, severity: str) -> str:
        if count == 0:
            return "✅ None Found"
        elif severity in ("critical", "high"):
            return f"⚠️ {count} Issue{'s' if count > 1 else ''} - Action Required"
        else:
            return f"ℹ️ {count} Issue{'s' if count > 1 else ''}"

    # Get tools used per layer
    tools_by_layer = results.get("tools_by_layer", {})
    tool_list = results.get("tools", [])
    if not tool_list:
        tool_set: set[str] = set()
        for r in results.get("results", []):
            if r.get("tool"):
                tool_set.add(r["tool"])
        for f in findings:
            t = f.get("tool") or f.get("source", "")
            if t:
                tool_set.add(t)
        tool_list = sorted(tool_set)

    # Generate risk summary based on findings
    overall_risk = _calculate_risk_level(summary)
    risk_summaries = {
        "CRITICAL": "**CRITICAL RISK**: This contract contains critical vulnerabilities that could lead to complete loss of funds or contract takeover. Immediate remediation is required before deployment.",
        "HIGH": "**HIGH RISK**: Significant security issues were identified that could result in substantial financial loss or contract compromise. These issues should be addressed before deployment.",
        "MEDIUM": "**MEDIUM RISK**: Several security concerns were found that could potentially be exploited under certain conditions. Recommended to address before deployment.",
        "LOW": "**LOW RISK**: Minor issues were identified that should be addressed to improve code quality and security posture.",
        "MINIMAL": "**MINIMAL RISK**: No significant security issues were identified. The contract follows security best practices.",
    }

    # =========================================================================
    # Deduplicate findings by (type + location) — keep highest severity
    # =========================================================================
    severity_rank = {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "info": 1,
        "informational": 1,
    }

    def _finding_dedup_key(f: dict[str, Any]) -> tuple[str, str]:
        """Build deduplication key from type + location."""
        f_type = f.get("type") or f.get("check") or f.get("title") or ""
        loc = f.get("location", {})
        if isinstance(loc, dict):
            loc_str = f"{loc.get('file', '')}:{loc.get('line', '')}"
        else:
            loc_str = str(loc)
        return (f_type.lower().strip(), loc_str.lower().strip())

    seen_findings: Dict[tuple[str, str], dict[str, Any]] = {}
    for f in findings:
        dedup_key = _finding_dedup_key(f)
        existing = seen_findings.get(dedup_key)
        if existing is None:
            seen_findings[dedup_key] = f
        else:
            # Keep the one with higher severity
            cur_rank = severity_rank.get(f.get("severity", "").lower(), 0)
            old_rank = severity_rank.get(existing.get("severity", "").lower(), 0)
            if cur_rank > old_rank:
                seen_findings[dedup_key] = f
    findings = list(seen_findings.values())

    # =========================================================================
    # Normalize each finding's taxonomy ONCE, here, before any downstream
    # aggregation (category summary, key takeaways, CVSS, impact/recommendation,
    # PoC) reads it. We populate ``canonical_category`` only when a real category
    # resolves (not OTHER / None) and only when the field is not already set by
    # the intelligence engine — so we fill PR-0's honest blanks without
    # clobbering richer upstream metadata or fabricating a category.
    # ``_canonical`` holds the enum for in-process use (impact/recommendation).
    for f in findings:
        canon = normalize_finding_type(
            {
                "type": str(f.get("type") or f.get("category") or ""),
                "check": str(f.get("check") or ""),
                "swc_id": str(f.get("swc_id") or ""),
            }
        )
        if canon is not None and canon is not CanonicalCategory.OTHER:
            f["_canonical"] = canon
            if not f.get("canonical_category"):
                f["canonical_category"] = canon.value
        else:
            f["_canonical"] = None

    # Recalculate severity counts after deduplication
    if not summary:
        critical_count = sum(1 for f in findings if f.get("severity", "").lower() == "critical")
        high_count = sum(1 for f in findings if f.get("severity", "").lower() == "high")
        medium_count = sum(1 for f in findings if f.get("severity", "").lower() == "medium")
        low_count = sum(1 for f in findings if f.get("severity", "").lower() == "low")
        info_count = sum(
            1 for f in findings if f.get("severity", "").lower() in ("info", "informational")
        )

    # Prepare template variables
    # CLI parameters override auto-detected values from results
    # Support multiple JSON formats: contract, contract_path, path
    detected_contract_full_path = (
        results.get("contract") or results.get("contract_path") or results.get("path") or "Unknown"
    )
    detected_contract = detected_contract_full_path
    # Extract just the filename from path
    if "/" in detected_contract:
        detected_contract = detected_contract.split("/")[-1]

    variables = {
        "contract_name": contract_name or detected_contract,
        "audit_date": results.get("timestamp", datetime.now().isoformat())[:10],
        "generation_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "client_name": client or "Client",
        "auditor_name": auditor or "MIESC Security",
        "version": results.get("version", VERSION),
        "critical_count": critical_count,
        "high_count": high_count,
        "medium_count": medium_count,
        "low_count": low_count,
        "info_count": info_count,
        "total_findings": len(findings),
        "files_count": results.get("files_count", results.get("contracts_analyzed", 1)),
        "tools_count": len(tool_list),
        "overall_risk": overall_risk,
        "miesc_version": VERSION,
        # Additional fields for professional template
        "repository": repository or results.get("repository", "Local Analysis"),
        "commit_hash": commit or results.get("commit", "N/A"),
        "lines_of_code": results.get("lines_of_code", "N/A"),
        "audit_duration": results.get("duration", "N/A"),
        "critical_status": get_status(critical_count, "critical"),
        "high_status": get_status(high_count, "high"),
        "medium_status": get_status(medium_count, "medium"),
        "low_status": get_status(low_count, "low"),
        "info_status": get_status(info_count, "info"),
        "risk_summary": risk_summaries.get(overall_risk, "Risk assessment pending."),
        # Layer tools
        "layer1_tools": ", ".join(
            tools_by_layer.get("static_analysis", ["slither", "aderyn", "solhint"])
        ),
        "layer2_tools": ", ".join(
            tools_by_layer.get("dynamic_testing", ["echidna", "medusa", "foundry"])
        ),
        "layer3_tools": ", ".join(
            tools_by_layer.get("symbolic_execution", ["mythril", "manticore", "halmos"])
        ),
        "layer4_tools": ", ".join(
            tools_by_layer.get("formal_verification", ["certora", "smtchecker"])
        ),
        "layer5_tools": ", ".join(tools_by_layer.get("property_testing", ["propertygpt"])),
        "layer6_tools": ", ".join(
            tools_by_layer.get("ai_analysis", ["smartllm", "gptscan", "llmsmartaudit"])
        ),
        "layer7_tools": ", ".join(tools_by_layer.get("ml_detection", ["dagnn", "smartbugs_ml"])),
        "layer8_tools": ", ".join(tools_by_layer.get("defi", ["defi", "mev_detector"])),
        "layer9_tools": ", ".join(
            tools_by_layer.get("specialized", ["gas_analyzer", "threat_model"])
        ),
        # Empty lists for optional sections
        "swc_mappings": [],
        "owasp_mappings": [],
        "tool_outputs": [],
        "files_analyzed": [],  # Will be populated below
        "files_in_scope": [],  # Will be populated below
        # LLM interpretation placeholders (populated if --llm-interpret is used)
        "llm_executive_summary": "",
        "llm_risk_narrative": "",
        "llm_remediation_priority": [],
        "llm_critical_interpretations": [],
        "llm_enabled": False,
        # Profesional template variables (populated for profesional template)
        "cvss_scores": [],
        "risk_matrix": {},
        "overall_risk_score": 0,
        "deployment_recommendation": "CONDITIONAL",
        "deployment_justification": "",
        "deployment_recommendation_color": "#ff9800",
        "deployment_recommendation_bg": "#fff8e1",
        "quick_wins": [],
        "effort_impact_matrix": {},
        "attack_scenarios": _extract_attack_scenarios(findings),
        "code_remediations": _extract_remediations(findings),
        "category_summary": _extract_category_summary(findings),
        "exploitability_rating": "Medium",
        "business_impact": "Medium",
        "availability_rating": "Low",
        "availability_note": "No significant availability risks identified",
        "confidence_level": _extract_confidence_level(findings),
        "value_at_risk": None,
        "out_of_scope": [],
        "engagement_type": "Security Audit",
        "target_network": network,
        "classification": classification,
        "report_version": "1.0",
    }

    # =========================================================================
    # Generate Key Takeaways (§1.1)
    # =========================================================================
    high_critical_count = critical_count + high_count
    # Find top vulnerability type from findings
    from collections import Counter

    vuln_types: Counter[str] = Counter()
    for f in findings:
        vtype = f.get("canonical_category") or f.get("category") or f.get("type") or "general"
        vuln_types[vtype] += 1
    top_vuln_type = vuln_types.most_common(1)[0][0] if vuln_types else "general"

    if critical_count > 0:
        deploy_note = "Deployment must be halted until critical issues are resolved."
    elif high_count > 0:
        deploy_note = "Immediate remediation required before deployment."
    elif medium_count > 0:
        deploy_note = "Address medium-severity issues before production deployment."
    elif low_count > 0:
        deploy_note = "Minor improvements recommended; deployment acceptable."
    else:
        deploy_note = "No significant issues identified; contract is suitable for deployment."

    if high_critical_count > 0:
        key_takeaways = (
            f"{high_critical_count} high-severity vulnerabilit{'ies' if high_critical_count != 1 else 'y'} "
            f"identified, primarily {top_vuln_type.replace('-', ' ').replace('_', ' ')} issues. "
            f"{deploy_note}"
        )
    elif medium_count > 0:
        key_takeaways = (
            f"{medium_count} medium-severity finding{'s' if medium_count != 1 else ''} detected, "
            f"mainly related to {top_vuln_type.replace('-', ' ').replace('_', ' ')}. {deploy_note}"
        )
    elif len(findings) > 0:
        key_takeaways = (
            f"{len(findings)} low-severity or informational finding{'s' if len(findings) != 1 else ''} "
            f"identified. {deploy_note}"
        )
    else:
        key_takeaways = "No vulnerabilities identified during the audit. " + deploy_note

    variables["key_takeaways"] = key_takeaways

    # Coverage and provenance (Product Excellence Plan B.2/B.3): what did not run,
    # what ran in fallback mode, and the exact environment, straight from the
    # result JSON so the report can be cited and its gaps are visible.
    variables.update(_coverage_and_provenance_variables(results, results_file))
    # Also set llm_executive_summary if not already set by LLM
    if not variables.get("llm_executive_summary"):
        variables["llm_executive_summary"] = key_takeaways

    # =========================================================================
    # Generate Files Analyzed / Files In Scope
    # =========================================================================
    files_analyzed: list[dict[str, Any]] = []
    files_in_scope: list[dict[str, Any]] = []
    total_lines = 0
    # An in-scope file whose source cannot be located at report time renders an
    # em-dash (—), never ``0`` — a 0 LOC count would be a false claim. This flag
    # records whether ANY in-scope file could not be measured, so the "Total" is
    # also dashed (a partial sum labelled Total would itself be false).
    scope_source_unavailable = False

    # Check if batch audit (has "contracts" array)
    if "contracts" in results:
        for idx, contract_data in enumerate(results.get("contracts", []), 1):
            contract_path = contract_data.get("contract", "Unknown")
            contract_name_short = (
                Path(contract_path).name if contract_path != "Unknown" else f"Contract {idx}"
            )
            contract_findings = contract_data.get("total_findings", 0)

            # Count lines via the shared source resolver (same resolution used by
            # the §5 snippet embedding), so a relative or stale-absolute path is
            # still found next to the results JSON.
            lines: int | str = "—"
            resolved = _resolve_source_path(
                contract_path if contract_path and contract_path != "Unknown" else "",
                base_dir=contract_path if contract_path != "Unknown" else "",
                extra_dirs=[results_file],
            )
            if resolved is not None:
                try:
                    lines = len(resolved.read_text(encoding="utf-8").splitlines())
                    total_lines += lines
                except Exception:
                    lines = "—"
                    scope_source_unavailable = True
            else:
                scope_source_unavailable = True

            files_analyzed.append(
                {
                    "path": contract_name_short,
                    "full_path": contract_path,
                    "lines": lines,
                    "findings": contract_findings,
                }
            )
            files_in_scope.append(
                {"path": contract_name_short, "lines": lines, "description": "Smart Contract"}
            )
    else:
        # Single contract - try multiple sources for contract path
        contract_path = results.get(
            "contract", results.get("contract_path", results.get("path", "Unknown"))
        )

        # If not found at root level, try to get from first result
        if contract_path == "Unknown" and results.get("results"):
            for r in results.get("results", []):
                if r.get("contract"):
                    contract_path = r.get("contract")
                    break

        contract_name_short = (
            Path(contract_path).name if contract_path and contract_path != "Unknown" else "Contract"
        )

        lines = "—"
        functions_count = 0
        resolved_path = _resolve_source_path(
            contract_path if contract_path and contract_path != "Unknown" else "",
            base_dir=contract_path if contract_path and contract_path != "Unknown" else "",
            extra_dirs=[results_file],
        )
        if resolved_path is not None:
            try:
                content = resolved_path.read_text(encoding="utf-8")
                lines = len(content.splitlines())
                total_lines += lines
                functions_count = len(re.findall(r"\bfunction\s+\w+\s*\(", content))
            except Exception:
                lines = "—"
                scope_source_unavailable = True
        else:
            scope_source_unavailable = True

        files_analyzed.append(
            {
                "path": contract_name_short,
                "full_path": contract_path,
                "lines": lines,
                "functions": functions_count,
                "findings": len(findings),
            }
        )
        files_in_scope.append(
            {
                "path": contract_name_short,
                "lines": lines,
                "functions": functions_count,
                "description": "Smart Contract",
            }
        )

    variables["files_analyzed"] = files_analyzed
    variables["files_in_scope"] = files_in_scope
    variables["files_count"] = len(files_analyzed)
    variables["scope_source_unavailable"] = scope_source_unavailable
    # Only report a numeric total when every in-scope file was measured; an
    # em-dash otherwise (never a partial sum or ``N/A``/``0``).
    variables["lines_of_code"] = (
        total_lines if (total_lines > 0 and not scope_source_unavailable) else "—"
    )

    # =========================================================================
    # Enhanced Tool Execution Summary
    # =========================================================================
    # Get tool results - handle multiple audit formats
    tool_results = results.get("results", [])
    if not tool_results and "contracts" in results:
        # Batch audit format: aggregate results from all contracts
        for contract_data in results.get("contracts", []):
            tool_results.extend(contract_data.get("results", []))

    # Smart audit format: build tool_results from tools_run/success/failed
    if not tool_results and "tools_run" in results:
        tools_run = results.get("tools_run", [])
        tools_success = set(results.get("tools_success", []))
        tools_failed = set(results.get("tools_failed", []))
        raw_findings = _finding_list(results.get("raw_findings"))
        ml_findings = _finding_list(results.get("ml_filtered")) or _finding_list(
            results.get("ml_enhanced")
        )
        all_findings = ml_findings if ml_findings else raw_findings

        # Group findings by tool
        findings_by_tool: Dict[str, list] = {}
        for f in all_findings:
            tool = f.get("tool", "unknown")
            if tool not in findings_by_tool:
                findings_by_tool[tool] = []
            findings_by_tool[tool].append(f)

        # Build tool_results from tools_run
        for tool in tools_run:
            tool_findings = findings_by_tool.get(tool, [])
            if tool in tools_success:
                status = "success"
            elif tool in tools_failed:
                status = "failed"
            else:
                status = "unknown"
            tool_results.append(
                {
                    "tool": tool,
                    "status": status,
                    "findings": tool_findings,
                    "duration": "N/A",
                }
            )

    tools_execution_summary = []
    layer_summary: Dict[str, Any] = {}

    # Layer name mapping
    layer_names = {
        "static_analysis": "Layer 1: Static Analysis",
        "dynamic_testing": "Layer 2: Dynamic Testing",
        "symbolic_execution": "Layer 3: Symbolic Execution",
        "formal_verification": "Layer 4: Formal Verification",
        "property_testing": "Layer 5: Property Testing",
        "ai_analysis": "Layer 6: AI/LLM Analysis",
        "ml_detection": "Layer 7: ML Detection",
        "defi": "Layer 8: DeFi Security",
        "specialized": "Layer 9: Specialized Analysis",
    }

    # Tool to layer mapping (when layer not specified by adapter)
    TOOL_LAYER_MAP = {
        # Layer 1: Static Analysis
        "slither": "static_analysis",
        "aderyn": "static_analysis",
        "solhint": "static_analysis",
        "semgrep": "static_analysis",
        "solc": "static_analysis",
        "wake": "static_analysis",
        # Layer 2: Dynamic Testing
        "echidna": "dynamic_testing",
        "foundry": "dynamic_testing",
        "hardhat": "dynamic_testing",
        "medusa": "dynamic_testing",
        "dogefuzz": "dynamic_testing",
        "vertigo": "dynamic_testing",
        # Revert-invariant counterexamples are reproduced by Foundry execution, so
        # they belong to the dynamic-testing layer (not formal verification).
        "revert_invariant_executor": "dynamic_testing",
        "revert_invariant_reasoning": "dynamic_testing",
        # Layer 3: Symbolic Execution
        "mythril": "symbolic_execution",
        "manticore": "symbolic_execution",
        "halmos": "symbolic_execution",
        "hevm": "symbolic_execution",
        "oyente": "symbolic_execution",
        # Layer 4: Formal Verification
        "certora": "formal_verification",
        "scribble": "formal_verification",
        "pyrometer": "formal_verification",
        "smtchecker": "formal_verification",
        "propertygpt": "formal_verification",
        # Layer 5: AI Analysis
        "smartllm": "ai_analysis",
        "gptscan": "ai_analysis",
        "llmsmartaudit": "ai_analysis",
        "4naly3er": "ai_analysis",
        "gpt-4": "ai_analysis",
        # Layer 6: ML Detection
        "dagnn": "ml_detection",
        "smartbugs_ml": "ml_detection",
        "smartbugs_detector": "ml_detection",
        "smartguard": "ml_detection",
        "ml-detector": "ml_detection",
        # Layer 7: DeFi Security
        "defi": "defi",
        "defi-scanner": "defi",
        "mev_detector": "defi",
        # Layer 8: Specialized Analysis
        "threat_model": "specialized",
        "gas_analyzer": "specialized",
        "contract_clone_detector": "specialized",
        "advanced_detector": "specialized",
        "token-analyzer": "specialized",
    }

    for tool_result in tool_results:
        tool_name = tool_result.get("tool", "unknown")
        tool_status = tool_result.get("status", "unknown")
        tool_duration = tool_result.get("duration", "N/A")
        tool_findings = tool_result.get("findings", [])
        tool_layer = tool_result.get("layer") or TOOL_LAYER_MAP.get(tool_name.lower(), "unknown")
        tool_error = tool_result.get("error", "")

        # Map status to human-readable
        status_map = {
            "success": "Success",
            "failed": "Failed",
            "skipped": "Skipped",
            "timeout": "Timeout",
            "error": "Error",
            "not_available": "Not Available",
            "not_run": "Not Run",
        }
        display_status = status_map.get(
            tool_status, tool_status.capitalize() if isinstance(tool_status, str) else "Unknown"
        )

        tools_execution_summary.append(
            {
                "name": tool_name,
                "status": display_status,
                "status_icon": (
                    "✅"
                    if tool_status == "success"
                    else ("⚠️" if tool_status in ("failed", "error", "timeout") else "⏭️")
                ),
                "duration": (
                    f"{tool_duration}s"
                    if isinstance(tool_duration, (int, float))
                    else str(tool_duration)
                ),
                "findings_count": len(tool_findings),
                "layer": layer_names.get(tool_layer, tool_layer),
                "error": tool_error[:100] if tool_error else "",
            }
        )

        # Aggregate by layer
        layer_key = tool_layer if tool_layer else "unknown"
        if layer_key not in layer_summary:
            layer_summary[layer_key] = {
                "name": layer_names.get(layer_key, layer_key),
                "tools_executed": [],
                "tools_success": 0,
                "tools_failed": 0,
                "findings_count": 0,
            }
        layer_summary[layer_key]["tools_executed"].append(tool_name)
        layer_summary[layer_key]["findings_count"] += len(tool_findings)
        if tool_status == "success":
            layer_summary[layer_key]["tools_success"] += 1
        elif tool_status in ("failed", "error", "timeout"):
            layer_summary[layer_key]["tools_failed"] += 1

    # Enrich layer_summary with tools/findings from confirming_tools metadata.
    # This handles both the empty case (no tool_results) and the case where
    # tool_results has per-tool metadata but findings are in a consolidated
    # miesc-intelligence result.
    seen_tools_in_findings: set = set()
    for f in findings:
        f_tools = f.get("confirming_tools", [])
        if not f_tools:
            t = f.get("tool", "")
            if t and t != "miesc-intelligence":
                f_tools = [t]
        for tool_name in f_tools:
            tool_name_lower = tool_name.lower().strip()
            if tool_name_lower and tool_name_lower not in seen_tools_in_findings:
                seen_tools_in_findings.add(tool_name_lower)
                tool_layer = TOOL_LAYER_MAP.get(tool_name_lower, "unknown")
                layer_key = tool_layer if tool_layer else "unknown"
                if layer_key not in layer_summary:
                    layer_summary[layer_key] = {
                        "name": layer_names.get(layer_key, layer_key),
                        "tools_executed": [],
                        "tools_success": 0,
                        "tools_failed": 0,
                        "findings_count": 0,
                    }
                if tool_name_lower not in [
                    t.lower() for t in layer_summary[layer_key]["tools_executed"]
                ]:
                    layer_summary[layer_key]["tools_executed"].append(tool_name)
                    layer_summary[layer_key]["tools_success"] += 1

    # Attribute findings to layers via their confirming tools
    for f in findings:
        f_tools = f.get("confirming_tools", [])
        if not f_tools:
            t = f.get("tool", "")
            if t and t != "miesc-intelligence":
                f_tools = [t]
        if f_tools:
            tool_layer = TOOL_LAYER_MAP.get(f_tools[0].lower().strip(), "unknown")
            if tool_layer in layer_summary:
                layer_summary[tool_layer]["findings_count"] += 1

    # Convert layer_summary to list sorted by layer order
    layer_order = [
        "static_analysis",
        "dynamic_testing",
        "symbolic_execution",
        "formal_verification",
        "property_testing",
        "ai_analysis",
        "ml_detection",
        "defi",
        "specialized",
    ]
    layer_summary_list = []
    for layer_key in layer_order:
        if layer_key in layer_summary:
            ls = layer_summary[layer_key]
            layer_summary_list.append(
                {
                    "name": ls["name"],
                    "tools": ", ".join(ls["tools_executed"]) if ls["tools_executed"] else "None",
                    "success_count": ls["tools_success"],
                    "failed_count": ls["tools_failed"],
                    "findings_count": ls["findings_count"],
                    "coverage_status": _coverage_label(ls["tools_success"], ls["tools_failed"]),
                }
            )

    # Expand "miesc-intelligence" entries in tools_execution_summary
    # to show the actual underlying tools from findings' confirming_tools
    actual_tools_from_findings: set = set()
    for f in findings:
        for t in f.get("confirming_tools", []):
            if t and t.lower() != "miesc-intelligence":
                actual_tools_from_findings.add(t.lower().strip())

    if actual_tools_from_findings:
        expanded_tools_summary = []
        for entry in tools_execution_summary:
            if entry["name"].lower() == "miesc-intelligence":
                # Replace with actual tools
                for actual_tool in sorted(actual_tools_from_findings):
                    tool_layer = TOOL_LAYER_MAP.get(actual_tool, "unknown")
                    expanded_tools_summary.append(
                        {
                            "name": actual_tool,
                            "status": entry["status"],
                            "status_icon": entry["status_icon"],
                            "duration": entry["duration"],
                            "findings_count": sum(
                                1
                                for f in findings
                                if actual_tool
                                in [ct.lower().strip() for ct in f.get("confirming_tools", [])]
                            ),
                            "layer": layer_names.get(tool_layer, tool_layer),
                            "error": "",
                        }
                    )
            else:
                expanded_tools_summary.append(entry)
        tools_execution_summary = expanded_tools_summary

    variables["tools_execution_summary"] = tools_execution_summary
    variables["layer_summary"] = layer_summary_list
    variables["total_tools_executed"] = len(tools_execution_summary)

    # §2.2 Out of Scope — derived from what this run did not exercise (layers with
    # no successful tool, and tools present but not run cleanly), never generic
    # boilerplate. Uses the same ``layer_summary`` that feeds §4.3 so the two
    # sections agree on what ran.
    variables["out_of_scope"] = _derive_out_of_scope(
        layer_summary,
        tools_execution_summary,
        variables.get("coverage_tools_skipped", []),
    )

    # Populate layer coverage status for methodology section (§2.3)
    layer_coverage_map = {
        "static_analysis": "layer1_coverage",
        "dynamic_testing": "layer2_coverage",
        "symbolic_execution": "layer3_coverage",
        "formal_verification": "layer4_coverage",
        "property_testing": "layer5_coverage",
        "ai_analysis": "layer6_coverage",
        "ml_detection": "layer7_coverage",
        "defi": "layer8_coverage",
        "specialized": "layer9_coverage",
    }
    for lk, var_name in layer_coverage_map.items():
        if lk in layer_summary:
            ls = layer_summary[lk]
            variables[var_name] = _coverage_label(ls["tools_success"], ls["tools_failed"])
        else:
            variables[var_name] = "-- Not Run"

    # Populate tool_outputs for Appendix A (detailed tool execution)
    tool_outputs = []
    for tool_result in tool_results:
        tool_name = tool_result.get("tool", "unknown")
        tool_status = tool_result.get("status", "unknown")
        tool_duration = tool_result.get("execution_time", "N/A")
        tool_findings = tool_result.get("findings", [])
        tool_error = tool_result.get("error", "")

        # Build output summary
        output_lines = []
        if tool_status == "success":
            output_lines.append("Analysis completed successfully.")
            output_lines.append(f"Findings detected: {len(tool_findings)}")
            if tool_findings:
                output_lines.append("")
                output_lines.append("Findings summary:")
                for i, f in enumerate(tool_findings[:10], 1):
                    sev = f.get("severity", "unknown").upper()
                    ftype = f.get("type", f.get("title", "unknown"))
                    loc = f.get("location", {})
                    line = loc.get("line", "?")
                    output_lines.append(f"  {i}. [{sev}] {ftype} (line {line})")
                if len(tool_findings) > 10:
                    output_lines.append(f"  ... and {len(tool_findings) - 10} more")
        elif tool_error:
            output_lines.append(f"Error: {tool_error}")
        else:
            output_lines.append(f"Status: {tool_status}")

        tool_outputs.append(
            {
                "name": tool_name,
                "duration": (
                    f"{tool_duration}s"
                    if isinstance(tool_duration, (int, float))
                    else str(tool_duration)
                ),
                "exit_code": 0 if tool_status == "success" else 1,
                "findings_count": len(tool_findings),
                "output": "\n".join(output_lines),
            }
        )

    variables["tool_outputs"] = tool_outputs

    # Interactive wizard mode
    if interactive and RICH_AVAILABLE:
        variables = _interactive_wizard(variables, console)
    variables["tools_success_count"] = sum(
        1 for t in tools_execution_summary if t["status"] == "Success"
    )
    variables["tools_failed_count"] = sum(
        1 for t in tools_execution_summary if t["status"] in ("Failed", "Error", "Timeout")
    )

    # =========================================================================
    # LLM Interpretation (if enabled)
    # =========================================================================
    if llm_interpret:
        info("LLM interpretation enabled - generating AI-powered insights...")
        try:
            from miesc.reports.llm_interpreter import LLMReportInterpreter

            # Get contract code if available
            contract_path = results.get("contract_path") or results.get("contract")
            contract_code = ""
            if contract_path:
                try:
                    contract_file = Path(contract_path)
                    if contract_file.exists():
                        contract_code = contract_file.read_text(encoding="utf-8")[
                            :10000
                        ]  # Limit to 10k chars
                except Exception:
                    pass

            interpreter = LLMReportInterpreter()

            if interpreter.is_available():
                variables["llm_enabled"] = True
                variables["llm_model"] = interpreter.config.model

                # Generate executive interpretation
                info("Generating executive summary interpretation...")
                exec_summary = interpreter.generate_executive_interpretation(
                    findings=findings,
                    summary=summary,
                    contract_name=results.get("contract", "Unknown"),
                )
                variables["llm_executive_summary"] = exec_summary

                # Generate risk narrative
                info("Generating risk narrative...")
                risk_narrative = interpreter.generate_risk_narrative(
                    summary=summary, findings=findings
                )
                variables["llm_risk_narrative"] = risk_narrative

                # Interpret critical findings
                critical_high = [
                    f for f in findings if f.get("severity", "").lower() in ("critical", "high")
                ]
                if critical_high:
                    info(f"Interpreting {len(critical_high[:5])} critical/high findings...")
                    interpreted = interpreter.interpret_critical_findings(
                        critical_findings=critical_high[:5], contract_code=contract_code  # Top 5
                    )
                    variables["llm_critical_interpretations"] = interpreted

                # Generate remediation priority
                if findings:
                    info("Generating remediation priority recommendations...")
                    priority = interpreter.suggest_remediation_priority(
                        findings=findings[:10]  # Top 10
                    )
                    variables["llm_remediation_priority"] = priority

                success("LLM interpretation complete!")
            else:
                warning("Ollama not available - skipping LLM interpretation")
                warning("Start Ollama with: ollama serve && ollama pull deepseek-coder:6.7b")

        except ImportError as e:
            warning(f"LLM interpreter not available: {e}")
        except Exception as e:
            warning(f"LLM interpretation failed: {e}")

    # =========================================================================
    # Profesional Template Processing
    # =========================================================================
    if template in ("profesional", "profesional-es", "premium"):
        info("Generating premium report data (CVSS scores, risk matrix, etc.)...")
        try:
            from miesc.reports.risk_calculator import calculate_premium_risk_data

            # Enrich findings with category field for CVSS differentiation
            # The risk calculator uses finding["category"] to select CVSS vectors.
            # Many adapters store type info in "type", "check", or "canonical_category"
            # but not always in "category".
            for f in findings:
                if not f.get("category"):
                    f["category"] = (
                        f.get("canonical_category") or f.get("type") or f.get("check") or "unknown"
                    )

            # Calculate risk data
            risk_data = calculate_premium_risk_data(findings)

            # cvss_scores is parallel to findings (same order). Re-label each row
            # with the canonical F-xxx id so §3.2, §4.1, §5 and Appendix D all
            # refer to the same finding identifiers instead of raw tool ids.
            for cvss_idx, cvss_row in enumerate(risk_data.get("cvss_scores", []), 1):
                cvss_row["finding_id"] = f"F-{cvss_idx:03d}"

            # Post-process risk score: cap by severity band
            # Only reach 100 if there are CRITICAL findings
            raw_score = risk_data.get("overall_risk_score", 0)
            has_critical = critical_count > 0
            has_high = high_count > 0
            has_medium = medium_count > 0
            has_low = low_count > 0
            has_info_only = (
                info_count > 0
                and not has_low
                and not has_medium
                and not has_high
                and not has_critical
            )

            if not findings:
                capped_score = 0
            elif has_critical:
                capped_score = max(85, min(100, raw_score))
            elif has_high:
                capped_score = max(60, min(85, raw_score))
            elif has_medium:
                capped_score = max(40, min(60, raw_score))
            elif has_low:
                capped_score = max(20, min(40, raw_score))
            elif has_info_only:
                capped_score = max(10, min(20, raw_score))
            else:
                capped_score = min(20, raw_score)

            risk_data["overall_risk_score"] = capped_score

            # Update variables with risk data
            variables.update(
                {
                    "cvss_scores": risk_data.get("cvss_scores", []),
                    "risk_matrix": risk_data.get("risk_matrix", {}),
                    "overall_risk_score": risk_data.get("overall_risk_score", 0),
                    "deployment_recommendation": risk_data.get(
                        "deployment_recommendation", "CONDITIONAL"
                    ),
                    "deployment_justification": risk_data.get("deployment_justification", ""),
                    "deployment_recommendation_color": risk_data.get(
                        "deployment_recommendation_color", "#ff9800"
                    ),
                    "deployment_recommendation_bg": risk_data.get(
                        "deployment_recommendation_bg", "#fff8e1"
                    ),
                    "quick_wins": risk_data.get("quick_wins", []),
                    "effort_impact_matrix": risk_data.get("effort_impact_matrix", {}),
                    "critical_percent": risk_data.get("critical_percent", 0),
                    "high_percent": risk_data.get("high_percent", 0),
                    "medium_percent": risk_data.get("medium_percent", 0),
                    "low_percent": risk_data.get("low_percent", 0),
                    "info_percent": risk_data.get("info_percent", 0),
                }
            )

            # §1.4 Impact Assessment — derive the Availability row from the
            # actual scored CVSS vectors (A:H) instead of hard-coding it off
            # severity counts, which previously produced a self-contradiction
            # ("Medium - No significant availability risks"). Rating and note now
            # always agree.
            scored_vectors = [
                str(row.get("vector", ""))
                for row in risk_data.get("cvss_scores", [])
                if not row.get("uncategorized")
            ]
            has_availability_impact = any("A:H" in v for v in scored_vectors)
            if has_availability_impact:
                variables["availability_rating"] = "Medium"
                variables["availability_note"] = (
                    "Denial-of-service or fund-locking impact is possible"
                )
            else:
                variables["availability_rating"] = "Low"
                variables["availability_note"] = "No significant availability risks identified"

            # Calculate category summary
            categories: Dict[str, Any] = {}
            for f in findings:
                cat = f.get("category") or f.get("type", "General")
                if cat not in categories:
                    categories[cat] = {"count": 0, "severities": []}
                categories[cat]["count"] += 1
                categories[cat]["severities"].append(f.get("severity", "unknown").lower())

            category_summary = []
            for cat, data in sorted(categories.items(), key=lambda x: -x[1]["count"]):
                sev_counts: Dict[str, int] = {}
                for s in data["severities"]:
                    sev_counts[s] = sev_counts.get(s, 0) + 1
                breakdown = ", ".join([f"{v} {k}" for k, v in sorted(sev_counts.items())])
                category_summary.append(
                    {
                        "name": cat,
                        "count": data["count"],
                        "breakdown": breakdown,
                    }
                )
            variables["category_summary"] = category_summary

            # =================================================================
            # Generate SWC Registry Compliance
            # =================================================================
            SWC_MAPPING = {
                "reentrancy": ("SWC-107", "Reentrancy"),
                "reentrant": ("SWC-107", "Reentrancy"),
                "integer-overflow": ("SWC-101", "Integer Overflow and Underflow"),
                "overflow": ("SWC-101", "Integer Overflow and Underflow"),
                "underflow": ("SWC-101", "Integer Overflow and Underflow"),
                "unchecked-call": ("SWC-104", "Unchecked Call Return Value"),
                "unchecked-return": ("SWC-104", "Unchecked Call Return Value"),
                "tx-origin": ("SWC-115", "Authorization through tx.origin"),
                "tx.origin": ("SWC-115", "Authorization through tx.origin"),
                "access-control": ("SWC-105", "Unprotected Ether Withdrawal"),
                "delegatecall": ("SWC-112", "Delegatecall to Untrusted Callee"),
                "timestamp": ("SWC-116", "Block values as a proxy for time"),
                "block-timestamp": ("SWC-116", "Block values as a proxy for time"),
                "denial-of-service": ("SWC-113", "DoS with Failed Call"),
                "dos": ("SWC-113", "DoS with Failed Call"),
                "assembly": ("SWC-127", "Arbitrary Jump with Function Type Variable"),
                "uninitialized": ("SWC-109", "Uninitialized Storage Pointer"),
                "floating-pragma": ("SWC-103", "Floating Pragma"),
                "pragma": ("SWC-103", "Floating Pragma"),
                "outdated-compiler": ("SWC-102", "Outdated Compiler Version"),
                "solc-version": ("SWC-102", "Outdated Compiler Version"),
                "shadowing": ("SWC-119", "Shadowing State Variables"),
                "visibility": ("SWC-100", "Function Default Visibility"),
            }

            # Known SWC id -> title (built from the keyword map, plus a baseline
            # of common registry titles) so a finding's own swc_id can be
            # labelled even if its type does not match a keyword.
            swc_titles = {
                "SWC-106": "Unprotected SELFDESTRUCT Instruction",
                "SWC-112": "Delegatecall to Untrusted Callee",
                "SWC-116": "Block values as a proxy for time",
                "SWC-120": "Weak Sources of Randomness from Chain Attributes",
            }
            swc_titles.update({sid: title for _, (sid, title) in SWC_MAPPING.items()})
            swc_re = re.compile(r"^SWC-\d+$")

            swc_found: Dict[str, Any] = {}
            # Enumerate with the SAME 1-based index used to build F-xxx finding
            # IDs below, so Appendix D cites the real finding IDs instead of a
            # per-row "F1".
            for idx, f in enumerate(findings, 1):
                f_type = (
                    (f.get("type") or f.get("check") or f.get("category") or "")
                    .lower()
                    .replace("_", "-")
                    .replace(" ", "-")
                )
                f_title = (f.get("title") or f.get("name") or "").lower()

                # Prefer the finding's own SWC id; else match by type/title.
                own_swc = str(f.get("swc_id") or "").strip().upper()
                matched_id = None
                matched_title = None
                if swc_re.match(own_swc):
                    matched_id = own_swc
                    matched_title = swc_titles.get(own_swc, "See SWC registry")
                else:
                    for key, (swc_id, swc_title) in SWC_MAPPING.items():
                        if key in f_type or key in f_title:
                            matched_id = swc_id
                            matched_title = swc_title
                            break

                if matched_id:
                    if matched_id not in swc_found:
                        swc_found[matched_id] = {
                            "id": matched_id,
                            "title": matched_title,
                            "count": 0,
                            "status": "Found",
                            "status_icon": "⚠️",
                            "finding_ids": [],
                        }
                    swc_found[matched_id]["count"] += 1
                    swc_found[matched_id]["finding_ids"].append(f"F-{idx:03d}")

            # Add common SWC entries that were checked but not found
            common_swc = [
                ("SWC-107", "Reentrancy"),
                ("SWC-101", "Integer Overflow and Underflow"),
                ("SWC-104", "Unchecked Call Return Value"),
                ("SWC-115", "Authorization through tx.origin"),
                ("SWC-103", "Floating Pragma"),
                ("SWC-102", "Outdated Compiler Version"),
            ]
            for swc_id, swc_title in common_swc:
                if swc_id not in swc_found:
                    swc_found[swc_id] = {
                        "id": swc_id,
                        "title": swc_title,
                        "count": 0,
                        "status": "Not Found",
                        "status_icon": "✅",
                        "finding_ids": "--",
                    }

            # Convert finding_ids list to string
            for swc in swc_found.values():
                if isinstance(swc["finding_ids"], list):
                    swc["finding_ids"] = (
                        ", ".join(swc["finding_ids"]) if swc["finding_ids"] else "--"
                    )

            variables["swc_mappings"] = sorted(swc_found.values(), key=lambda x: x["id"])

            # =================================================================
            # Generate OWASP Smart Contract Top 10 Compliance
            # =================================================================
            OWASP_MAPPING = {
                "reentrancy": (1, "SC01", "Reentrancy Attacks"),
                "access-control": (2, "SC02", "Access Control Vulnerabilities"),
                "arithmetic": (3, "SC03", "Arithmetic Issues"),
                "overflow": (3, "SC03", "Arithmetic Issues"),
                "unchecked": (4, "SC04", "Unchecked Return Values"),
                "dos": (5, "SC05", "Denial of Service"),
                "denial-of-service": (5, "SC05", "Denial of Service"),
                "randomness": (6, "SC06", "Bad Randomness"),
                "front-running": (7, "SC07", "Front-Running"),
                "timestamp": (8, "SC08", "Time Manipulation"),
                "short-address": (9, "SC09", "Short Address Attack"),
                "unknown-unknowns": (10, "SC10", "Unknown Unknowns"),
            }

            owasp_found: Dict[str, Any] = {}
            for f in findings:
                f_type = (
                    (f.get("type") or f.get("check") or f.get("category") or "")
                    .lower()
                    .replace("_", "-")
                )
                f_title = (f.get("title") or f.get("name") or "").lower()

                for key, (rank, owasp_id, owasp_category) in OWASP_MAPPING.items():
                    if key in f_type or key in f_title:
                        if owasp_id not in owasp_found:
                            owasp_found[owasp_id] = {
                                "rank": rank,
                                "id": owasp_id,
                                "category": owasp_category,
                                "count": 0,
                                "status": "Found",
                                "status_icon": "⚠️",
                            }
                        owasp_found[owasp_id]["count"] += 1
                        break

            # Add top OWASP entries that were checked
            top_owasp = [
                (1, "SC01", "Reentrancy Attacks"),
                (2, "SC02", "Access Control Vulnerabilities"),
                (3, "SC03", "Arithmetic Issues"),
                (4, "SC04", "Unchecked Return Values"),
                (5, "SC05", "Denial of Service"),
            ]
            for rank, owasp_id, owasp_category in top_owasp:
                if owasp_id not in owasp_found:
                    owasp_found[owasp_id] = {
                        "rank": rank,
                        "id": owasp_id,
                        "category": owasp_category,
                        "count": 0,
                        "status": "Not Found",
                        "status_icon": "✅",
                    }

            variables["owasp_mappings"] = sorted(owasp_found.values(), key=lambda x: x["rank"])

            # Add layer coverage bars
            for layer in variables.get("layer_summary", []):
                success_count = layer.get("success_count", 0)
                failed_count = layer.get("failed_count", 0)
                total = success_count + failed_count
                if total > 0:
                    percentage = int(success_count / total * 100)
                    bar = "█" * (percentage // 10) + "░" * (10 - percentage // 10)
                    layer["coverage_bar"] = f"{bar} {percentage}%"
                else:
                    layer["coverage_bar"] = "░░░░░░░░░░ N/A"

            # If LLM is enabled and premium, use premium insights
            if llm_interpret and variables.get("llm_enabled"):
                try:
                    from miesc.reports.llm_interpreter import generate_premium_report_insights

                    info(
                        "Generating premium LLM insights (attack scenarios, deployment recommendation)..."
                    )

                    # Get contract code if available
                    contract_path = results.get("contract_path") or results.get("contract")
                    contract_code = ""
                    if contract_path:
                        try:
                            contract_file = Path(contract_path)
                            if contract_file.exists():
                                contract_code = contract_file.read_text(encoding="utf-8")[:10000]
                        except Exception:
                            pass

                    premium_insights = generate_premium_report_insights(
                        findings=findings,
                        summary=summary,
                        contract_name=results.get("contract", "Unknown"),
                        contract_code=contract_code,
                    )

                    if premium_insights.get("available"):
                        # LLM deployment recommendation - only allow stricter recommendations
                        # Severity order: NO-GO > CONDITIONAL > GO
                        if premium_insights.get("deployment_recommendation"):
                            llm_rec = premium_insights["deployment_recommendation"]
                            calc_rec = variables.get("deployment_recommendation", "GO")
                            severity_order = {"NO-GO": 3, "CONDITIONAL": 2, "GO": 1}

                            # Only use LLM recommendation if it's stricter (or equal)
                            llm_severity = severity_order.get(llm_rec, 1)
                            calc_severity = severity_order.get(calc_rec, 1)

                            if llm_severity >= calc_severity:
                                variables["deployment_recommendation"] = llm_rec
                                variables["deployment_justification"] = premium_insights.get(
                                    "deployment_justification", ""
                                )
                            else:
                                # Keep calculated recommendation, but add LLM justification as note
                                existing_just = variables.get("deployment_justification", "")
                                if existing_just:
                                    variables["deployment_justification"] = existing_just

                        # Add attack scenarios
                        if premium_insights.get("attack_scenarios"):
                            variables["attack_scenarios"] = premium_insights["attack_scenarios"]

                        # Add code remediations
                        if premium_insights.get("code_remediations"):
                            variables["code_remediations"] = premium_insights["code_remediations"]

                        # Update remediation priority with effort
                        if premium_insights.get("remediation_priority"):
                            variables["llm_remediation_priority"] = premium_insights[
                                "remediation_priority"
                            ]

                        success("Profesional LLM insights generated!")

                except Exception as e:
                    warning(f"Profesional LLM insights failed: {e}")

            success("Profesional report data generated!")

        except ImportError as e:
            warning(f"Risk calculator not available: {e}")
        except Exception as e:
            warning(f"Profesional report processing failed: {e}")

    # =========================================================================
    # Proof of Concept Generation (for Critical/High findings)
    # =========================================================================
    if template in ("profesional", "profesional-es", "premium"):
        try:
            from miesc.poc.poc_generator import PoCGenerator

            poc_generator = PoCGenerator()
            contract_name_for_poc = (
                results.get("contract")
                or results.get("contract_path")
                or results.get("path")
                or "Unknown"
            )
            # For batch format, strip trailing slash from directory path
            if contract_name_for_poc.endswith("/"):
                contract_name_for_poc = "Unknown"

            critical_high_for_poc = [
                f
                for f in findings
                if f.get("severity", "").lower() in ("critical", "high") and f.get("type")
            ]

            if critical_high_for_poc:
                info(
                    f"Generating PoC exploits for {len(critical_high_for_poc)} critical/high findings..."
                )
                for finding in critical_high_for_poc:
                    try:
                        # Use per-finding source_contract (batch) or global contract name
                        target = finding.get("source_contract") or contract_name_for_poc
                        # Fix #11: If target is still "Unknown", try to extract
                        # the contract name from the finding's location
                        if target == "Unknown":
                            loc = finding.get("location", {})
                            if isinstance(loc, dict) and loc.get("file"):
                                target = loc["file"]
                            elif isinstance(loc, str) and ":" in loc:
                                target = loc.split(":")[0]
                        poc = poc_generator.generate(finding, target_contract=target)
                        if poc is None:
                            # No PoC template for this vulnerability type: omit it
                            # rather than ship a mislabelled exploit.
                            logger.debug(
                                "No PoC template available for type %s; omitting",
                                finding.get("type"),
                            )
                            continue
                        finding["poc"] = poc.solidity_code
                        finding["poc_available"] = True
                        finding["poc_name"] = poc.name
                        finding["poc_prerequisites"] = poc.prerequisites
                        finding["poc_expected_outcome"] = poc.expected_outcome
                    except Exception as e:
                        logger.debug(f"PoC generation failed for {finding.get('type')}: {e}")

                poc_count = sum(1 for f in critical_high_for_poc if f.get("poc_available"))
                if poc_count:
                    success(f"Generated {poc_count} PoC exploit templates")
        except ImportError:
            logger.debug("PoCGenerator not available")
        except Exception as e:
            warning(f"PoC generation failed: {e}")

    # Prepare findings for template
    formatted_findings = []
    for i, finding in enumerate(findings, 1):
        # Handle location (can be string or dict)
        location = finding.get("location", {})
        if isinstance(location, dict):
            loc_str = f"{location.get('file', 'unknown')}:{location.get('line', '?')}"
            if location.get("function"):
                loc_str += f" ({location.get('function')})"
            extra = (finding.get("occurrences") or 1) - 1
            if extra > 0:
                more = ", ".join(
                    str(hit.get("line", "?")) for hit in (finding.get("locations") or [])[1:]
                )
                loc_str += f" +{extra} more (lines {more})" if more else f" +{extra} more"
        else:
            loc_str = str(location) if location else "unknown"

        # Get title from various possible fields
        title_field = (
            finding.get("title") or finding.get("type") or finding.get("message", "Unknown")[:50]
        )

        # Get category from swc_id, owasp_category, or type
        category = (
            finding.get("category")
            or finding.get("owasp_category")
            or finding.get("swc_id")
            or finding.get("type", "general")
        )

        # Severity display helpers for premium template
        severity_lower = finding.get("severity", "unknown").lower()
        severity_badges = {
            "critical": "**CRITICAL**",
            "high": "**HIGH**",
            "medium": "MEDIUM",
            "low": "LOW",
            "info": "INFO",
            "informational": "INFO",
        }
        severity_colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#28a745",
            "info": "#17a2b8",
            "informational": "#17a2b8",
        }

        # Get CVSS score if available. cvss_scores is parallel to findings in
        # order, so index by position — matching on title breaks the moment two
        # findings share a type/title.
        cvss_score = None
        cvss_rows = variables.get("cvss_scores", [])
        if i - 1 < len(cvss_rows):
            row = cvss_rows[i - 1]
            cvss_score = None if row.get("uncategorized") else row.get("base_score")

        # Get attack scenario — first from global list, then from intelligence engine
        attack_scenario = None
        attack_steps = []
        for scenario in variables.get("attack_scenarios", []):
            if scenario.get("title") == title_field:
                attack_scenario = scenario.get("scenario_description")
                attack_steps = scenario.get("attack_steps", scenario.get("steps", []))
                break
        # v5.2.0: fallback to intelligence engine's exploit_scenario field
        if not attack_steps and finding.get("exploit_scenario"):
            attack_steps = finding["exploit_scenario"]
            attack_scenario = attack_steps[0] if attack_steps else None

        # Get code remediation — first from global list, then from intelligence engine
        remediation_code = None
        remediation_effort = None
        fix_time = None
        for remediation in variables.get("code_remediations", []):
            if remediation.get("title") == title_field:
                remediation_code = remediation.get("diff")
                remediation_effort = remediation.get("effort")
                fix_time = remediation.get("fix_time")
                break
        # v5.2.0: fallback to intelligence engine's fix_code field
        if not remediation_code and finding.get("fix_code"):
            remediation_code = finding["fix_code"]

        # Fix #5: Default remediation effort and fix_time based on severity
        severity_effort_map = {
            "critical": ("Immediate (1-2 hours)", "1-2 hours"),
            "high": ("Immediate (1-2 hours)", "1-2 hours"),
            "medium": ("Short-term (2-4 hours)", "2-4 hours"),
            "low": ("Low priority (optional)", "Optional"),
            "info": ("N/A (informational only)", "N/A"),
            "informational": ("N/A (informational only)", "N/A"),
        }
        if not remediation_effort:
            effort_tuple = severity_effort_map.get(severity_lower, ("Medium", "1-2 hours"))
            remediation_effort = effort_tuple[0]
        if not fix_time:
            effort_tuple = severity_effort_map.get(severity_lower, ("Medium", "1-2 hours"))
            fix_time = effort_tuple[1]

        # Fix #4: Detected By — use confirming_tools if available
        confirming = finding.get("confirming_tools", [])
        if confirming:
            detected_by = ", ".join(confirming)
        else:
            # ``source`` is the attributing field for formats without ``tool``
            # (e.g. revert-invariant counterexamples), matching the tool_set
            # fallback used when building the tool list.
            raw_tool = finding.get("tool") or finding.get("source") or "unknown"
            if raw_tool == "miesc-intelligence":
                # Fall back to any tool info from the finding itself
                detected_by = finding.get("original_tool", raw_tool)
            else:
                detected_by = raw_tool

        # Phase 2 (Piece A): honest verification method per finding.
        verification = _verification_method(str(finding.get("source") or ""), detected_by)

        # Fix #10: Include confidence in status display
        raw_status = finding.get("status", "Open")
        confidence_val = finding.get("confidence")
        if isinstance(confidence_val, (int, float)) and confidence_val > 0:
            conf_display = f"{confidence_val:.0%}"
            status_display = f"{raw_status} ({conf_display} conf.)"
        else:
            status_display = raw_status

        formatted_findings.append(
            {
                "id": f"F-{i:03d}",
                "title": title_field,
                "severity": severity_lower,
                "severity_badge": severity_badges.get(severity_lower, severity_lower.upper()),
                "severity_color": severity_colors.get(severity_lower, "#6c757d"),
                "category": category,
                "location": loc_str,
                "description": _localized_description(
                    finding, "es" if template.endswith("-es") else "en"
                ),
                "recommendation": (
                    _get_recommendation(
                        category,
                        severity_lower,
                        canonical=finding.get("_canonical"),
                        lang=("es" if template.endswith("-es") else "en"),
                    )
                    if not finding.get("recommendation")
                    or finding.get("recommendation", "").startswith("Review and fix")
                    else finding["recommendation"]
                ),
                "tool": detected_by,
                "status": status_display,
                "impact": (
                    _get_impact_description(
                        severity_lower,
                        category,
                        canonical=finding.get("_canonical"),
                        lang=("es" if template.endswith("-es") else "en"),
                    )
                    if not finding.get("impact")
                    or finding.get("impact", "").startswith("Significant financial")
                    or finding.get("impact", "").startswith("Minor impact")
                    else finding["impact"]
                ),
                "poc": finding.get("poc", ""),
                "vulnerable_code": finding.get("vulnerable_code")
                or _extract_source_code(
                    (
                        finding.get("location", {}).get("file", "")
                        if isinstance(finding.get("location"), dict)
                        else str(finding.get("location", "")).split(":")[0]
                    ),
                    (
                        finding.get("location", {}).get("line", 0)
                        if isinstance(finding.get("location"), dict)
                        else (
                            int(str(finding.get("location", "0")).split(":")[-1].split(" ")[0] or 0)
                            if ":" in str(finding.get("location", ""))
                            else 0
                        )
                    ),
                    base_dir=detected_contract_full_path,
                    extra_dirs=[results_file],
                )
                or "// Source code not available for this finding",
                "references": finding.get("references")
                or _get_swc_references(
                    category, finding.get("swc_id", finding.get("category", ""))
                ),
                # Premium fields
                "cvss_score": cvss_score,
                "attack_scenario": attack_scenario,
                "attack_steps": attack_steps,
                "remediation_code": remediation_code,
                "remediation_effort": remediation_effort,
                "fix_time": fix_time,
                "llm_interpretation": finding.get("llm_interpretation", ""),
                # Intelligence engine fields (v5.2.0)
                "confidence": finding.get("confidence", 0.5),
                "confidence_pct": (
                    f"{finding.get('confidence', 0.5):.0%}"
                    if isinstance(finding.get("confidence"), (int, float))
                    else ""
                ),
                "canonical_category": finding.get("canonical_category", ""),
                "confirming_tools": finding.get("confirming_tools", []),
                "tool_count": finding.get("tool_count", 1),
                "cross_validated_static": finding.get("cross_validated_static", False),
                "cross_validated_llm": finding.get("cross_validated_llm", False),
                # PoC fields
                "poc_available": finding.get("poc_available", False),
                "poc_name": finding.get("poc_name", ""),
                "poc_prerequisites": finding.get("poc_prerequisites", []),
                "poc_expected_outcome": finding.get("poc_expected_outcome", ""),
                # Phase 2 — formal/invariant evidence passthrough. The whitelist
                # above reconstructs each finding, so these keys must be carried
                # explicitly or they are dropped before the template. ``evidence``
                # text comes verbatim from the real finding dict, never invented.
                "source": str(finding.get("source") or ""),
                "evidence": list(finding.get("evidence") or []),
                "verification": verification,
                # Reentrancy triage (scan annotation) — flattened to scalars so both
                # the Jinja2 and the simple fallback renderer can print them. Empty
                # for non-reentrancy findings, so the template row stays conditional.
                "triage_tier": str((finding.get("reentrancy_triage") or {}).get("tier") or ""),
                "triage_guard": str((finding.get("reentrancy_triage") or {}).get("guard") or ""),
            }
        )

    variables["findings"] = formatted_findings
    # Phase 2 (Piece B): property & invariant analysis inputs.
    # (b) Execution-verified findings: discriminated by their ``source`` so only
    # Foundry-reproduced counterexamples appear — labelled "reproduced by
    # execution", never "proven"/"formally verified".
    variables["execution_verified_findings"] = [
        f for f in formatted_findings if f.get("source") in _EXECUTION_SOURCES
    ]
    # (a) Formal verification (Layer 4): per-tool ran / status / #findings, drawn
    # from the SAME tool-execution summary that feeds ``layer4_coverage`` (§2.3),
    # so the two sections can never contradict. Only ran/not-run/#findings is
    # reported — never "N invariants proven", which this data does not support.
    variables["formal_verification_tools"] = [
        {
            "name": t.get("name", ""),
            "status": t.get("status", ""),
            "status_icon": t.get("status_icon", ""),
            "findings_count": t.get("findings_count", 0),
        }
        for t in variables.get("tools_execution_summary", [])
        if str(t.get("name", "")).lower().strip() in _LAYER4_TOOLS
    ]
    variables["critical_high_findings"] = [
        f for f in formatted_findings if f["severity"] in ("critical", "high")
    ]
    variables["medium_low_findings"] = [
        f for f in formatted_findings if f["severity"] in ("medium", "low")
    ]

    # Phase 3 (§4.5): Trust Model & Privileged Roles. Additive and advisory — the
    # inventory and the trust-relevant finding cross-reference carry ZERO weight in any
    # count or the risk score (a role is a trust assumption, not a Finding).
    variables.update(_build_trust_model_vars(results, formatted_findings))

    # Phase 4 (§4.6): Dynamic Testing & Fuzzing. Additive and honest — campaign
    # statistics are not findings, so this carries ZERO weight in any count or the
    # risk score. State is derived from the same ``layer_summary`` that feeds §2.3's
    # Layer-2 coverage, so the two sections cannot contradict each other.
    variables.update(_build_dynamic_testing_vars(tool_results, formatted_findings, layer_summary))

    # Simple template rendering (basic variable substitution)
    output_content = _render_template(template_content, variables)

    # Spanish ``*-es`` templates get the Spanish stylesheet (Spanish running
    # header/footer) and <html lang="es">; everything else stays English.
    _is_es = template.endswith("-es")
    report_css_name = "profesional-es.css" if _is_es else "profesional.css"
    report_html_lang = "es" if _is_es else "en"

    # Handle output
    if output:
        output_path = Path(output)

        if output_format == "html":
            output_content = _markdown_to_html(
                output_content,
                title or "MIESC Security Report",
                css_name=report_css_name,
                html_lang=report_html_lang,
            )
        elif output_format == "pdf":
            # Generate PDF from HTML using weasyprint (preferred) or pandoc fallback
            html_content = _markdown_to_html(
                output_content,
                title or "MIESC Security Report",
                css_name=report_css_name,
                html_lang=report_html_lang,
            )
            pdf_generated = False
            pdf_degraded_to_html = False

            # Try weasyprint first (available in Docker image)
            try:
                from weasyprint import CSS, HTML
                from weasyprint.text.fonts import FontConfiguration

                info("Generating PDF with WeasyPrint...")
                font_config = FontConfiguration()

                # Load premium CSS if available (Spanish variant for *-es templates)
                css_path = ROOT_DIR / "docs" / "templates" / "reports" / report_css_name
                if not css_path.exists():
                    css_path = ROOT_DIR / "docs" / "templates" / "reports" / "profesional.css"
                if css_path.exists():
                    css_content = css_path.read_text(encoding="utf-8")
                    css = CSS(string=css_content, font_config=font_config)
                    HTML(string=html_content).write_pdf(
                        output_path, stylesheets=[css], font_config=font_config
                    )
                else:
                    HTML(string=html_content).write_pdf(output_path)

                pdf_generated = True
                success(f"PDF report saved to {output_path}")
                return
            except ImportError:
                info("WeasyPrint not available, trying pandoc...")
            except Exception as e:
                warning(f"WeasyPrint PDF generation failed: {e}")

            # Fallback to pandoc
            if not pdf_generated:
                try:
                    import subprocess

                    temp_html = output_path.with_suffix(".tmp.html")
                    temp_html.write_text(html_content, encoding="utf-8")
                    subprocess.run(
                        [
                            "pandoc",
                            str(temp_html),
                            "-o",
                            str(output_path),
                            "--pdf-engine=wkhtmltopdf",
                        ],
                        check=True,
                        capture_output=True,
                    )
                    temp_html.unlink()
                    success(f"PDF report saved to {output_path}")
                    return
                except FileNotFoundError:
                    temp_html.unlink(missing_ok=True)
                    warning(
                        "PDF generation requires weasyprint or pandoc. "
                        "Install with: pip install 'miesc\\[pdf]' "
                        "plus weasyprint's system libraries (cairo, pango, gdk-pixbuf) -- "
                        "see the README, or use the Docker image which bundles them."
                    )
                    output_path = output_path.with_suffix(".html")
                    output_content = html_content
                    pdf_degraded_to_html = True
                    warning(f"Saved as HTML instead: {output_path}")
                except subprocess.CalledProcessError as e:
                    temp_html.unlink(missing_ok=True)
                    warning(f"PDF generation failed: {e}")
                    output_path = output_path.with_suffix(".html")
                    output_content = html_content
                    pdf_degraded_to_html = True
                    warning(f"Saved as HTML instead: {output_path}")

        output_path.write_text(output_content, encoding="utf-8")
        if output_format == "pdf" and pdf_degraded_to_html:
            # Do not report success for a file the user did not ask for: the
            # HTML is kept, but the exit code tells scripts/CI that no PDF exists.
            error(
                f"No PDF was produced; HTML fallback written to {output_path}. "
                "Install PDF support with: pip install 'miesc\\[pdf]' plus weasyprint's "
                "system libraries (cairo, pango, gdk-pixbuf; see the README), or use the "
                "Docker image which bundles them."
            )
            sys.exit(1)
        success(f"Report saved to {output_path}")
    else:
        # Output to stdout
        print(output_content)  # noqa: T201

    # Summary
    if RICH_AVAILABLE and output:
        console.print(
            f"\n[bold]Report Summary:[/bold] "
            f"[red]{variables['critical_count']}[/red] critical, "
            f"[red]{variables['high_count']}[/red] high, "
            f"[yellow]{variables['medium_count']}[/yellow] medium, "
            f"[cyan]{variables['low_count']}[/cyan] low"
        )
