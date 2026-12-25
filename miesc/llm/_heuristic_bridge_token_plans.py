"""Cross-chain message hardening and ERC-20 token compatibility heuristic plan miners.

Extracted from ``reasoning_provider_adapter`` without behaviour change; the adapter
re-exports the public entry points so existing imports keep working.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Mapping

from ._heuristic_text_helpers import (
    _dedupe_text,
    _first_declared_function,
    _has_any,
    _safe_metadata_mapping,
    _safe_metadata_text,
    _split_call_arguments,
)
from .agentic_contracts import ReasoningTask


def _extract_heuristic_cross_chain_message_hardening_plans(
    task: ReasoningTask,
    source_code: str,
) -> list[Dict[str, Any]]:
    prompt = task.prompt if isinstance(task.prompt, str) else ""
    combined = f"{prompt}\n{source_code}"
    combined_lower = combined.lower()
    bridge_summary = _safe_metadata_mapping(
        task.inputs.get("bridge_summary") if isinstance(task.inputs, Mapping) else {}
    )
    handler = _pick_cross_chain_handler(combined)
    has_message_signal = bool(handler) or _has_any(
        combined_lower,
        (
            "bridge",
            "messenger",
            "inbox",
            "outbox",
            "endpoint",
            "lzreceive",
            "ccipreceive",
            "relaymessage",
            "executemessage",
            "receivemessage",
            "finalizewithdrawal",
            "sourcechain",
            "source_chain",
            "destinationchain",
        ),
    )
    has_summary_signal = bool(bridge_summary)
    if not has_message_signal and not has_summary_signal:
        return []

    flow_id = _cross_chain_flow_id(handler)
    message_flows = [
        {
            "id": flow_id,
            "handler_function": handler or "crossChainMessageHandler",
            "source_domain": _cross_chain_domain_hint(source_code, "source"),
            "destination_domain": _cross_chain_domain_hint(source_code, "destination"),
            "trusted_sender_source": _cross_chain_trusted_sender(
                source_code,
                _cross_chain_domain_hint(source_code, "source"),
            ),
            "message_id_source": _cross_chain_message_id_source(source_code),
            "replay_guard": _cross_chain_replay_guard(source_code),
            "finality_assumption": _cross_chain_finality_assumption(source_code),
            "payload_scope": _cross_chain_payload_scope(source_code),
            "evidence": _cross_chain_flow_evidence(combined_lower, handler, has_summary_signal),
        }
    ]
    risks = _cross_chain_message_risks(combined_lower, flow_id)
    validation_tests = _cross_chain_validation_tests(risks, message_flows[0])

    return [
        {
            "id": "cross_chain_message_local_plan",
            "objective": "Validate cross-chain message envelope checks before treating bridge handlers as safe.",
            "message_flows": message_flows,
            "risks": risks,
            "validation_tests": validation_tests,
            "recommended_tools": ["foundry", "bridgefuzz", "slither"],
            "confidence": 0.62 if risks else 0.48,
            "evidence": _dedupe_text(
                message_flows[0]["evidence"] + [risk["description"] for risk in risks]
            ),
            "metadata": {"strategy": "regex_cross_chain_message_signals"},
        }
    ]


def _pick_cross_chain_handler(source_code: str) -> str:
    preferred = (
        "receiveMessage",
        "executeMessage",
        "ccipReceive",
        "relayMessage",
        "finalizeWithdrawal",
        "lzReceive",
        "onMessageReceived",
        "processMessage",
        "handleMessage",
    )
    for candidate in preferred:
        if re.search(rf"\bfunction\s+{re.escape(candidate)}\b", source_code):
            return candidate
    match = re.search(
        r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*(?:message|payload|proof|nonce|chain)",
        source_code,
        re.IGNORECASE | re.DOTALL,
    )
    return match.group(1) if match else ""


def _cross_chain_flow_id(handler: str) -> str:
    if not handler:
        return "cross_chain_message_flow"
    return re.sub(r"[^a-z0-9]+", "_", handler.lower()).strip("_") or "cross_chain_message_flow"


def _cross_chain_domain_hint(source_code: str, kind: str) -> str:
    patterns = {
        "source": (
            r"\b(sourceChainId|srcChainId|sourceDomain|srcDomain|originChainId)\b",
            r"\b(chainId|domain)\b",
        ),
        "destination": (
            r"\b(destinationChainId|dstChainId|destinationDomain|dstDomain|targetChainId)\b",
            r"\b(block\.chainid)\b",
        ),
    }
    for pattern in patterns[kind]:
        match = re.search(pattern, source_code)
        if match:
            return match.group(1)
    return ""


def _cross_chain_trusted_sender(source_code: str, source_domain: str) -> str:
    if re.search(r"\btrustedRemote\b", source_code):
        return f"trustedRemote[{source_domain}]" if source_domain else "trustedRemote"
    if re.search(r"\btrustedSender\b", source_code):
        return f"trustedSender[{source_domain}]" if source_domain else "trustedSender"
    if re.search(r"\bremoteSender\b", source_code):
        return f"remoteSender[{source_domain}]" if source_domain else "remoteSender"
    for pattern in (
        r"\b(trustedRemote\[[^\]]+\])",
        r"\b(trustedSender\[[^\]]+\])",
        r"\b(remoteSender\[[^\]]+\])",
        r"\b(canonicalMessenger)\b",
        r"\b(messenger)\b",
        r"\b(endpoint)\b",
    ):
        match = re.search(pattern, source_code)
        if match:
            return match.group(1)
    return ""


def _cross_chain_message_id_source(source_code: str) -> str:
    for pattern in (
        r"\b(messageId)\b",
        r"\b(messageHash)\b",
        r"\b(msgHash)\b",
        r"\b(payloadHash)\b",
        r"\b(packetId)\b",
        r"\b(nonce)\b",
        r"\bkeccak256\s*\([^;]+?\)",
    ):
        match = re.search(pattern, source_code, re.DOTALL)
        if match:
            return _safe_metadata_text(match.group(1) if match.lastindex else match.group(0))
    return ""


def _cross_chain_replay_guard(source_code: str) -> str:
    for pattern in (
        r"\b(processedMessages\[[^\]]+\])",
        r"\b(consumedMessages\[[^\]]+\])",
        r"\b(spentMessages\[[^\]]+\])",
        r"\b(executedMessages\[[^\]]+\])",
        r"\b(processed\[[^\]]+\])",
    ):
        match = re.search(pattern, source_code)
        if match:
            return match.group(1)
    return ""


def _cross_chain_finality_assumption(source_code: str) -> str:
    source_lower = source_code.lower()
    if _has_any(source_lower, ("merkleproof", "proof", "stateroot", "withdrawal delay")):
        return "proof or root finality check"
    if _has_any(source_lower, ("finalized", "finality", "challengeperiod")):
        return "finality or challenge period check"
    return ""


def _cross_chain_payload_scope(source_code: str) -> list[str]:
    scope: list[str] = []
    for token in ("token", "amount", "recipient", "target", "value", "calldata", "payload"):
        if re.search(rf"\b{token}\b", source_code, re.IGNORECASE) and token not in scope:
            scope.append(token)
    return scope[:8]


def _cross_chain_flow_evidence(
    source_lower: str,
    handler: str,
    has_summary_signal: bool,
) -> list[str]:
    evidence: list[str] = []
    if handler:
        evidence.append(f"{handler} handler signal is present")
    if has_summary_signal:
        evidence.append("bridge summary input is present")
    if _has_any(source_lower, ("bridge", "messenger", "endpoint", "inbox", "outbox")):
        evidence.append("bridge or messenger naming signal is present")
    if _has_any(source_lower, ("sourcechain", "source_chain", "srcchain", "sourcedomain")):
        evidence.append("source domain signal is present")
    return evidence or ["cross-chain message signal is present"]


def _cross_chain_message_risks(
    source_lower: str,
    flow_id: str,
) -> list[Dict[str, Any]]:
    risks: list[Dict[str, Any]] = []
    if not _has_any(
        source_lower, ("trustedremote", "trustedsender", "remotesender", "xdomainsender")
    ):
        risks.append(
            _cross_chain_risk(
                "trusted_sender_review",
                "trusted_sender",
                flow_id,
                "high",
                "cross-chain handler needs an explicit trusted remote sender check",
                "no trusted remote sender signal is present",
                "spoof source sender or messenger and expect revert",
            )
        )
    if not _has_any(
        source_lower, ("processedmessages", "consumedmessages", "spentmessages", "executedmessages")
    ):
        risks.append(
            _cross_chain_risk(
                "replay_guard_review",
                "replay_guard",
                flow_id,
                "high",
                "cross-chain message execution needs consumed-message tracking",
                "no consumed message mapping signal is present",
                "execute same message id twice and expect second call to revert",
            )
        )
    if not _has_any(
        source_lower, ("messageid", "messagehash", "msghash", "payloadhash", "nonce", "packetid")
    ):
        risks.append(
            _cross_chain_risk(
                "message_id_review",
                "message_id",
                flow_id,
                "medium",
                "message uniqueness should bind chain, nonce, sender, and payload",
                "no stable message id or nonce signal is present",
                "mutate source domain or payload and assert message ids differ",
            )
        )
    if not _has_any(
        source_lower, ("proof", "merkleproof", "finalized", "finality", "challengedelay")
    ):
        risks.append(
            _cross_chain_risk(
                "finality_review",
                "finality",
                flow_id,
                "medium",
                "message execution should document proof or finality assumptions",
                "no proof or finality signal is present",
                "attempt execution before proof/finality condition and expect revert",
            )
        )
    return risks[:8]


def _cross_chain_risk(
    risk_id: str,
    category: str,
    flow_id: str,
    severity_hint: str,
    description: str,
    evidence: str,
    recommended_check: str,
) -> Dict[str, Any]:
    return {
        "id": risk_id,
        "category": category,
        "affected_flow_id": flow_id,
        "severity_hint": severity_hint,
        "description": description,
        "evidence": [evidence],
        "recommended_check": recommended_check,
    }


def _cross_chain_validation_tests(
    risks: list[Dict[str, Any]],
    flow: Dict[str, Any],
) -> list[str]:
    tests = [risk["recommended_check"] for risk in risks if risk.get("recommended_check")]
    if flow.get("replay_guard"):
        tests.append("replay consumed message id must revert")
    if flow.get("trusted_sender_source"):
        tests.append("spoofed remote sender must revert")
    if flow.get("payload_scope"):
        tests.append("mutated payload scope must not execute privileged effect")
    return _dedupe_text(tests)


def _extract_heuristic_erc20_token_compatibility_plans(
    task: ReasoningTask,
    source_code: str,
) -> list[Dict[str, Any]]:
    prompt = task.prompt if isinstance(task.prompt, str) else ""
    combined = f"{prompt}\n{source_code}"
    combined_lower = combined.lower()
    inputs = task.inputs if isinstance(task.inputs, Mapping) else {}
    raw_token_summary = inputs.get("token_summary")
    token_summary = raw_token_summary if isinstance(raw_token_summary, Mapping) else {}
    has_token_signal = _has_any(
        combined_lower,
        (
            "ierc20",
            "safeerc20",
            "safetransfer",
            "safetransferfrom",
            "transferfrom",
            ".transfer(",
            "balanceof",
            "fee_on_transfer",
            "fee-on-transfer",
            "rebasing",
            "blacklist",
            "paused",
        ),
    )
    if not has_token_signal and not token_summary:
        return []

    surface = _erc20_token_flow_surface(source_code, combined_lower, token_summary)
    risks = _erc20_token_compatibility_risks(combined_lower, surface, token_summary)
    if not risks and not token_summary:
        return []
    return [
        {
            "id": "erc20_token_compatibility_local_plan",
            "objective": "Validate ERC20 token integration against actual-received accounting and non-standard token semantics.",
            "surfaces": [surface],
            "risks": risks,
            "mitigations": _erc20_token_compatibility_mitigations(combined_lower, risks),
            "validation_tests": _erc20_token_compatibility_validation_tests(risks, surface),
            "recommended_tools": ["foundry", "slither", "stateful fuzzing"],
            "confidence": 0.66 if risks else 0.45,
            "evidence": _dedupe_text(surface["evidence"] + [risk["description"] for risk in risks]),
            "metadata": {"strategy": "regex_erc20_token_compatibility_signals"},
        }
    ]


def _erc20_token_flow_surface(
    source_code: str,
    source_lower: str,
    token_summary: Mapping[str, Any],
) -> Dict[str, Any]:
    token_call = _erc20_token_call(source_code)
    requested = _erc20_requested_amount_source(token_call, source_code)
    before = _erc20_balance_source(source_code, ("balanceBefore", "beforeBalance", "preBalance"))
    after = _erc20_balance_source(source_code, ("balanceAfter", "afterBalance", "postBalance"))
    credited = _erc20_credited_amount_source(source_code, requested)
    traits = _erc20_token_traits(source_lower, token_summary)
    return {
        "id": "erc20_token_flow_surface",
        "entrypoint": _first_declared_function(source_code) or "tokenFlow",
        "token_call": token_call,
        "requested_amount_source": requested,
        "balance_before_source": before,
        "balance_after_source": after,
        "credited_amount_source": credited,
        "token_traits": traits,
        "accounting_fields": _erc20_accounting_fields(source_code),
        "guard": _erc20_guard_summary(source_lower, before, after),
        "evidence": _erc20_surface_evidence(source_lower, token_call, traits, before, after),
    }


def _erc20_token_call(source_code: str) -> str:
    match = re.search(
        r"([A-Za-z_][A-Za-z0-9_]*(?:\([^;]*\))?\.(?:safeTransferFrom|transferFrom|safeTransfer|transfer)\s*\([^;]*\))\s*;",
        source_code,
        re.DOTALL,
    )
    return re.sub(r"\s+", " ", match.group(1).strip()) if match else ""


def _erc20_requested_amount_source(token_call: str, source_code: str) -> str:
    args_text = ""
    match = re.search(r"\((.*)\)", token_call)
    if match:
        args_text = match.group(1)
    args = _split_call_arguments(args_text) if args_text else []
    if args:
        return args[-1].strip()
    match = re.search(r"\b(uint(?:256)?\s+(amount|assets|value|tokens))\b", source_code)
    return match.group(2) if match else ""


def _erc20_balance_source(source_code: str, names: tuple[str, ...]) -> str:
    for name in names:
        if re.search(rf"\b{re.escape(name)}\b", source_code):
            return name
    return ""


def _erc20_credited_amount_source(source_code: str, requested: str) -> str:
    if requested and re.search(rf"\+=\s*{re.escape(requested)}\b", source_code):
        return requested
    for pattern in (
        r"\b(actualReceived)\b",
        r"\b(received)\b",
        r"\b(balanceAfter\s*-\s*balanceBefore)\b",
        r"\b(afterBalance\s*-\s*beforeBalance)\b",
    ):
        match = re.search(pattern, source_code)
        if match:
            return match.group(1)
    return requested


def _erc20_token_traits(source_lower: str, token_summary: Mapping[str, Any]) -> list[str]:
    traits: list[str] = []
    raw_traits = token_summary.get("traits")
    if isinstance(raw_traits, list):
        traits.extend(_safe_metadata_text(item) for item in raw_traits if _safe_metadata_text(item))
    trait_signals = {
        "fee_on_transfer": ("fee_on_transfer", "fee-on-transfer", "tax", "transfer fee"),
        "rebasing": ("rebasing", "rebase"),
        "missing_return": ("missing_return", "nonstandard return", "missing return"),
        "blacklist_or_pause": ("blacklist", "paused", "pausable"),
        "allowance_quirk": ("approve(", "allowance", "permit"),
    }
    for trait, signals in trait_signals.items():
        if _has_any(source_lower, signals):
            traits.append(trait)
    return _dedupe_text(traits)[:8]


def _erc20_accounting_fields(source_code: str) -> list[str]:
    fields: list[str] = []
    for name in ("balances", "shares", "deposits", "totalDeposits", "totalAssets", "accounting"):
        if re.search(rf"\b{re.escape(name)}\b", source_code):
            fields.append(name)
    return _dedupe_text(fields)[:8]


def _erc20_guard_summary(source_lower: str, before: str, after: str) -> str:
    guards: list[str] = []
    if "safeerc20" in source_lower or "safetransfer" in source_lower:
        guards.append("SafeERC20")
    if before and after:
        guards.append("balance-delta accounting")
    if _has_any(source_lower, ("nonreentrant", "whennotpaused", "onlyowner")):
        guards.append("execution guard")
    return ", ".join(guards)


def _erc20_surface_evidence(
    source_lower: str,
    token_call: str,
    traits: list[str],
    before: str,
    after: str,
) -> list[str]:
    evidence: list[str] = []
    if token_call:
        evidence.append("ERC20 transfer call is present")
    if "safeerc20" in source_lower:
        evidence.append("SafeERC20 wrapper signal is present")
    if traits:
        evidence.append("token compatibility trait signal is present")
    if before and after:
        evidence.append("balance-before/balance-after accounting signal is present")
    return evidence or ["ERC20 integration signal is present"]


def _erc20_token_compatibility_risks(
    source_lower: str,
    surface: Mapping[str, Any],
    token_summary: Mapping[str, Any],
) -> list[Dict[str, Any]]:
    surface_id = _safe_metadata_text(surface.get("id")) or "erc20_token_flow_surface"
    risks: list[Dict[str, Any]] = []
    traits = set(
        surface.get("token_traits") if isinstance(surface.get("token_traits"), list) else []
    )
    credited = _safe_metadata_text(surface.get("credited_amount_source"))
    requested = _safe_metadata_text(surface.get("requested_amount_source"))
    has_delta = bool(surface.get("balance_before_source") and surface.get("balance_after_source"))
    if requested and credited == requested and not has_delta:
        risks.append(
            _erc20_token_risk(
                "requested_amount_credit",
                "fee_on_transfer_misaccounting",
                surface_id,
                "high",
                "crediting the requested ERC20 amount can over-credit fee-on-transfer or deflationary tokens",
                "requested amount is credited without a balance-delta signal",
                "fee-on-transfer token credits only actual received amount",
            )
        )
    if "rebasing" in traits or "rebasing" in source_lower:
        risks.append(
            _erc20_token_risk(
                "rebasing_balance_drift",
                "rebasing_balance_drift",
                surface_id,
                "medium",
                "rebasing tokens can drift from protocol internal accounting if balances are assumed stable",
                "rebasing token trait signal is present",
                "positive and negative rebase keep internal accounting solvent",
            )
        )
    if "safeerc20" not in source_lower and _has_any(source_lower, ("transferfrom", ".transfer(")):
        risks.append(
            _erc20_token_risk(
                "nonstandard_return_review",
                "nonstandard_return",
                surface_id,
                "medium",
                "raw ERC20 calls may mishandle missing or false return values",
                "raw transfer or transferFrom call is present",
                "missing-return and false-return token variants are handled",
            )
        )
    if "blacklist_or_pause" in traits:
        risks.append(
            _erc20_token_risk(
                "blacklist_pause_review",
                "blacklist_pause_incompatibility",
                surface_id,
                "medium",
                "blacklisted or paused tokens can make accounting flows unexpectedly revert or lock funds",
                "blacklist or pause token trait signal is present",
                "paused or blacklisted token path fails without partial accounting",
            )
        )
    if token_summary and not risks:
        risks.append(
            _erc20_token_risk(
                "token_summary_review",
                "fee_on_transfer_misaccounting",
                surface_id,
                "medium",
                "token summary requests ERC20 compatibility validation for actual received accounting",
                "token compatibility summary input is present",
                "non-standard token variants preserve accounting invariants",
            )
        )
    return risks[:8]


def _erc20_token_risk(
    risk_id: str,
    category: str,
    surface_id: str,
    severity_hint: str,
    description: str,
    evidence: str,
    recommended_check: str,
) -> Dict[str, Any]:
    return {
        "id": risk_id,
        "category": category,
        "affected_surface_id": surface_id,
        "severity_hint": severity_hint,
        "description": description,
        "evidence": [evidence],
        "recommended_check": recommended_check,
    }


def _erc20_token_compatibility_mitigations(
    source_lower: str,
    risks: list[Dict[str, Any]],
) -> list[str]:
    mitigations = ["use SafeERC20"]
    if any(risk["category"] == "fee_on_transfer_misaccounting" for risk in risks):
        mitigations.append("credit balance delta")
    if any(risk["category"] == "rebasing_balance_drift" for risk in risks):
        mitigations.append("support rebasing-safe internal accounting")
    if "safeerc20" not in source_lower:
        mitigations.append("wrap raw ERC20 calls")
    return _dedupe_text(mitigations)


def _erc20_token_compatibility_validation_tests(
    risks: list[Dict[str, Any]],
    surface: Mapping[str, Any],
) -> list[str]:
    tests = [risk["recommended_check"] for risk in risks if risk.get("recommended_check")]
    if surface.get("requested_amount_source"):
        tests.append("fee-on-transfer deposit credits actual received")
    if surface.get("balance_before_source") and surface.get("balance_after_source"):
        tests.append("balance delta equals credited amount for transfer variants")
    return _dedupe_text(tests)
