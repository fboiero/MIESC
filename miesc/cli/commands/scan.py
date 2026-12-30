"""
MIESC CLI - Scan Command

Simplified entry point for quick vulnerability scanning.

Author: Fernando Boiero
License: AGPL-3.0
"""

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import click

from miesc import __version__ as VERSION
from miesc.cli.constants import CAIRO_TOOLS, QUICK_TOOLS, SOLANA_TOOLS
from miesc.cli.utils import (
    RICH_AVAILABLE,
    console,
    error,
    get_max_workers,
    get_profile,
    info,
    print_banner,
    run_tool,
    set_llm_timeout,
    success,
    summarize_findings,
    warning,
)
from miesc.core.llm_providers import UnknownProviderError, resolve_model
from miesc.core.provenance import build_provenance

# Import Rich components if available
if RICH_AVAILABLE:
    from rich import box
    from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
    from rich.table import Table


# =============================================================================
# Scan Command
# =============================================================================


def _validate_model_option(
    ctx: click.Context, param: click.Parameter, value: Optional[str]
) -> Optional[str]:
    """Reject unknown providers at parse time, naming the registered ones."""
    if value is None:
        return None
    try:
        resolve_model(value)
    except UnknownProviderError as exc:
        raise click.BadParameter(str(exc)) from None
    return value


@click.command()
@click.argument("contract", type=click.Path(exists=True))
@click.option("--output", "-o", type=click.Path(), help="Output file for JSON report")
@click.option("--profile", type=str, help="Apply a configured scan/audit profile")
@click.option("--ci", is_flag=True, help="CI mode: exit 1 if critical/high issues found")
@click.option("--quiet", "-q", is_flag=True, help="Minimal output, only show summary")
@click.option(
    "--fp-strictness",
    type=click.Choice(["off", "low", "medium", "high"], case_sensitive=False),
    default="medium",
    help="False positive filter strictness: off=report everything, low=permissive, medium=balanced (default), high=aggressive for CI",
)
@click.option(
    "--min-confidence",
    "min_confidence",
    type=float,
    default=0.0,
    help="Drop findings whose calibrated confidence is below this threshold (0.0-1.0). "
    "Confidence blends detector reliability, cross-tool agreement and the false-positive "
    "signal; findings without a confidence score are always kept. Default 0.0 keeps "
    "everything.",
)
@click.option(
    "--fail-on-confidence",
    "fail_on_confidence",
    type=float,
    default=0.0,
    help="Only trip the CI gate (--ci / --fail-on) on findings whose calibrated "
    "confidence is >= this threshold (0.0-1.0). Findings are still reported in full; "
    "this affects only the exit code. Default 0.0 gates on everything.",
)
@click.option(
    "--llm-enhance",
    is_flag=True,
    help="Enhance top findings with AI insights (adds ~40s, requires Ollama)",
)
@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    help="Show confidence scores + remediation per finding",
)
@click.option(
    "--recursive",
    "-r",
    is_flag=True,
    help="Recursively scan subdirectories when CONTRACT is a directory",
)
@click.option(
    "--target",
    type=click.Choice(["evm", "polkavm"], case_sensitive=False),
    default="evm",
    help="Execution target (Experimental). 'polkavm' routes a Solidity contract/dir to the "
    "PolkaVM / pallet-revive source-level tools plus the difference-with-EVM (polkavm_diff) and "
    "compile-compatibility (polkavm_resolc) checks, and SKIPS EVM-bytecode/symbolic/fuzzing tools "
    "(the target is RISC-V, not EVM). Default 'evm' keeps the normal EVM path unchanged.",
)
@click.option(
    "--diff",
    "diff_ref",
    default=None,
    help="Only scan .sol files changed since this git ref (e.g., HEAD~1, main)",
)
@click.option(
    "--model",
    "frontier_model",
    type=str,
    callback=_validate_model_option,
    default=None,
    metavar="PROVIDER[:MODEL]",
    help=(
        "Run an LLM pass: a provider (anthropic, openai, deepseek, kimi, ollama or one from "
        "llm.providers in the config), provider:model (kimi:kimi-k2-thinking, "
        "ollama:qwen2.5-coder:32b) or an alias (claude, gpt-5, qwen32b). Cloud providers need "
        "their API key variable; see docs/guides/LLM_PROVIDERS.md."
    ),
)
@click.option(
    "--llm-timeout",
    "llm_timeout",
    type=int,
    default=None,
    help="Wall-clock budget in seconds for LLM-backed adapters (--model, --ensemble); "
    "static tools keep their own timeout.",
)
@click.option(
    "--deep",
    is_flag=True,
    help="Multi-pass analysis: second pass targets functions from first pass (2x cost, higher recall)",
)
@click.option(
    "--ensemble",
    is_flag=True,
    help="Multi-provider ensemble: runs Claude + GPT-4o + Ollama local, merges findings (highest recall)",
)
@click.option(
    "--verify-fp",
    is_flag=True,
    help="Recall-safe benign-context verifier. Drops ONLY type-deterministic benign findings "
    "(Sol>=0.8 arithmetic, checked call/SafeERC20/reverting transfer, informational lint); "
    "contextual guards (onlyOwner, nonReentrant, CEI, timelock) and LLM judgments only FLAG "
    "(needs_review), never drop. Recall 1.0 validated on six sources. --verify-model adds an "
    "advisory LLM flagging pass.",
)
@click.option(
    "--verify-model",
    "verify_model",
    default=None,
    help="Model for an ADVISORY --verify-fp LLM pass: any registered provider as provider[:model] "
    "(local Ollama by default, e.g. ollama:qwen2.5-coder:32b; gpt, claude, deepseek, kimi or an "
    "endpoint from llm.providers need their key). Flags more suspected FPs as needs_review; "
    "never drops. See docs/guides/LLM_PROVIDERS.md.",
)
@click.option(
    "--rank",
    is_flag=True,
    help="Recall-safe triage: order findings by P(real) so the most-likely-real surface "
    "first (never drops anything; recall 1.0). Needs a trained model "
    "(scripts/train_triage_model.py); no-ops gracefully without one.",
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(),
    default=None,
    help="Suppress findings already recorded in this baseline file "
    "(see 'miesc baseline generate'). Reports new/known/fixed counts.",
)
@click.option(
    "--fail-on-new",
    is_flag=True,
    help="With --baseline: exit non-zero ONLY if there are findings not in the baseline "
    "(CI gate for newly introduced issues).",
)
@click.option(
    "--annotate",
    type=click.Choice(["github"], case_sensitive=False),
    default=None,
    help="Emit per-finding inline annotations for a CI provider. 'github' prints "
    "GitHub Actions workflow commands (::error/::warning ...) so findings render "
    "inline on the PR diff. With --baseline, only new findings are annotated.",
)
@click.option(
    "--notify",
    "notify_url",
    type=str,
    default=None,
    help="POST a JSON scan summary (severity counts, pass/fail, top findings) to "
    "this webhook URL. SSRF-guarded; network errors never fail the scan.",
)
@click.option(
    "--slack",
    "slack_url",
    type=str,
    default=None,
    help="POST a Slack Block Kit summary to this Slack Incoming Webhook URL. "
    "SSRF-guarded; network errors never fail the scan.",
)
@click.option(
    "--notify-min-severity",
    type=click.Choice(["info", "low", "medium", "high", "critical"], case_sensitive=False),
    default="low",
    help="Only send --notify/--slack when at least one finding reaches this "
    "severity (default: low).",
)
@click.option(
    "--acceptance-provider",
    "acceptance_provider",
    type=click.Choice(["none", "local", "bugbounty"], case_sensitive=False),
    default="none",
    help="Reorder findings by historical acceptance probability (how often a "
    "finding of this class is accepted by human judges in competitive audits). "
    "'local' uses the free offline table; 'bugbounty' uses an opt-in external "
    "service (must be enabled + API key). Recall-safe: reorders only, never "
    "drops (recall 1.0). Default: none.",
)
def scan(
    contract: str,
    output: str | None,
    profile: str | None,
    ci: bool,
    quiet: bool,
    fp_strictness: str,
    min_confidence: float,
    fail_on_confidence: float,
    llm_enhance: bool,
    verbose: bool,
    recursive: bool,
    target: str,
    diff_ref: str | None,
    frontier_model: str | None,
    llm_timeout: int | None,
    deep: bool,
    ensemble: bool,
    verify_fp: bool,
    verify_model: str | None,
    rank: bool,
    baseline_path: str | None,
    fail_on_new: bool,
    annotate: str | None,
    notify_url: str | None,
    slack_url: str | None,
    notify_min_severity: str,
    acceptance_provider: str,
) -> None:
    """Quick vulnerability scan for a Solidity contract or directory.

    CONTRACT can be a single .sol file or a directory containing .sol files.
    When a directory is provided, all .sol files are scanned and findings are
    aggregated. Use --recursive to also scan subdirectories.

    Use --diff to scan only files changed relative to a git ref — ideal for CI
    on pull requests: miesc scan . --diff origin/main

    This is a simplified command for quick scans. For more options,
    use 'miesc audit quick' or 'miesc audit full'.

    \b
    Examples:
        miesc scan MyContract.sol
        miesc scan contracts/
        miesc scan contracts/ --recursive
        miesc scan contracts/ --diff origin/main
        miesc scan contracts/Token.sol --ci --fp-strictness high
        miesc scan MyContract.sol --fp-strictness off -o full_report.json
        miesc scan MyContract.sol --llm-enhance -o report.json

    \b
    Exit codes:
        0 - Success (no critical/high issues, or CI mode disabled)
        1 - Critical or high severity issues found (CI mode only)
        2 - Cairo only: Caracal did not analyze every target (CI mode only)
    """
    # Budget for LLM-backed adapters; set (or cleared) per invocation so a
    # long-lived process never inherits it from a previous call.
    set_llm_timeout(llm_timeout)
    profile_config = _get_scan_profile(profile)
    profile_tools = _profile_tools(profile_config)

    # -------------------------------------------------------------------------
    # --diff mode: restrict scan to .sol files changed since diff_ref
    # -------------------------------------------------------------------------
    if diff_ref is not None:
        import subprocess

        contract_path = Path(contract)
        cwd = contract_path if contract_path.is_dir() else contract_path.parent

        try:
            diff_result = subprocess.run(
                ["git", "diff", "--name-only", diff_ref, "--", "*.sol"],
                capture_output=True,
                text=True,
                cwd=str(cwd),
            )
            changed_names = [
                line.strip() for line in diff_result.stdout.splitlines() if line.strip()
            ]
        except Exception as exc:
            error(f"git diff failed: {exc}")
            sys.exit(1)

        # Resolve paths relative to cwd (git outputs paths relative to repo root)
        import subprocess as _sp

        try:
            repo_root_result = _sp.run(
                ["git", "rev-parse", "--show-toplevel"],
                capture_output=True,
                text=True,
                cwd=str(cwd),
            )
            repo_root = Path(repo_root_result.stdout.strip())
        except Exception:
            repo_root = cwd

        sol_files = []
        for name in changed_names:
            candidate = repo_root / name
            if candidate.suffix == ".sol" and candidate.exists():
                sol_files.append(candidate)

        if not sol_files:
            info(f"No Solidity files changed since {diff_ref}")
            sys.exit(0)

        if not quiet:
            print_banner()
            info(f"Diff scan against {diff_ref!r}: {len(sol_files)} changed .sol file(s)")

        diff_results: list[dict[str, Any]] = []
        for sol_file in sol_files:
            if not quiet:
                info(f"  → {sol_file}")
            _scan_single_file(
                str(sol_file),
                diff_results,
                quiet=quiet,
                llm_enhance=llm_enhance,
                tools=profile_tools,
            )

        for result in diff_results:
            for finding in result.get("findings", []):
                finding.setdefault("file", result.get("contract", str(contract)))

        _display_and_save(
            diff_results,
            contract=str(contract),
            llm_used=bool(llm_enhance),
            output=output,
            quiet=quiet,
            verbose=verbose,
            ci=ci,
            min_confidence=min_confidence,
            fail_on_confidence=fail_on_confidence,
            verify_fp=verify_fp,
            verify_model=verify_model,
            rank=rank,
            acceptance_provider=acceptance_provider,
            baseline_path=baseline_path,
            fail_on_new=fail_on_new,
            annotate=annotate,
            notify_url=notify_url,
            slack_url=slack_url,
            notify_min_severity=notify_min_severity,
        )
        return

    contract_path = Path(contract)

    # PolkaVM / pallet-revive routing (Experimental): an explicit --target polkavm
    # sends a Solidity contract/dir to the source-level + PolkaVM-difference +
    # compile-compatibility tools and skips EVM-bytecode tools. Without the flag,
    # the EVM path below is unchanged.
    if target.lower() == "polkavm":
        _run_polkavm_scan(
            contract,
            output=output,
            quiet=quiet,
            verbose=verbose,
            ci=ci,
            recursive=recursive,
            min_confidence=min_confidence,
            fail_on_confidence=fail_on_confidence,
            verify_fp=verify_fp,
            verify_model=verify_model,
            rank=rank,
            acceptance_provider=acceptance_provider,
            baseline_path=baseline_path,
            fail_on_new=fail_on_new,
            annotate=annotate,
            notify_url=notify_url,
            slack_url=slack_url,
            notify_min_severity=notify_min_severity,
        )
        return

    # -------------------------------------------------------------------------
    # Cairo / Starknet routing: a .cairo file or a Cairo/Scarb project goes to
    # the Caracal + pattern adapters instead of the Solidity path. Detected
    # before the EVM branches so the .sol glob and single-file flow are left
    # exactly as they were for Solidity inputs.
    # -------------------------------------------------------------------------
    if _is_cairo_target(contract_path):
        _run_cairo_scan(
            contract,
            output=output,
            quiet=quiet,
            verbose=verbose,
            ci=ci,
            min_confidence=min_confidence,
            fail_on_confidence=fail_on_confidence,
            verify_fp=verify_fp,
            verify_model=verify_model,
            rank=rank,
            acceptance_provider=acceptance_provider,
            baseline_path=baseline_path,
            fail_on_new=fail_on_new,
            annotate=annotate,
            notify_url=notify_url,
            slack_url=slack_url,
            notify_min_severity=notify_min_severity,
        )
        return

    # -------------------------------------------------------------------------
    # Solana / Anchor routing (Beta): an Anchor/Solana .rs file or
    # project goes to the Radar + pattern adapters. Detected before the EVM
    # branches; a mixed tree with .sol sources stays on the EVM path.
    # -------------------------------------------------------------------------
    if _is_solana_target(contract_path):
        _run_solana_scan(
            contract,
            output=output,
            quiet=quiet,
            verbose=verbose,
            ci=ci,
            min_confidence=min_confidence,
            fail_on_confidence=fail_on_confidence,
            verify_fp=verify_fp,
            verify_model=verify_model,
            rank=rank,
            acceptance_provider=acceptance_provider,
            baseline_path=baseline_path,
            fail_on_new=fail_on_new,
            annotate=annotate,
            notify_url=notify_url,
            slack_url=slack_url,
            notify_min_severity=notify_min_severity,
        )
        return

    if profile_config and _profile_uses_agentic_path(profile_config):
        if contract_path.is_dir():
            error("Agentic scan profiles currently require a single Solidity file")
            sys.exit(1)
        _run_agentic_scan_profile(
            profile or "",
            profile_config,
            contract,
            output=output,
            quiet=quiet,
            verbose=verbose,
            ci=ci,
            min_confidence=min_confidence,
            fail_on_confidence=fail_on_confidence,
            verify_fp=verify_fp,
            verify_model=verify_model,
            rank=rank,
            acceptance_provider=acceptance_provider,
            baseline_path=baseline_path,
            fail_on_new=fail_on_new,
            annotate=annotate,
            notify_url=notify_url,
            slack_url=slack_url,
            notify_min_severity=notify_min_severity,
        )
        return

    # -------------------------------------------------------------------------
    # Directory mode: collect all .sol files and aggregate results
    # -------------------------------------------------------------------------
    if contract_path.is_dir():
        glob_pattern = "**/*.sol" if recursive else "*.sol"
        sol_files = sorted(contract_path.glob(glob_pattern))

        if not sol_files:
            error(f"No .sol files found in {contract}" + (" (recursively)" if recursive else ""))
            sys.exit(1)

        if not quiet:
            print_banner()
            info(f"Scanning directory: {contract}")
            info(f"Found {len(sol_files)} Solidity file(s)")
            info(f"Tools: {', '.join(profile_tools)}")

        all_results: list[dict[str, Any]] = []
        for sol_file in sol_files:
            if not quiet:
                info(f"  → {sol_file.name}")
            _scan_single_file(
                str(sol_file),
                all_results,
                quiet=quiet,
                llm_enhance=llm_enhance,
                tools=profile_tools,
            )

        # Tag each finding with its source file
        for result in all_results:
            for finding in result.get("findings", []):
                finding.setdefault("file", result.get("contract", str(contract)))

        # FP filter across all aggregated results (per-file code context)
        if fp_strictness.lower() != "off":
            try:
                from miesc.ml.fp_filter import FalsePositiveFilter

                fp_filter = FalsePositiveFilter(strictness=fp_strictness.lower(), use_rag=False)
                filtered_count = 0
                for result in all_results:
                    file_path = result.get("contract", "")
                    try:
                        code = Path(file_path).read_text(encoding="utf-8") if file_path else ""
                    except Exception:
                        code = ""
                    kept = []
                    for finding in result.get("findings", []):
                        fr = fp_filter.filter_finding(
                            finding, code_context=code, file_path=file_path
                        )
                        if not fr.is_likely_fp:
                            kept.append(finding)
                        else:
                            filtered_count += 1
                    result["findings"] = kept
                if not quiet and filtered_count > 0:
                    info(
                        f"FP filter ({fp_strictness}): removed {filtered_count} likely false positives"
                    )
            except Exception as e:
                if not quiet:
                    info(f"FP filter skipped: {e}")

        # Intelligence engine on aggregated findings
        try:
            from miesc.core.intelligence import enhance_findings

            all_findings_flat: list[dict[str, Any]] = []
            for result in all_results:
                for f in result.get("findings", []):
                    f.setdefault("tool", result.get("tool", "unknown"))
                    all_findings_flat.append(f)
            if all_findings_flat:
                enhanced = enhance_findings(
                    all_findings_flat,
                    source_code="",
                    file_path=str(contract),
                )
                non_suppressed = [f for f in enhanced if not f.get("fp_suppressed")]
                suppressed_count = sum(1 for f in enhanced if f.get("fp_suppressed"))
                # Keep the per-tool records (minus findings) as single-file mode does:
                # the report's tool coverage, `tools`/`tools_failed` and the
                # provenance block (tool versions, solc per file) read them.
                tool_metadata = [
                    {k: v for k, v in r.items() if k != "findings"} for r in all_results
                ]
                all_results = tool_metadata + [
                    {"tool": "miesc-intelligence", "status": "success", "findings": non_suppressed}
                ]
                if not quiet and suppressed_count > 0:
                    info(
                        f"Intelligence engine: suppressed {suppressed_count} likely false positives"
                    )
                if not quiet and len(non_suppressed) < len(all_findings_flat):
                    deduped = len(all_findings_flat) - len(enhanced)
                    if deduped > 0:
                        info(
                            f"Intelligence engine: merged {deduped} duplicate findings across tools"
                        )
        except Exception as e:
            if not quiet:
                info(f"Intelligence engine skipped: {e}")

        # Frontier LLM in directory mode: concatenate top source files
        if frontier_model:
            try:
                from miesc.adapters.frontier_llm_adapter import FrontierLLMAdapter
                from miesc.core.tool_protocol import ToolStatus

                choice = resolve_model(frontier_model)
                assert choice is not None  # validated by the option callback
                provider, model_id = choice.provider.name, choice.model
                adapter = FrontierLLMAdapter(provider=provider, model=model_id)

                if adapter.is_available() == ToolStatus.AVAILABLE:
                    if not quiet:
                        info(f"Running frontier LLM on directory ({frontier_model})...")
                    # Concat top source files up to 100KB
                    import tempfile as _tf

                    impl_files = [f for f in sol_files if not f.name.startswith("I")]
                    if not impl_files:
                        impl_files = list(sol_files)
                    impl_files.sort(key=lambda f: f.stat().st_size, reverse=True)

                    concat = _tf.NamedTemporaryFile(suffix=".sol", delete=False, mode="w")
                    total_written = 0
                    for sf in impl_files:
                        content = sf.read_text(encoding="utf-8")
                        if total_written + len(content) > 100_000 and total_written > 0:
                            break
                        concat.write(f"// ===== FILE: {sf.name} =====\n{content}\n\n")
                        total_written += len(content)
                    concat.close()

                    kwargs: dict[str, Any] = {"model": model_id} if model_id else {}
                    if deep:
                        kwargs["deep"] = True
                    if llm_timeout:
                        kwargs["timeout"] = llm_timeout
                    frontier_result = adapter.analyze(concat.name, **kwargs)
                    Path(concat.name).unlink(missing_ok=True)

                    if frontier_result.get("status") == "success":
                        frontier_findings = frontier_result.get("findings", [])
                        if not quiet:
                            info(f"Frontier LLM found {len(frontier_findings)} findings")
                        all_results.append(frontier_result)
            except Exception as e:
                if not quiet:
                    info(f"Frontier LLM skipped: {e}")

        _display_and_save(
            all_results,
            contract=str(contract),
            llm_used=bool(llm_enhance or frontier_model),
            output=output,
            quiet=quiet,
            verbose=verbose,
            ci=ci,
            min_confidence=min_confidence,
            fail_on_confidence=fail_on_confidence,
            verify_fp=verify_fp,
            verify_model=verify_model,
            rank=rank,
            acceptance_provider=acceptance_provider,
            baseline_path=baseline_path,
            fail_on_new=fail_on_new,
            annotate=annotate,
            notify_url=notify_url,
            slack_url=slack_url,
            notify_min_severity=notify_min_severity,
        )
        return

    # -------------------------------------------------------------------------
    # Single-file mode (original behavior — unchanged)
    # -------------------------------------------------------------------------
    if not quiet:
        print_banner()
        info(f"Scanning {contract}")
        info(f"Tools: {', '.join(profile_tools)}")

    # Pre-flight: warn if the contract has obvious syntax errors
    _preflight_syntax_check(contract, quiet)

    all_results = []

    if RICH_AVAILABLE and not quiet:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        ) as progress:
            task = progress.add_task(
                f"Running {len(profile_tools)} tools in parallel...",
                total=len(profile_tools),
            )

            from concurrent.futures import ThreadPoolExecutor, as_completed

            with ThreadPoolExecutor(
                max_workers=get_max_workers(default=len(profile_tools))
            ) as pool:
                futures = {
                    pool.submit(run_tool, tool, contract, 300, llm_enhance=llm_enhance): tool
                    for tool in profile_tools
                }
                for future in as_completed(futures):
                    tool = futures[future]
                    try:
                        tool_result = future.result()
                        all_results.append(tool_result)
                    except Exception as e:
                        all_results.append(
                            {"tool": tool, "status": "error", "error": str(e), "findings": []}
                        )
                    progress.update(task, description=f"Done: {tool}")
                    progress.advance(task)
    else:
        from concurrent.futures import ThreadPoolExecutor, as_completed

        if not quiet:
            info(f"Running {len(profile_tools)} tools in parallel...")
        with ThreadPoolExecutor(max_workers=get_max_workers(default=len(profile_tools))) as pool:
            futures = {pool.submit(run_tool, tool, contract, 300): tool for tool in profile_tools}
            for future in as_completed(futures):
                try:
                    all_results.append(future.result())
                except Exception as e:
                    all_results.append(
                        {
                            "tool": futures[future],
                            "status": "error",
                            "error": str(e),
                            "findings": [],
                        }
                    )

    # Source-level access-control safety net (single-file mode): fires even when
    # Slither/Aderyn fail to compile the contract. Findings are reconciled by the
    # intelligence engine (dedup + FP suppression) before reaching the report.
    # Only surfaced when it actually contributes.
    ac_result = run_access_control_semantic(contract)
    if ac_result is not None and ac_result["findings"]:
        all_results.append(ac_result)

    # Apply FP filter based on strictness (v5.1.2+)
    if fp_strictness.lower() != "off":
        try:
            from miesc.ml.fp_filter import FalsePositiveFilter

            with open(contract, encoding="utf-8") as contract_handle:
                code = contract_handle.read()
            fp_filter = FalsePositiveFilter(strictness=fp_strictness.lower(), use_rag=False)
            filtered_count = 0
            for result in all_results:
                kept = []
                for finding in result.get("findings", []):
                    fr = fp_filter.filter_finding(finding, code_context=code, file_path=contract)
                    if not fr.is_likely_fp:
                        kept.append(finding)
                    else:
                        filtered_count += 1
                result["findings"] = kept
            if not quiet and filtered_count > 0:
                info(
                    f"FP filter ({fp_strictness}): removed {filtered_count} likely false positives"
                )
        except Exception as e:
            if not quiet:
                info(f"FP filter skipped: {e}")

    # Ensemble mode: run multiple providers and merge findings
    if ensemble:
        frontier_model = None  # ensemble handles its own providers
        try:
            from miesc.adapters.frontier_llm_adapter import FrontierLLMAdapter
            from miesc.core.tool_protocol import ToolStatus

            ensemble_providers = [
                ("anthropic", "claude-sonnet-4-6", "Claude"),
                ("openai", "gpt-4o", "GPT-4o"),
                ("ollama", "qwen2.5-coder:32b", "Ollama"),
            ]
            ensemble_findings = []
            seen_keys = set()

            for provider, model_id, label in ensemble_providers:
                adapter = FrontierLLMAdapter(provider=provider)
                if adapter.is_available() != ToolStatus.AVAILABLE:
                    if not quiet:
                        info(f"  Ensemble: {label} not available, skipping")
                    continue
                if not quiet:
                    info(f"  Ensemble: running {label} ({model_id})...")
                try:
                    ensemble_kwargs: dict[str, Any] = {"model": model_id}
                    if llm_timeout:
                        ensemble_kwargs["timeout"] = llm_timeout
                    result = adapter.analyze(str(contract), **ensemble_kwargs)
                    if result.get("status") == "success":
                        for f in result.get("findings", []):
                            key = (
                                (f.get("type") or f.get("title") or "").lower()[:30],
                                (
                                    f.get("location", {}).get("function", "")
                                    if isinstance(f.get("location"), dict)
                                    else ""
                                ).lower(),
                            )
                            if key not in seen_keys:
                                seen_keys.add(key)
                                f["ensemble_source"] = label
                                ensemble_findings.append(f)
                        if not quiet:
                            info(
                                f"  Ensemble: {label} found {len(result.get('findings', []))} findings"
                            )
                except Exception as e:
                    if not quiet:
                        info(f"  Ensemble: {label} failed: {e}")

            if ensemble_findings:
                all_results.append(
                    {
                        "tool": "frontier-ensemble",
                        "status": "success",
                        "findings": ensemble_findings,
                    }
                )
                if not quiet:
                    info(
                        f"Ensemble: {len(ensemble_findings)} unique findings from {len(ensemble_providers)} providers"
                    )
        except Exception as e:
            if not quiet:
                info(f"Ensemble skipped: {e}")

    # Frontier LLM analysis (opt-in via --model claude/gpt)
    if frontier_model:
        try:
            from miesc.adapters.frontier_llm_adapter import FrontierLLMAdapter

            choice = resolve_model(frontier_model)
            assert choice is not None  # validated by the option callback
            provider, model_id = choice.provider.name, choice.model
            adapter = FrontierLLMAdapter(provider=provider, model=model_id)

            if (
                adapter.is_available()
                == __import__(
                    "miesc.core.tool_protocol", fromlist=["ToolStatus"]
                ).ToolStatus.AVAILABLE
            ):
                if not quiet:
                    info(f"Running frontier LLM analysis ({frontier_model})...")
                kwargs = {"model": model_id} if model_id else {}
                if deep:
                    kwargs["deep"] = True
                if llm_timeout:
                    kwargs["timeout"] = llm_timeout
                frontier_result = adapter.analyze(str(contract), **kwargs)
                if frontier_result.get("status") == "success":
                    frontier_findings = frontier_result.get("findings", [])
                    if not quiet:
                        info(f"Frontier LLM found {len(frontier_findings)} findings")
                    all_results.append(frontier_result)
                elif not quiet:
                    warning(f"Frontier LLM error: {frontier_result.get('error', 'unknown')}")
            elif not quiet:
                warning(
                    "Frontier LLM not available — check API key "
                    "(ANTHROPIC_API_KEY or OPENAI_API_KEY)"
                )
        except Exception as e:
            if not quiet:
                info(f"Frontier LLM skipped: {e}")

    # v5.2.0: Intelligence engine — cross-tool scoring, semantic dedup,
    # zero-recall pattern detection, context-aware FP suppression,
    # LLM↔static cross-validation, severity calibration.
    try:
        from miesc.core.intelligence import enhance_findings

        all_findings_flat = []
        for result in all_results:
            for f in result.get("findings", []):
                f.setdefault("tool", result.get("tool", "unknown"))
                all_findings_flat.append(f)
        if all_findings_flat:
            try:
                code_text = Path(contract).read_text(encoding="utf-8")
            except Exception:
                code_text = ""
            enhanced = enhance_findings(
                all_findings_flat, source_code=code_text, file_path=str(contract)
            )
            non_suppressed = [f for f in enhanced if not f.get("fp_suppressed")]
            suppressed_count = sum(1 for f in enhanced if f.get("fp_suppressed"))
            # Preserve per-tool metadata (without findings) for report layer coverage,
            # then add the consolidated intelligence result with all enhanced findings.
            tool_metadata = [{k: v for k, v in r.items() if k != "findings"} for r in all_results]
            all_results = tool_metadata + [
                {"tool": "miesc-intelligence", "status": "success", "findings": non_suppressed}
            ]
            if not quiet and suppressed_count > 0:
                info(f"Intelligence engine: suppressed {suppressed_count} likely false positives")
            if not quiet and len(non_suppressed) < len(all_findings_flat):
                deduped = len(all_findings_flat) - len(enhanced)
                if deduped > 0:
                    info(f"Intelligence engine: merged {deduped} duplicate findings across tools")
    except Exception as e:
        if not quiet:
            info(f"Intelligence engine skipped: {e}")

    # LLM enhancement: call Ollama to add plain-English interpretation
    # to the top critical/high findings (opt-in via --llm-enhance)
    if llm_enhance:
        try:
            from miesc.reports.llm_interpreter import LLMReportInterpreter

            interp = LLMReportInterpreter()
            if interp.is_available():
                if not quiet:
                    info("Enhancing top findings with LLM insights (Ollama)...")
                try:
                    code_text = Path(contract).read_text(encoding="utf-8")
                except Exception:
                    code_text = ""
                critical_high = []
                for r in all_results:
                    for f in r.get("findings", []):
                        sev = (f.get("severity") or "").upper()
                        if sev in ("CRITICAL", "HIGH"):
                            critical_high.append(f)
                if critical_high:
                    interpretations = interp.interpret_critical_findings(
                        critical_high, contract_code=code_text
                    )
                    for interp_dict in interpretations:
                        title = interp_dict.get("title", "")
                        llm_text = interp_dict.get("llm_interpretation", "")
                        if not llm_text:
                            continue
                        for f in critical_high:
                            f_title = f.get("type") or f.get("title") or ""
                            if f_title.lower() == title.lower():
                                f["llm_interpretation"] = llm_text
                                break
                    enhanced_count = sum(1 for f in critical_high if f.get("llm_interpretation"))
                    if not quiet:
                        info(f"LLM insights added to {enhanced_count} critical/high findings")
            elif not quiet:
                warning("LLM enhance: Ollama not available at localhost:11434")
        except Exception as e:
            if not quiet:
                info(f"LLM enhance skipped: {e}")

    _display_and_save(
        all_results,
        contract=str(contract),
        llm_used=bool(llm_enhance or frontier_model),
        output=output,
        quiet=quiet,
        verbose=verbose,
        ci=ci,
        min_confidence=min_confidence,
        fail_on_confidence=fail_on_confidence,
        verify_fp=verify_fp,
        verify_model=verify_model,
        rank=rank,
        acceptance_provider=acceptance_provider,
        baseline_path=baseline_path,
        fail_on_new=fail_on_new,
        annotate=annotate,
        notify_url=notify_url,
        slack_url=slack_url,
        notify_min_severity=notify_min_severity,
    )


def _run_polkavm_scan(
    contract: str,
    *,
    output: str | None,
    quiet: bool,
    verbose: bool,
    ci: bool,
    recursive: bool = False,
    min_confidence: float = 0.0,
    fail_on_confidence: float = 0.0,
    verify_fp: bool = False,
    verify_model: str | None = None,
    rank: bool = False,
    acceptance_provider: str = "none",
    baseline_path: str | None = None,
    fail_on_new: bool = False,
    annotate: str | None = None,
    notify_url: str | None = None,
    slack_url: str | None = None,
    notify_min_severity: str = "low",
) -> None:
    """Scan a Solidity contract/dir as a PolkaVM / pallet-revive target.

    Runs POLKAVM_TOOLS (the Solidity source-level tools that apply to the .sol
    source, plus the built-in ``polkavm_diff`` difference-with-EVM checks and the
    ``polkavm_resolc`` compile-compatibility checks). EVM
    bytecode/symbolic/fuzzing tools are not in that set, so they never run here —
    the compiled target is PolkaVM (RISC-V), not EVM. Results flow through the
    shared display/report path (confidence, SARIF-capable exporters, CI gate).
    """
    from miesc.cli.constants import POLKAVM_TOOLS

    cpath = Path(contract)
    if cpath.is_dir():
        glob_pattern = "**/*.sol" if recursive else "*.sol"
        sol_files = sorted(cpath.glob(glob_pattern))
        if not sol_files:
            error(f"No .sol files found in {contract}" + (" (recursively)" if recursive else ""))
            sys.exit(1)
    else:
        sol_files = [cpath]

    if not quiet:
        print_banner()
        info(f"Scanning {contract}")
        info(
            "Route: PolkaVM / pallet-revive (Experimental) — "
            "Solidity source + difference + compile-compatibility checks"
        )
        info(f"Tools: {', '.join(POLKAVM_TOOLS)}  (EVM-bytecode/symbolic/fuzzing tools skipped)")

    all_results: list[dict[str, Any]] = []
    for sol_file in sol_files:
        if not quiet and cpath.is_dir():
            info(f"  → {sol_file.name}")
        for tool in POLKAVM_TOOLS:
            result = run_tool(tool, str(sol_file), 300)
            result["contract"] = str(sol_file)
            for finding in result.get("findings", []):
                finding.setdefault("file", str(sol_file))
            all_results.append(result)

    # Intelligence engine: cross-tool semantic dedup + confidence calibration,
    # same as the EVM path. This is what makes the source-level tools and the
    # polkavm_diff checks corroborate (e.g. Slither 'weak-prng' and
    # 'polkavm-predictable-prevrandao' on the same spot) instead of just coexisting.
    try:
        from miesc.core.intelligence import enhance_findings

        flat: list[dict[str, Any]] = []
        for result in all_results:
            for finding in result.get("findings", []):
                finding.setdefault("tool", result.get("tool", "unknown"))
                flat.append(finding)
        if flat:
            enhanced = enhance_findings(flat, source_code="", file_path=str(contract))
            non_suppressed = [f for f in enhanced if not f.get("fp_suppressed")]
            tool_metadata = [{k: v for k, v in r.items() if k != "findings"} for r in all_results]
            all_results = tool_metadata + [
                {"tool": "miesc-intelligence", "status": "success", "findings": non_suppressed}
            ]
    except Exception as exc:  # noqa: BLE001 — best-effort, never breaks the scan
        if not quiet:
            info(f"Intelligence engine skipped: {exc}")

    _display_and_save(
        all_results,
        contract=str(contract),
        llm_used=False,
        output=output,
        quiet=quiet,
        verbose=verbose,
        ci=ci,
        min_confidence=min_confidence,
        fail_on_confidence=fail_on_confidence,
        verify_fp=verify_fp,
        verify_model=verify_model,
        rank=rank,
        acceptance_provider=acceptance_provider,
        baseline_path=baseline_path,
        fail_on_new=fail_on_new,
        annotate=annotate,
        notify_url=notify_url,
        slack_url=slack_url,
        notify_min_severity=notify_min_severity,
    )


def _preflight_syntax_check(contract: str, quiet: bool) -> None:
    """Warn the user if the Solidity file has syntax errors.

    Runs ``solc --stop-after parsing`` if solc is available. Never blocks
    the scan — this is advisory only.
    """
    import subprocess as _sp

    # Find solc: prefer solc-select artifact, then PATH
    from pathlib import Path as _Path

    solc = None
    # Try solc-select first
    global_ver = _Path.home() / ".solc-select" / "global-version"
    if global_ver.exists():
        ver = global_ver.read_text().strip()
        candidate = _Path.home() / ".solc-select" / "artifacts" / f"solc-{ver}" / f"solc-{ver}"
        if candidate.exists():
            solc = str(candidate)
    if not solc:
        import shutil

        solc = shutil.which("solc")
    if not solc:
        return

    try:
        result = _sp.run(
            [solc, "--stop-after", "parsing", contract],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0 and not quiet:
            warning("Contract has syntax errors — analysis may be incomplete:")
            for line in result.stderr.strip().splitlines()[:5]:
                info(f"  {line}")
    except Exception:
        pass  # solc not usable — skip silently


# =============================================================================
# Private helpers
# =============================================================================


def _get_scan_profile(profile_name: str | None) -> dict[str, Any] | None:
    if not profile_name:
        return None
    profile = get_profile(profile_name)
    if not profile:
        raise click.ClickException(f"Profile '{profile_name}' not found")
    return profile


def _profile_uses_agentic_path(profile: dict[str, Any]) -> bool:
    return bool(
        profile.get("agentic_ensemble")
        or profile.get("enable_agentic_invariants")
        or profile.get("enable_advisory_plans")
    )


def _profile_tools(profile: dict[str, Any] | None) -> list[str]:
    if not profile:
        return list(QUICK_TOOLS)
    tools = profile.get("tools", QUICK_TOOLS)
    if isinstance(tools, list) and tools:
        return [str(tool) for tool in tools]
    return list(QUICK_TOOLS)


def _is_cairo_target(path: Path) -> bool:
    """True when the scan target is Cairo/Starknet rather than Solidity.

    A single ``.cairo`` file, a directory with a ``Scarb.toml``, or a directory
    that holds ``.cairo`` sources and no ``.sol`` (a mixed directory stays on the
    EVM path so Solidity scanning is never hijacked).
    """
    if path.is_file():
        return path.suffix == ".cairo"
    if path.is_dir():
        if (path / "Scarb.toml").is_file():
            return True
        # Check .sol first and short-circuit: on a Solidity repo `any(**/*.sol)`
        # stops at the first match, so the common EVM directory scan does NOT
        # walk the whole tree looking for .cairo (a mixed tree also stays EVM).
        if any(path.glob("**/*.sol")):
            return False
        return any(path.glob("**/*.cairo"))
    return False


# Which pattern-adapter classes describe the same issue as which Caracal detectors.
# The canonical category is too coarse for this: ACCESS_CONTROL, for instance, holds
# both "caller used without validation" and "constructor accepts a zero owner".
_CAIRO_SAME_ISSUE: dict[str, frozenset[str]] = {
    "felt_overflow": frozenset({"felt252-unsafe-arithmetic"}),
    "l1_l2_message": frozenset({"unchecked-l1-handler-from"}),
    "unchecked_l1_call": frozenset({"unchecked-l1-message", "controlled-l1-message"}),
    "proxy_upgrade": frozenset({"unprotected-replace-class", "controlled-replace-class"}),
    "reentrancy": frozenset({"reentrancy", "read-only-reentrancy"}),
}


def _finding_basename(finding: dict[str, Any]) -> str:
    """File name of a finding. Caracal emits relative paths and the pattern
    adapter full ones, so only the basename matches between the two."""
    loc = finding.get("location")
    raw = loc.get("file") if isinstance(loc, dict) else None
    raw = raw or finding.get("file") or ""
    return Path(str(raw)).name if raw else ""


def _cairo_corroborate(all_results: list[dict[str, Any]]) -> int:
    """Raise confidence on Cairo findings reported by BOTH tools.

    Two findings agree when they are in the same file and describe the same issue
    (``_CAIRO_SAME_ISSUE``); lines seldom coincide. Each one records
    ``cross_tool_corroborated`` and gains +0.15 confidence (capped at 0.99).
    Returns how many were boosted. EVM findings are never touched.
    """
    findings = [f for r in all_results for f in r.get("findings", [])]
    boosted: dict[int, dict[str, Any]] = {}
    for pattern, matches in _cairo_pairs(findings):
        for finding in [pattern, *matches]:
            boosted[id(finding)] = finding
    # Pairs in the same function were already folded by the intelligence engine.
    for finding in findings:
        if {"cairo", "caracal"} <= set(finding.get("confirming_tools") or []):
            boosted[id(finding)] = finding
    for finding in boosted.values():
        finding["cross_tool_corroborated"] = ["cairo", "caracal"]
        conf = finding.get("confidence")
        if isinstance(conf, (int, float)):
            finding["confidence"] = round(min(0.99, float(conf) + 0.15), 4)
    return len(boosted)


def _cairo_pairs(
    findings: list[dict[str, Any]],
) -> list[tuple[dict[str, Any], list[dict[str, Any]]]]:
    """Each pattern finding with the Caracal findings that report the same issue."""
    pairs = []
    for pattern in findings:
        same = _CAIRO_SAME_ISSUE.get(str(pattern.get("type")))
        name = _finding_basename(pattern)
        if pattern.get("tool") != "cairo" or not same or not name:
            continue
        matches = [
            f
            for f in findings
            if f.get("tool") == "caracal" and f.get("type") in same and _finding_basename(f) == name
        ]
        if matches:
            pairs.append((pattern, matches))
    return pairs


def _cairo_merge(all_results: list[dict[str, Any]]) -> int:
    """Fold each corroborated pattern finding into its Caracal counterpart.

    The Caracal finding (semantic) is kept and the pattern one is recorded under
    ``merged_findings``, so no location is lost. The higher severity of the two
    wins: merging must never turn a failing CI gate into a passing one.
    Returns how many findings were folded.
    """
    order = ["info", "low", "medium", "high", "critical"]

    def rank(finding: dict[str, Any]) -> int:
        sev = str(finding.get("severity", "")).lower()
        return order.index(sev) if sev in order else 0

    def line(finding: dict[str, Any]) -> int:
        loc = finding.get("location")
        return int(loc.get("line") or 0) if isinstance(loc, dict) else 0

    folded: set[int] = set()
    for pattern, matches in _cairo_pairs([f for r in all_results for f in r.get("findings", [])]):
        keep = min(matches, key=lambda f: abs(line(f) - line(pattern)))
        keep.setdefault("merged_findings", []).append(
            {k: pattern.get(k) for k in ("tool", "type", "severity", "location", "message")}
        )
        keep["confirming_tools"] = ["cairo", "caracal"]
        keep["tool_count"] = 2
        if rank(pattern) > rank(keep):
            keep["severity"] = pattern["severity"]
        folded.add(id(pattern))
    for result in all_results:
        if result.get("findings"):
            result["findings"] = [f for f in result["findings"] if id(f) not in folded]
    return len(folded)


def _run_cairo_scan(
    contract: str,
    *,
    output: str | None,
    quiet: bool,
    verbose: bool,
    ci: bool,
    min_confidence: float,
    fail_on_confidence: float,
    verify_fp: bool,
    verify_model: str | None,
    rank: bool,
    acceptance_provider: str,
    baseline_path: str | None,
    fail_on_new: bool,
    annotate: str | None,
    notify_url: str | None,
    slack_url: str | None,
    notify_min_severity: str,
) -> None:
    """Scan a Cairo/Starknet target with the Caracal + pattern adapters.

    Runs ``CAIRO_TOOLS`` (caracal + the built-in cairo pattern analyzer), then
    reconciles their findings through the same intelligence engine the EVM path
    uses (cross-tool dedup + FP suppression; a class flagged by both tools gains
    cross-tool confidence), and reports via the shared ``_display_and_save``.
    """
    path = Path(contract)

    # Caracal analyzes a single file or a whole Scarb project; a loose directory
    # of .cairo files is analyzed file by file.
    if path.is_file() or (path / "Scarb.toml").is_file():
        targets = [path]
    else:
        targets = sorted(path.glob("**/*.cairo"))

    if not targets:
        error(f"No Cairo sources found in {contract}")
        sys.exit(1)

    if not quiet:
        print_banner()
        info(f"Scanning Cairo/Starknet target: {contract}")
        info(f"Tools: {', '.join(CAIRO_TOOLS)}")

    all_results: list[dict[str, Any]] = []
    for target in targets:
        if not quiet and len(targets) > 1:
            info(f"  → {target}")
        for tool in CAIRO_TOOLS:
            result = run_tool(tool, str(target), 300)
            result.setdefault("contract", str(target))
            all_results.append(result)

    # Honest-error surfacing: Caracal is the primary (semantic) Cairo analyzer;
    # the pattern adapter always "succeeds". If Caracal errored or was skipped
    # (not installed, compile failure, panic), say so loudly — a "0 findings"
    # result from the pattern adapter alone must NOT be read as "clean".
    # Printed even with --quiet, and passed on so the summary and --ci honor it.
    caracal_failed = [
        r for r in all_results if r.get("tool") == "caracal" and r.get("status") != "success"
    ]
    incomplete = None
    if caracal_failed:
        reasons = "; ".join(
            f"{Path(str(r.get('contract'))).resolve().name}: {r.get('error') or r.get('reason') or '?'}"
            for r in caracal_failed[:5]
        )
        if len(caracal_failed) > 5:
            reasons += f"; and {len(caracal_failed) - 5} more"
        incomplete = (
            f"Caracal (primary Cairo analyzer) did not analyze {len(caracal_failed)} of "
            f"{len(targets)} target(s) ({reasons})"
        )
        warning(
            f"{incomplete}. Those targets were checked by the pattern adapter only, so "
            "'0 findings' does NOT mean they are clean. If Caracal is missing, run "
            "'miesc tools install caracal' or set CARACAL_BIN."
        )

    # Tag each finding with its source file.
    for result in all_results:
        for finding in result.get("findings", []):
            finding.setdefault("file", result.get("contract", str(contract)))

    # Intelligence engine: cross-tool dedup/correlation (Caracal <-> pattern).
    # Cairo sources are not concatenated for source_code (the EVM FP heuristics
    # are Solidity-specific); dedup keys off the shared canonical category.
    try:
        from miesc.core.intelligence import enhance_findings

        all_flat: list[dict[str, Any]] = []
        for result in all_results:
            for finding in result.get("findings", []):
                finding.setdefault("tool", result.get("tool", "unknown"))
                all_flat.append(finding)
        if all_flat:
            enhanced = enhance_findings(all_flat, source_code="", file_path=str(contract))
            non_suppressed = [f for f in enhanced if not f.get("fp_suppressed")]
            suppressed_count = sum(1 for f in enhanced if f.get("fp_suppressed"))
            tool_metadata = [{k: v for k, v in r.items() if k != "findings"} for r in all_results]
            all_results = tool_metadata + [
                {"tool": "miesc-intelligence", "status": "success", "findings": non_suppressed}
            ]
            if not quiet and suppressed_count > 0:
                info(f"Intelligence engine: suppressed {suppressed_count} likely false positives")
            if not quiet and len(enhanced) < len(all_flat):
                info(
                    f"Intelligence engine: merged {len(all_flat) - len(enhanced)} "
                    "duplicate finding(s) across tools"
                )
    except Exception as exc:  # noqa: BLE001 - never break the scan on the enhancer
        if not quiet:
            info(f"Intelligence engine skipped: {exc}")

    # Cairo cross-tool corroboration runs inside _display_and_save, AFTER its
    # confidence annotation (which would otherwise overwrite the boost).

    _display_and_save(
        all_results,
        contract=str(contract),
        llm_used=False,
        output=output,
        quiet=quiet,
        verbose=verbose,
        ci=ci,
        min_confidence=min_confidence,
        fail_on_confidence=fail_on_confidence,
        verify_fp=verify_fp,
        verify_model=verify_model,
        rank=rank,
        acceptance_provider=acceptance_provider,
        baseline_path=baseline_path,
        fail_on_new=fail_on_new,
        annotate=annotate,
        notify_url=notify_url,
        slack_url=slack_url,
        notify_min_severity=notify_min_severity,
        incomplete=incomplete,
    )


def _is_solana_target(path: Path) -> bool:
    """True when the scan target is a Solana/Anchor program (see
    :func:`miesc.adapters.solana_adapter.is_solana_target`)."""
    try:
        from miesc.adapters.solana_adapter import is_solana_target
    except Exception:  # noqa: BLE001 - never break routing on an import problem
        return False
    return is_solana_target(path)


def _solana_corroborate(all_results: list[dict[str, Any]]) -> int:
    """Raise confidence on Solana findings corroborated by BOTH tools.

    Keys on (file basename, ``solana_class``): Radar and the pattern adapter tag
    findings with the same fine-grained Solana class (missing signer, arbitrary
    CPI, ...) but seldom on the same line. For each such finding, records
    ``cross_tool_corroborated`` and bumps ``confidence`` by +0.15 (capped at
    0.99). Returns how many findings were boosted. Findings without a
    ``solana_class`` (every EVM finding) are never touched.
    """

    def _key(finding: dict[str, Any]) -> tuple[str, str] | None:
        sclass = finding.get("solana_class")
        if not sclass:
            return None
        loc = finding.get("location")
        raw = str(loc.get("file", "")) if isinstance(loc, dict) else ""
        raw = raw or str(finding.get("file", ""))
        return (Path(raw).name if raw else "", str(sclass))

    tools_by_key: dict[tuple[str, str], set[str]] = {}
    for result in all_results:
        for finding in result.get("findings", []):
            key = _key(finding)
            if key is not None:
                tools_by_key.setdefault(key, set()).add(
                    str(finding.get("tool") or result.get("tool", "?"))
                )

    boosted = 0
    for result in all_results:
        for finding in result.get("findings", []):
            key = _key(finding)
            if key is None:
                continue
            tools = tools_by_key.get(key, set())
            if {"radar", "solana"} <= tools:
                finding["cross_tool_corroborated"] = sorted(tools)
                conf = finding.get("confidence")
                if isinstance(conf, (int, float)):
                    finding["confidence"] = round(min(0.99, float(conf) + 0.15), 4)
                boosted += 1
    return boosted


def _run_solana_scan(
    contract: str,
    *,
    output: str | None,
    quiet: bool,
    verbose: bool,
    ci: bool,
    min_confidence: float,
    fail_on_confidence: float,
    verify_fp: bool,
    verify_model: str | None,
    rank: bool,
    acceptance_provider: str,
    baseline_path: str | None,
    fail_on_new: bool,
    annotate: str | None,
    notify_url: str | None,
    slack_url: str | None,
    notify_min_severity: str,
) -> None:
    """Scan a Solana/Anchor target with the Radar + pattern adapters (Beta).

    Both tools take the whole target (a file or a project directory) in one run.
    Findings are reconciled through the shared intelligence engine and the
    Solana cross-tool corroboration, then reported via ``_display_and_save``.
    """
    if not quiet:
        print_banner()
        info(f"Scanning Solana/Anchor target (Beta): {contract}")
        info(f"Tools: {', '.join(SOLANA_TOOLS)}")

    all_results: list[dict[str, Any]] = []
    for tool in SOLANA_TOOLS:
        result = run_tool(tool, str(contract), 600)
        result.setdefault("contract", str(contract))
        all_results.append(result)

    # Honest-error surfacing: Radar is the primary (AST-based) analyzer; the
    # pattern adapter always "succeeds". If Radar did not run, a "0 findings"
    # result from the pattern adapter alone must NOT be read as "clean".
    radar_records = [r for r in all_results if r.get("tool") == "radar"]
    radar_ok = any(r.get("status") == "success" for r in radar_records)
    if not radar_ok and not quiet:
        reasons = (
            "; ".join(
                f"{r.get('status')}: {r.get('error') or r.get('reason') or '?'}"
                for r in radar_records
            )
            or "radar produced no result"
        )
        warning(
            f"Radar (primary Solana analyzer) did not run successfully ({reasons}). "
            "Findings below are from the pattern adapter only — a '0 findings' result "
            "does NOT mean the program is clean. Install Radar, start Docker, or set RADAR_BIN."
        )

    for result in all_results:
        for finding in result.get("findings", []):
            finding.setdefault("tool", result.get("tool", "unknown"))
            loc = finding.get("location")
            if isinstance(loc, dict) and loc.get("file"):
                finding.setdefault("file", loc["file"])
            else:
                finding.setdefault("file", result.get("contract", str(contract)))

    try:
        from miesc.core.intelligence import enhance_findings

        all_flat: list[dict[str, Any]] = [
            f for result in all_results for f in result.get("findings", [])
        ]
        if all_flat:
            enhanced = enhance_findings(all_flat, source_code="", file_path=str(contract))
            non_suppressed = [f for f in enhanced if not f.get("fp_suppressed")]
            suppressed_count = sum(1 for f in enhanced if f.get("fp_suppressed"))
            tool_metadata = [{k: v for k, v in r.items() if k != "findings"} for r in all_results]
            all_results = tool_metadata + [
                {"tool": "miesc-intelligence", "status": "success", "findings": non_suppressed}
            ]
            if not quiet and suppressed_count > 0:
                info(f"Intelligence engine: suppressed {suppressed_count} likely false positives")
            if not quiet and len(enhanced) < len(all_flat):
                info(
                    f"Intelligence engine: merged {len(all_flat) - len(enhanced)} "
                    "duplicate finding(s) across tools"
                )
    except Exception as exc:  # noqa: BLE001 - never break the scan on the enhancer
        if not quiet:
            info(f"Intelligence engine skipped: {exc}")

    _display_and_save(
        all_results,
        contract=str(contract),
        llm_used=False,
        output=output,
        quiet=quiet,
        verbose=verbose,
        ci=ci,
        min_confidence=min_confidence,
        fail_on_confidence=fail_on_confidence,
        verify_fp=verify_fp,
        verify_model=verify_model,
        rank=rank,
        acceptance_provider=acceptance_provider,
        baseline_path=baseline_path,
        fail_on_new=fail_on_new,
        annotate=annotate,
        notify_url=notify_url,
        slack_url=slack_url,
        notify_min_severity=notify_min_severity,
    )


def _run_agentic_scan_profile(
    profile_name: str,
    profile: dict[str, Any],
    contract: str,
    *,
    output: str | None,
    quiet: bool,
    verbose: bool,
    ci: bool,
    min_confidence: float = 0.0,
    fail_on_confidence: float = 0.0,
    verify_fp: bool = False,
    verify_model: str | None = None,
    rank: bool = False,
    acceptance_provider: str = "none",
    baseline_path: str | None = None,
    fail_on_new: bool = False,
    annotate: str | None = None,
    notify_url: str | None = None,
    slack_url: str | None = None,
    notify_min_severity: str = "low",
) -> None:
    from miesc.agents.deep_audit_agent import DeepAuditAgent, DeepAuditConfig
    from miesc.cli.commands.audit import _apply_deep_profile_config

    if not quiet:
        print_banner()
        info(f"Scanning {contract}")
        info(f"Profile: {profile_name} | {profile.get('description', '')}")
        info("Route: agentic scan profile")

    config = DeepAuditConfig(
        timeout_seconds=int(profile.get("timeout", 600)),
        max_iterations=int(profile.get("max_iterations", 5)),
        enable_llm=bool(profile.get("enable_ai_triage", False)),
        enable_rag=not bool(profile.get("skip_rag", False)),
    )
    config, _profile = _apply_deep_profile_config(config, profile_name)
    result = DeepAuditAgent(config=config).analyze(contract)
    all_results = [
        {
            "tool": "miesc-agentic-scan-profile",
            "status": "success",
            "contract": contract,
            "findings": result.get("findings", []),
            "metadata": result.get("metadata", {}),
        }
    ]
    _display_and_save(
        all_results,
        contract=contract,
        # The agentic profile may or may not reach an LLM (graceful degradation).
        llm_used=None,
        output=output,
        quiet=quiet,
        verbose=verbose,
        ci=ci,
        min_confidence=min_confidence,
        fail_on_confidence=fail_on_confidence,
        verify_fp=verify_fp,
        verify_model=verify_model,
        rank=rank,
        acceptance_provider=acceptance_provider,
        baseline_path=baseline_path,
        fail_on_new=fail_on_new,
        annotate=annotate,
        notify_url=notify_url,
        slack_url=slack_url,
        notify_min_severity=notify_min_severity,
    )


# Minimum confidence for the source-level access-control detector's findings to
# enter the scan pipeline. Drops the broad, noisy ``missing-access-control``
# rule (0.65) while keeping the high-signal privileged-function/uninitialized-
# owner rules (0.80/0.85) that carry the recall win.
_SEMANTIC_MIN_CONFIDENCE = 0.75


def run_access_control_semantic(contract: str) -> dict[str, Any] | None:
    """Run the source-level semantic access-control detector as a scan tool.

    This is a regex/source-level detector (it does not compile the contract), so
    it still fires when Slither/Aderyn fail to parse a contract — old pragmas,
    complex multi-owner proxies (e.g. the Parity wallet), etc. Its findings are
    returned as a normal tool-result and flow through the intelligence engine's
    semantic dedup + context-aware FP suppression + confidence path, so precision
    stays guarded (recall-safe: nothing is force-added to the final report).

    Returns a run_tool-compatible result dict, or ``None`` when the detector or
    the contract source is unavailable.
    """
    try:
        from miesc.ml.classic_patterns import AccessControlSemanticDetector
    except Exception:
        return None
    try:
        source = Path(contract).read_text(encoding="utf-8")
    except Exception:
        return None
    try:
        detector = AccessControlSemanticDetector()
        raw = detector.to_findings(detector.analyze(source))
    except Exception:
        return None
    # Precision guard: keep only high-confidence access-control signals.
    # The broad ``missing-access-control`` rule (any external state-mutating
    # function without a modifier, confidence 0.65) is noisy on token/refund
    # helpers; the ``unprotected-privileged-function`` (0.80) and
    # ``uninitialized-owner`` (0.85) rules carry the real recall (they still
    # recover contracts the external tools fail to compile). Findings then flow
    # through the intelligence engine's dedup + FP suppression as a second gate.
    findings = [f for f in raw if float(f.get("confidence", 0.0)) >= _SEMANTIC_MIN_CONFIDENCE]
    for finding in findings:
        finding["tool"] = "access-control-semantic"
    return {
        "tool": "access-control-semantic",
        "status": "success",
        "findings": findings,
        "execution_time": 0.0,
    }


def _scan_single_file(
    contract: str,
    all_results: list[dict[str, Any]],
    *,
    quiet: bool,
    llm_enhance: bool,
    tools: list[str] | None = None,
) -> None:
    """Run QUICK_TOOLS against a single .sol file and append results to all_results.

    Each result dict is tagged with the originating contract path so that
    directory-mode callers can trace findings back to their source file.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    scan_tools = tools or list(QUICK_TOOLS)
    with ThreadPoolExecutor(max_workers=get_max_workers(default=len(scan_tools))) as pool:
        futures = {
            pool.submit(run_tool, tool, contract, 300, llm_enhance=llm_enhance): tool
            for tool in scan_tools
        }
        for future in as_completed(futures):
            tool = futures[future]
            try:
                result: dict[str, Any] = future.result()
            except Exception as e:
                result = {"tool": tool, "status": "error", "error": str(e), "findings": []}
            result["contract"] = contract
            all_results.append(result)

    # Source-level access-control safety net: fires even when the external tools
    # above fail to compile the contract. Findings are reconciled by the
    # intelligence engine (dedup + FP suppression) before they reach the report.
    # Only surfaced when it actually contributes, so scans with no access-control
    # signal keep their existing tool set.
    ac_result = run_access_control_semantic(contract)
    if ac_result is not None and ac_result["findings"]:
        ac_result["contract"] = contract
        all_results.append(ac_result)


def _apply_verify_fp(
    all_results: list[dict[str, Any]], *, contract: str, model: str | None, quiet: bool
) -> None:
    """Recall-safe benign-context verifier as a post-scan FP filter (mutates findings).

    Drops only findings the contract clearly mitigates (reentrancy guard, onlyOwner,
    Sol>=0.8, SafeERC20, ...); weakly-grounded findings are flagged needs_review and
    KEPT. Rule-only by default; opt-in LLM grounding via `model` (Ollama, with DeepSeek
    API failover). Never drops a real finding on a weak signal.
    """
    try:
        from miesc.ml.benign_context_verifier import apply_to_results
    except Exception as e:  # noqa: BLE001
        if not quiet:
            info(f"verify-fp skipped: {e}")
        return
    dropped_total, flagged_total = apply_to_results(all_results, contract=contract, model=model)
    if not quiet:
        mode = f"LLM {model}" if model else "rule-only"
        info(
            f"verify-fp ({mode}): dropped {dropped_total} benign-context FP(s), "
            f"flagged {flagged_total} for review — real findings kept (recall-safe)"
        )


def _apply_triage_rank(all_results: list[dict[str, Any]], *, contract: str, quiet: bool) -> None:
    """Recall-safe triage: reorder each result's findings by P(real) (most-likely-real first).
    Never drops a finding (recall 1.0). No-ops gracefully if no trained model is present."""
    try:
        from miesc.ml.triage_ranker import rank_results
    except Exception as e:  # noqa: BLE001
        if not quiet:
            info(f"rank skipped: {e}")
        return
    total = rank_results(all_results, contract=contract)
    if not quiet:
        if total < 0:
            info(
                "rank: no triage model — train with scripts/train_triage_model.py (order unchanged)"
            )
        else:
            info(
                f"rank: ordered {total} finding(s) by P(real) — triage, recall-safe (nothing dropped)"
            )


def _apply_reentrancy_triage(
    all_results: list[dict[str, Any]], *, contract: str, quiet: bool
) -> None:
    """Partition reentrancy findings into REVIEW / GUARDED / NOISE — annotate, recall-safe.

    Annotates ``finding['reentrancy_triage']`` (tier / signals / reason / guard) on
    every ``reentrancy-*`` finding and prints a one-line shortlist summary. The scan
    target root is passed so guard evidence can be read from source (a recognized
    nonReentrant with no cross-function reach is demoted to GUARDED; custom mutexes
    are surfaced, never demoted). Never drops or reorders a finding."""
    try:
        from miesc.ml.reentrancy_triage import annotate_results
    except Exception as e:  # noqa: BLE001
        if not quiet:
            info(f"reentrancy triage skipped: {e}")
        return
    counts = annotate_results(all_results, source_root=contract)
    if not quiet and counts["reentrancy_total"] > 0:
        guarded = counts.get("guarded", 0)
        guarded_note = f" / {guarded} GUARDED" if guarded else ""
        info(
            f"reentrancy triage: {counts['reentrancy_total']} finding(s) → "
            f"{counts['review']} REVIEW shortlist{guarded_note} / {counts['noise']} NOISE "
            "— annotated, recall-safe (nothing dropped)"
        )


def _apply_acceptance_ordering(
    all_results: list[dict[str, Any]], *, choice: str, quiet: bool
) -> None:
    """Reorder findings by historical acceptance probability — recall-safe.

    Annotates ``finding['acceptance_prob']`` and orders higher-acceptance
    findings first. Never drops a finding (recall 1.0) and never touches the
    confidence/``--min-confidence`` path. ``choice`` selects the provider:
    'local' (free, offline) or 'bugbounty' (opt-in external). No-ops gracefully
    when the chosen provider is unavailable."""
    try:
        from miesc.core.acceptance_contracts import AcceptancePolicy
        from miesc.core.acceptance_providers import (
            BugBountyIntelligenceProvider,
            LocalAcceptancePatternProvider,
        )
        from miesc.ml.triage_ranker import apply_acceptance_ordering
    except Exception as e:  # noqa: BLE001
        if not quiet:
            info(f"acceptance ordering skipped: {e}")
        return
    if choice == "bugbounty":
        provider: Any = BugBountyIntelligenceProvider(
            config={"enabled": True}, policy=AcceptancePolicy(allow_remote=True)
        )
    else:
        provider = LocalAcceptancePatternProvider()
    total = apply_acceptance_ordering(all_results, provider=provider)
    if not quiet:
        if total < 0:
            info(
                f"acceptance ({choice}): provider unavailable — order unchanged (recall-safe no-op)"
            )
        else:
            info(
                f"acceptance ({choice}): annotated + reordered {total} finding(s) by "
                "acceptance probability — recall-safe (nothing dropped)"
            )


def _display_and_save(
    all_results: list[dict[str, Any]],
    *,
    contract: str,
    output: str | None,
    quiet: bool,
    verbose: bool,
    ci: bool,
    min_confidence: float = 0.0,
    fail_on_confidence: float = 0.0,
    verify_fp: bool = False,
    verify_model: str | None = None,
    rank: bool = False,
    acceptance_provider: str = "none",
    baseline_path: str | None = None,
    fail_on_new: bool = False,
    annotate: str | None = None,
    notify_url: str | None = None,
    slack_url: str | None = None,
    notify_min_severity: str = "low",
    llm_used: bool | None = False,
    incomplete: str | None = None,
) -> None:
    """Display the scan summary table, optionally save JSON, and handle CI exit.

    ``incomplete`` says why the primary analyzer did not cover every target. When
    set, 0 findings is not shown as a clean result and ``ci`` exits 2.

    ``llm_used`` feeds the ``provenance.llm_free`` flag of the saved JSON: True
    when the caller invoked an LLM outside the tool adapters (``--llm-enhance``,
    ``--model``), None when it cannot tell (agentic profiles).
    """
    if verify_fp:
        _apply_verify_fp(all_results, contract=contract, model=verify_model, quiet=quiet)
    if rank:
        _apply_triage_rank(all_results, contract=contract, quiet=quiet)
    if acceptance_provider and acceptance_provider.lower() != "none":
        _apply_acceptance_ordering(all_results, choice=acceptance_provider.lower(), quiet=quiet)

    # Attach a calibrated confidence score to every scan finding (scan runs its own
    # adapter + FP-filter pipeline, so findings arrive un-annotated). Mirrors the ML
    # orchestrator's default path, then applies the --min-confidence gate before the
    # summary/report is written. Best-effort: never breaks the scan.
    try:
        from miesc.core.confidence import annotate_confidence, filter_by_min_confidence

        try:
            contract_source = (
                Path(contract).read_text(encoding="utf-8") if Path(contract).is_file() else ""
            )
        except Exception:
            contract_source = ""
        for result in all_results:
            annotate_confidence(result.get("findings", []), contract_source, str(contract))
        if min_confidence and min_confidence > 0.0:
            dropped_total = 0
            for result in all_results:
                kept, dropped = filter_by_min_confidence(result.get("findings", []), min_confidence)
                result["findings"] = kept
                dropped_total += dropped
            if not quiet and dropped_total:
                info(
                    f"min-confidence {min_confidence}: dropped {dropped_total} "
                    f"low-confidence finding(s)"
                )
    except Exception as e:  # noqa: BLE001
        if not quiet:
            info(f"confidence annotation skipped: {e}")

    # Cairo cross-tool corroboration (DoD: "confidence rises when Caracal and the
    # pattern adapter coincide"). Runs AFTER the confidence annotation above so the
    # boost is not overwritten. No-op unless both 'caracal' and 'cairo' flagged the
    # same class in the same file, which only happens on Cairo scans — EVM findings
    # are never touched.
    try:
        boosted = _cairo_corroborate(all_results)
        if not quiet and boosted:
            info(
                f"Cairo correlation: {boosted} finding(s) corroborated by both "
                "Caracal and the pattern adapter (confidence raised)"
            )
        merged = _cairo_merge(all_results)
        if not quiet and merged:
            info(f"Cairo correlation: merged {merged} pattern finding(s) into Caracal's")
    except Exception as e:  # noqa: BLE001
        if not quiet:
            info(f"Cairo corroboration skipped: {e}")

    # Solana cross-tool corroboration: same idea as Cairo, keyed on the shared
    # Solana class. No-op unless both 'radar' and 'solana' flagged the same class
    # in the same file, which only happens on Solana scans.
    try:
        boosted = _solana_corroborate(all_results)
        if not quiet and boosted:
            info(
                f"Solana correlation: {boosted} finding(s) corroborated by both "
                "Radar and the pattern adapter (confidence raised)"
            )
    except Exception as e:  # noqa: BLE001
        if not quiet:
            info(f"Solana corroboration skipped: {e}")

    # Label reentrancy findings REVIEW vs NOISE — after all filtering, so the
    # annotation and its summary match exactly what is written to the output.
    # Always-on, additive: nothing is dropped or reordered.
    _apply_reentrancy_triage(all_results, contract=contract, quiet=quiet)

    # Detect tool failures — help users who installed miesc without slither/aderyn
    tools_succeeded = [r for r in all_results if r.get("status") == "success"]
    tools_errored = [r for r in all_results if r.get("status") in ("error", "timeout")]

    if tools_errored and not tools_succeeded and not quiet:
        error("All analysis tools failed. Check tool availability:")
        for r in tools_errored:
            info(f"  {r.get('tool', '?')}: {r.get('error', 'unknown error')}")
        info("")
        info("Run 'miesc doctor' to check which tools are installed.")
        info("Quick fix: pip install slither-analyzer  (most common)")

    summary = summarize_findings(all_results)
    total = sum(summary.values())
    critical_high = summary.get("CRITICAL", 0) + summary.get("HIGH", 0)

    # CI-gate severity: identical to the displayed counts unless --fail-on-confidence
    # is set, in which case the gate only counts findings meeting the confidence
    # threshold. The displayed summary/output above still reflect ALL findings; only
    # the exit decision (and the notification's ci_failed flag) use this value.
    if fail_on_confidence and fail_on_confidence > 0.0:
        from miesc.core.confidence import filter_results_by_confidence

        gate_summary = summarize_findings(
            filter_results_by_confidence(all_results, fail_on_confidence)
        )
        gate_critical_high = gate_summary.get("CRITICAL", 0) + gate_summary.get("HIGH", 0)
    else:
        gate_critical_high = critical_high

    # Display summary
    if RICH_AVAILABLE:
        table = Table(title="Scan Results", box=box.ROUNDED)
        table.add_column("Severity", style="bold")
        table.add_column("Count", justify="right")

        colors = {
            "CRITICAL": "red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "cyan",
            "INFO": "dim",
        }
        for sev, count in summary.items():
            if count > 0:  # Only show non-zero
                table.add_row(sev, str(count), style=colors.get(sev, "white"))
        table.add_row("TOTAL", str(total), style="bold")
        console.print(table)

        if critical_high > 0:
            console.print(
                f"\n[bold red]Found {critical_high} critical/high severity issues![/bold red]"
            )
        elif total > 0:
            console.print(f"\n[yellow]Found {total} issues to review[/yellow]")
        elif incomplete:
            console.print("\n[yellow]0 findings, but the analysis is incomplete.[/yellow]")
        elif tools_errored:
            console.print(
                f"\n[dim]0 findings — but {len(tools_errored)}/{len(all_results)} "
                f"tools errored. Run 'miesc doctor' to diagnose.[/dim]"
            )
        else:
            console.print("\n[green]No issues found![/green]")
    else:
        print("\n=== Scan Results ===")  # noqa: T201
        for sev, count in summary.items():
            if count > 0:
                print(f"{sev}: {count}")  # noqa: T201
        print(f"TOTAL: {total}")  # noqa: T201

    # Verbose mode: show per-finding details with confidence + remediation
    if verbose and not quiet:
        all_findings_verbose = []
        for r in all_results:
            all_findings_verbose.extend(r.get("findings", []))

        if all_findings_verbose:
            console.print("\n[bold]Detailed Findings[/bold]\n")
            for i, f in enumerate(all_findings_verbose, 1):
                sev = f.get("severity", "?")
                ftype = f.get("type", f.get("title", "?"))
                conf = f.get("confidence", "")
                tools = f.get("confirming_tools", [f.get("tool", "?")])
                rec = f.get("recommendation", f.get("message", ""))
                canonical = f.get("canonical_category", "")

                sev_color = {
                    "Critical": "red",
                    "High": "red",
                    "Medium": "yellow",
                    "Low": "cyan",
                }.get(sev, "white")
                conf_str = f" conf={conf:.0%}" if isinstance(conf, float) else ""
                tools_str = ", ".join(tools) if isinstance(tools, list) else str(tools)

                console.print(
                    f"  [bold]{i}.[/bold] [{sev_color}]{sev}[/{sev_color}] "
                    f"[bold]{ftype}[/bold]{conf_str}"
                )
                if canonical:
                    console.print(f"     Category: {canonical} | Tools: {tools_str}")
                if rec and len(rec) > 5:
                    console.print(f"     [dim]Fix: {rec[:200]}[/dim]")
                console.print()

    # Save output
    if output:
        # Consolidate all findings into a single list
        all_findings: list[dict[str, Any]] = []
        for r in all_results:
            for f in r.get("findings", []):
                f.setdefault("tool", r.get("tool", "unknown"))
                all_findings.append(f)

        # Shared status vocabulary: success (ran) / skipped (not run) /
        # timeout and error (failed). Skipped tools are not failures.
        tools_used = sorted(
            {
                r.get("tool", "")
                for r in all_results
                if r.get("status") == "success" and r.get("tool")
            }
        )
        tools_skipped = sorted(
            {
                r.get("tool", "")
                for r in all_results
                if r.get("status") == "skipped" and r.get("tool")
            }
        )
        tools_failed = sorted(
            {
                r.get("tool", "")
                for r in all_results
                if r.get("status") in ("error", "timeout") and r.get("tool")
            }
        )

        scanned_files = sorted(
            {str(r.get("contract")) for r in all_results if r.get("contract")}
            | ({str(contract)} if Path(contract).is_file() else set())
        )
        if verify_fp and verify_model:
            llm_used = True
        data = {
            "contract": str(contract),
            "timestamp": datetime.now().isoformat(),
            "version": VERSION,
            "success": True,
            "summary": summary,
            "total_findings": total,
            "tools": tools_used,
            "tools_failed": tools_failed,
            "tools_skipped": tools_skipped,
            **({"incomplete": incomplete} if incomplete else {}),
            "findings": all_findings,
            "results": all_results,
            "provenance": build_provenance(
                all_results, command="scan", contracts=scanned_files, llm_used=llm_used
            ),
        }
        with open(output, "w", encoding="utf-8") as output_handle:
            json.dump(data, output_handle, indent=2, default=str)
        success(f"Report saved to {output}")

    # Inline CI annotations (e.g. GitHub Actions ::error/::warning workflow
    # commands). Emitted BEFORE the baseline/CI exit so annotations render even
    # when the run is about to fail. With --baseline, only new findings annotate.
    if annotate == "github":
        from miesc.core.baseline import diff_against_baseline, load_baseline
        from miesc.core.exporters import GitHubAnnotationsExporter

        annotate_findings: list[dict[str, Any]] = []
        for r in all_results:
            for f in r.get("findings", []):
                f.setdefault("file", r.get("contract", contract))
                annotate_findings.append(f)

        if baseline_path:
            try:
                baseline_obj = load_baseline(baseline_path)
                annotate_findings = diff_against_baseline(annotate_findings, baseline_obj)["new"]
            except (FileNotFoundError, ValueError) as exc:
                if not quiet:
                    warning(f"annotate: baseline unusable, annotating all findings: {exc}")

        for line in GitHubAnnotationsExporter().to_github_annotations(annotate_findings):
            click.echo(line)

    # Baseline suppression gate: report new/known/fixed and optionally fail on new
    if baseline_path:
        from miesc.cli.commands.baseline import apply_baseline_gate

        gate_findings: list[dict[str, Any]] = []
        for r in all_results:
            for f in r.get("findings", []):
                gate_findings.append(f)
        apply_baseline_gate(gate_findings, baseline_path, fail_on_new=fail_on_new, quiet=quiet)

    # Outbound notifications (webhook / Slack). Fire BEFORE the CI exit so a
    # channel is alerted even when the run is about to fail. SSRF-guarded and
    # error-swallowing: a broken sink never aborts the scan.
    if notify_url or slack_url:
        from miesc.core.notifiers import dispatch_notifications

        delivered = dispatch_notifications(
            all_results,
            str(contract),
            webhook_url=notify_url,
            slack_url=slack_url,
            min_severity=notify_min_severity,
            ci_failed=gate_critical_high > 0,
        )
        if not quiet:
            for sink, ok in delivered.items():
                info(f"notify[{sink}]: {'sent' if ok else 'skipped/failed'}")

    # CI mode exit
    if ci and gate_critical_high > 0:
        error(f"CI check failed: {gate_critical_high} critical/high issues")
        sys.exit(1)
    if ci and incomplete:
        error("CI check failed: the analysis is incomplete (see the warning above)")
        sys.exit(2)
