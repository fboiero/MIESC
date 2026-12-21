# CLAUDE.md — agent guide for MIESC

MIESC is a multi-layer smart-contract security analysis framework (Python >= 3.12).
It orchestrates many external analyzers through adapters, correlates and
de-duplicates findings, and produces reports. CLI entry points: `miesc`
(`miesc.cli.main:cli`) and `miesc-mcp` (`miesc.mcp_server:main`).

## Setup

```bash
make install-dev          # pip install -e '.[dev,ml]'
make install              # core only; extras: pip install -e '.[ml,pdf,mcp]'
```

`requirements.txt` / `requirements-lock.txt` exist for pinned installs.

## Commands

| Task | Command |
|------|---------|
| Tests (with coverage) | `make test` (`python -m pytest tests/ -v --cov=miesc`) |
| Quick tests, stop at first failure | `make test-quick` |
| Single test file | `python -m pytest tests/test_adapter_map_ssot.py -q` |
| Lint (blocking) | `make lint` (`ruff check miesc/ tests/` plus `--select I001`) |
| Type check | `make typecheck` (mypy on `miesc/`) |
| Format | `make format` (black, line length 100) |
| Sample audit | `make audit` / `make audit-fast` (no AI) |
| Docs | `make docs` (MkDocs), `make docs-build` |
| Build package | `make build`, `make build-check` |
| All targets | `make help` |

Run lint and the relevant tests before committing. Many tests stub external
tools and network so they run offline; keep new tests offline too (mock
subprocess calls, tool-version probes and LLM/HTTP clients).

## Layout

- `miesc/` — the package
  - `adapters/` — one adapter per external tool (slither, echidna, aderyn,
    cairo, solana, ...); registered in `adapters/__init__.py`
    (`register_all_adapters`, `get_adapter_by_name`). Shared helpers are the
    `_*.py` modules.
  - `core/` — finding model, confidence, correlation, baseline, config,
    agent registry, exporters
  - `cli/` — click CLI (`cli/main.py`, `cli/commands/`)
  - `detectors/` — built-in detectors (entry points `miesc.detectors`)
  - `agents/`, `llm/`, `ml/`, `knowledge_base/` — AI/agentic layers and RAG
  - `benchmark/`, `evaluation/` — benchmark corpus runner and metrics
  - `reports/`, `mcp/`, `mcp_server.py`, `api/`, `lsp/`, `plugins/`, `poc/`,
    `security/`, `formal/`, `utils/`
- `tests/` — pytest suite (`test_*.py`), fixtures in `tests/fixtures/`
- `benchmarks/`, `data/`, `config/` — benchmark corpora, datasets, config
- `scripts/` — maintenance and reporting scripts
- `docs/` — documentation (`docs/ARCHITECTURE.md` for design)
- `docker/`, `.github/workflows/` — images and CI (`ci.yml` is the main one)
- `CHANGELOG.md` — keep a Changelog; add entries under `[Unreleased]`

## Conventions

- Python 3.12, black + ruff, line length 100, sorted imports (ruff `I001`).
- pytest config is in `pyproject.toml` (`testpaths=tests`, `asyncio_mode=auto`).
- Adding an adapter: create `miesc/adapters/<name>_adapter.py`, register it in
  `adapters/__init__.py`, and add tests; `tests/test_adapter_map_ssot.py` and
  `tests/test_adapter_contracts.py` check registration consistency.
- Adapters must degrade gracefully when the external tool is missing
  (report unavailable, do not crash).
- Commit messages follow conventional style (`feat(scope):`, `fix(scope):`,
  `test:`, `docs:`). No AI attribution lines in commits or PRs.
- Do not commit secrets, API keys or generated audit output.
