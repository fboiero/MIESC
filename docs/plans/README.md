# Plans index

Index of the planning documents in this directory, with status inferred from
`CHANGELOG.md` and `git log` (last check: 2026-12-25). The listed documents are
not modified by this index. Statuses: **done**, **in progress**, **superseded**.

| Document | Date | Status | Summary |
|---|---|---|---|
| [CAIRO_CARACAL_POC_ADR](./2026-11-10_CAIRO_CARACAL_POC_ADR.md) | 2026-11-10 (header 2026-12-10) | done | ADR: Caracal/Scarb compatibility; accepted the `adrienlacombe/caracal` fork at Cairo 2.20.0 and the F0 gate passed. |
| [POLKADOT_POLKAVM_POC](./2026-11-10_POLKADOT_POLKAVM_POC.md) | 2026-11-10 | in progress | PoC plan for auditing PolkaVM / `pallet-revive` contracts via `resolc`; experimental support shipped (#333, #337), class-(B) checks still being extended. |
| [POLKADOT_POLKAVM_POC_ADR](./2026-11-10_POLKADOT_POLKAVM_POC_ADR.md) | 2026-11-11 | done | F0 viability ADR: gate passed, accepted native layer plus optional PolkaGuard. |
| [CAIRO_BENCHMARK_CORPUS_M2](./2026-11-11_CAIRO_BENCHMARK_CORPUS_M2.md) | 2026-11-11 | superseded | Scoping of an independent labeled Cairo corpus; work continued in the Cairo-curated M1 plan below. |
| [POLKAVM_RUNG1_LLVM_IR_FEASIBILITY](./2026-11-11_POLKAVM_RUNG1_LLVM_IR_FEASIBILITY.md) | 2026-11-11 | done | Measured feasibility of class-(B) detection through LLVM IR; findings only, no code shipped. |
| [CAIRO_CURATED_M1_PLAN](./2026-12-10_CAIRO_CURATED_M1_PLAN.md) | 2026-12-10 | in progress | Milestone 1 plan for the Cairo-curated benchmark corpus; seed v0 landed (#402, #403), porting roadmap continues. |

## Notes

- The PoC plan and the ADRs mention `2026-11-10_CAIRO_CARACAL_POC.md`, which is
  not present in this directory, so it is not listed or linked.
- `docs/design/` and `docs/sdd/` are separate directories. The SDD documents
  have their own index at [`../sdd/README.md`](../sdd/README.md). The design
  documents are
  [agentic auditor phase 1](../design/agentic_auditor_phase1_20260707.md) and
  [exploit validation](../design/exploit_validation_20260709.md), each with a
  `_tasks_` companion in the same directory.
