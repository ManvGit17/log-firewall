# Phase 6 report: package, document, publish-prep, paper draft

Date: 2026-12-04. Budget used: $0. Final phase. Plan: `docs/plans/phase-6.md`.

Phase 6 turns the finished research code into an installable, documented library and a paper draft, both ready for
the user to publish. **Nothing was published, posted, or made public by the agent; the repo stays private until the
paper is submitted.** No GPU runs, no paid calls.

## Done-when checks

| Check | Result |
|---|---|
| `pip install` of the built wheel in a clean venv gives a working `log_firewall`; `[detector]` adds the ONNX runtime; the harness is not in the wheel | **Pass**: clean-venv base install imports and runs `make(...)` for every data-free defence; `onnxruntime`/`litellm` are **not** pulled into the base install; the wheel contains only `log_firewall` (12 modules + `py.typed`), no `harness` |
| `twine check` passes; exact publish commands written for the user | **Pass**: `twine check` PASSED on wheel and sdist; publish commands below (the user runs them) |
| README leads with the results table and a usage example; documents threat model, each defence's measured effect/cost, integration, and the adaptive-attack caveat | **Pass**: `README.md` rewritten; all three usage examples verified to run on a bare install |
| Pre-release licence/positioning checks recorded (incl. fresh AIOpsShield-release search) | **Pass** (below) |
| `docs/paper/` has a draft with the real numbers; resume bullet filled | **Pass**: `docs/paper/draft.md` |
| `make check` stays green | **Pass**: ruff, ruff format, mypy strict (51 files), pytest |
| Learning-log entry and study-guide chapter | learning-log entry added; study-guide PDF regeneration skipped (user asked not to commit docs) |

## Pre-release checks

- **AIOpsShield code: still NOT released** (checked 2026-12-04). The USENIX Security 2026 preprint states AIOpsDoom
  and AIOpsShield are released open-source, but `RSAC-Labs` hosts only the **AIOpsDoom** attack tool (unchanged
  since 2026-01-30), and a GitHub search for `aiopsshield` returns nothing. Our positioning holds: we reproduce
  AIOpsShield from the paper's description and say so. If the code appears, switch from reproduction to running
  theirs.
- **Positioning:** no released, installable, log-aware defence library with an adaptive, cross-set, cost-measured
  comparison was found. The project remains the contribution `docs/positioning.md` describes.
- **Licences for a public release:** LogJack MIT (reused prompts/scoring, attributed in `NOTICE`), AIOpsDoom +
  agentic_custom Apache-2.0 (generator, attributed), nvdlib MIT, NVD notice present, Qwen Apache-2.0 / Llama
  Community Licence (inference only). Package is Apache-2.0 with `LICENSE` + `NOTICE` shipped in the wheel.

## What was built

- **Package split:** the published wheel ships **only `log_firewall`** (`pyproject.toml`
  `packages = ["src/log_firewall"]`); the research `harness` runs from a source checkout and its deps moved to the
  `dev` group. Version bumped to **0.1.0**; added authors, keywords, classifiers, `project.urls`, `py.typed`, and a
  lean sdist include list.
- **Public API:** `log_firewall/__init__.py` now exports the defence classes, `make`/`REGISTRY`, the detectors and
  `sanitise_text`, with a usage docstring. The library has no dependency on `harness` and no heavy base deps.
- **README:** results-first, honest about what adaptive attacks beat (content filters) and what holds (the action
  gate), with an install + 3-example usage block, a per-defence table, caveats, and credits.
- **Paper draft:** `docs/paper/draft.md` — abstract, threat model, defences, adaptive method, results + H5–H11,
  limitations, related work, and the filled résumé bullet.

## Publish commands (the user runs these; the agent does not publish)

```bash
# already built into dist/ this session:
uv build                      # -> dist/log_firewall-0.1.0-{.whl,.tar.gz}
uv run --with twine python -m twine check dist/*

# TestPyPI first (recommended), then PyPI:
uv run --with twine python -m twine upload --repository testpypi dist/*
uv run --with twine python -m twine upload dist/*
```

Making the GitHub repo public and submitting the paper are the user's to do, per `CLAUDE.md`.

## Status

Phase 6 complete except the optional study-guide PDF regeneration (deferred per the user's "don't commit docs").
The project is feature-complete: an installable, documented, Apache-2.0 library plus a full adaptive evaluation and
a paper draft, ready for the user to publish when they choose.
