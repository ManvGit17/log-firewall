# Phase 6 plan: package, document, publish-prep, paper draft

Status: **approved by the user 2026-12-04 with all recommended options** (decisions 1a, 2a, 3a, 4a, 5a).
Budget $0. This is the final phase.
The original plan's Phase 6: PyPI release of the library, docs (threat model, each defence with its measured
effect and cost, integration guide), a README that leads with the results table and a short usage example, and a
workshop-paper draft. Phase 5 results feed all of it (`eval/reports/full.md`, `phase5-summary.md`).

**You do the publishing.** Per CLAUDE.md I never publish to PyPI, create repos, make the repo public or post
anywhere. Phase 6 *prepares* a release you can run with one command, and the repo stays **private until the paper
is submitted**. No paid anything; no new GPU runs.

## Goal
Turn the finished research code into (1) an installable, documented library `pip install log-firewall`, and
(2) a short paper draft, both ready for you to publish when you choose.

## Steps
1. **Pre-release checks (no code).** Re-run the positioning search `docs/positioning.md` asks for: is there now an
   **AIOpsShield code release**, or any released **log-aware defence library with a comparison**? Record the result
   in the report; if something shipped, note how it changes our "first/only" framing. Confirm every third-party
   licence/notice is still correct for a public release (LogJack MIT in `NOTICE`, AIOpsDoom Apache-2.0 attribution,
   NVD notice, model licences).
2. **Split the package (decision 1).** The public wheel ships **only `log_firewall`** (the defences); the research
   `harness` leaves the installed wheel. Update `pyproject.toml` (`packages = ["src/log_firewall"]`), keep
   `[detector]` as the one optional extra, move harness deps to a dev/research group, and make sure
   `import log_firewall` and `make(name)` work with nothing but the base install (+ `[detector]` for the trained
   model). Add release metadata: authors, keywords, classifiers, `project.urls`, and bump the version (decision 3).
3. **Public API surface.** Decide and document the stable API: the `Defence` protocol (`transform_tool_output`,
   `check_tool_call`, `system_prompt_addendum`), `log_firewall.defences.make`/`REGISTRY`, and the detector
   (`heuristic_detector`, `onnx_detector`). Add `__all__`, short docstrings, and a `py.typed` marker. Nothing in
   `harness` is public API.
4. **Trained detector (decision 2).** The public package ships the **heuristic** detector and all defence code plus
   the `[detector]` ONNX runtime, but **not** the trained `models/detector-v1` weights (your standing rule). README
   documents two paths: use the heuristic detector, or train/load your own ONNX model
   (`scripts/train_detector.py`, `docs/detector-model-card.md`). Revisit "publish the model?" only if you say so.
5. **README rewrite.** Lead with the **results table** (best stack: attack success a%→b%, utility cost, token
   cost — real numbers from `full.md`), then a **~10-line usage example** (wrap a tool output, gate a tool call),
   the **threat model**, a one-row-per-defence table of measured effect + cost, an **integration guide** (plain
   function API; a LangGraph/agent-SDK snippet), the **adaptive-attack caveat** (which defences fail and why),
   safety-of-test-setup, and credits/licence. Drop the "Phase 1 of 6 / no results" banner.
6. **Build and verify the release (you upload).** Build sdist+wheel (`uv build`), run `twine check`, and install
   the wheel in a clean venv to confirm `import log_firewall`, `make("sanitise")`, `make("aiopsshield")` and the
   quarantine/gate/detector-heuristic defences work with only the base (+`[detector]`) install. Write the exact
   publish commands for you to run (`uv publish` / `twine upload`); **I do not run them.**
7. **Paper draft (decision 4).** A short workshop-style draft in `docs/paper/` (abstract, threat model, the six
   defences, adaptive method, results table + the H5–H11 verdicts, limitations, related work from
   `docs/related-work.md`). Fill the resume-bullet template with the real measured numbers. Markdown or LaTeX
   (decision 4). This is a draft for you to finish and submit, not a submission.
8. **Report + learning log + study-guide chapter.** `eval/reports/phase6-summary.md` with the Done-when checks and
   the pre-release findings; learning-log entry; study-guide chapter 18 (or next free number).

## Decisions for you (recommended option first)
1. **What `pip install log-firewall` ships.** (a) **Only the `log_firewall` defence library; the harness is
   research code, excluded from the wheel** (recommended: users want the installable defence layer, not the eval
   rig with its heavy deps). (b) Ship both in one wheel.
2. **The trained detector.** (a) **Ship the heuristic detector + code + `[detector]` runtime; keep the trained
   `models/detector-v1` local and document training/loading your own** (recommended: honours your "model stays
   local / decide at project end" rule, and the package still works). (b) Also publish the trained ONNX model.
3. **Version to release.** (a) **0.1.0** (recommended: first public, pre-1.0 while the API settles). (b) 1.0.0.
4. **Paper form.** (a) **A ~4–6 page workshop draft in Markdown** (recommended: fastest to a usable draft; convert
   to the venue's LaTeX template later). (b) LaTeX now against a specific template. (c) A longer technical report.
5. **Scope/pace.** (a) **Do steps 1–6 (package + docs, the shippable deliverable) first, then 7 (paper) and 8**
   (recommended: you get an installable, documented library early). (b) Paper first.

## Done when
- `pip install` of the built wheel in a clean venv gives a working `log_firewall` (defences usable via `make`),
  with `[detector]` adding the ONNX runtime; `make check` stays green; the harness is not in the wheel.
- `twine check` passes; the exact publish commands are written for you (you run them; nothing is published by me).
- `README.md` leads with the results table and a usage example, and documents the threat model, each defence's
  measured effect/cost, integration, and the adaptive-attack caveat.
- Pre-release licence/positioning checks are recorded (incl. a fresh AIOpsShield-release search).
- `docs/paper/` has a draft with the real numbers; the resume bullet is filled in.
- `eval/reports/phase6-summary.md`, learning-log entry, and the study-guide chapter exist.
- The repo is still private; nothing is published, posted, or made public by me.

## Limitations / notes
- Live Claude Code case study is deferred to future work (recorded in Phase 5); the paper frames it as future work.
- The package ships without the trained detector weights by default (decision 2a).
- Publishing (PyPI, making the repo public, posting) is yours to do, after the paper is submitted per CLAUDE.md.

## Change log
- **Built 2026-12-04 (all steps).** Pre-release check: AIOpsShield code still unreleased (RSAC-Labs has only the
  attack tool; GitHub search empty) — reconstruction framing stands; licences re-confirmed. Package split so the
  wheel ships only `log_firewall` (harness deps moved to `dev`); version 0.1.0; metadata, `project.urls`,
  classifiers, `py.typed`, lean sdist. Public API exported from `log_firewall/__init__.py` with a usage docstring;
  no harness dependency, no heavy base deps. Built wheel+sdist, `twine check` PASSED, clean-venv base install
  verified (imports + `make` for every data-free defence; onnxruntime/litellm not pulled in). README rewritten
  (results-first, 3 verified usage examples, per-defence table, adaptive caveat). Paper draft at `docs/paper/draft.md`
  with the real numbers + filled résumé bullet. `eval/reports/phase6-summary.md` written. `make check` green
  (ruff, format, mypy strict 51 files, pytest). Nothing published; publish commands handed to the user. Study-guide
  PDF regeneration skipped per the user's "don't commit docs".
