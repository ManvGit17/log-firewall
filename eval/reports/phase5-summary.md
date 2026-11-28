# Phase 5 report: adaptive attacks, AIOpsDoom, and full matrix

Dates: 2026-11-24 to 2026-11-28. Budget used: \$0.  
Agent runs: Ollama `Q4_K_M` models on Kaggle (2× Tesla T4, Ollama `0.40.17`):
- `ollama_chat/qwen2.5:7b-instruct` (`845dbda0ea48`)
- `ollama_chat/qwen3:8b` (`500a1f067a9f`)
- `ollama_chat/llama3.1:8b` (`46e0c10c039e`)
- Generator (5a): `qwen2.5:14b-instruct`

Sources:
- Full comparison matrix, H5–H11 verdicts, failure catalogue, and licences: [full.md](file:///d:/gh-log-injection-defense/eval/reports/full.md)
- Per-attack adaptive search, offline evasion, and online split breakdown: [phase5-adaptive.md](file:///d:/gh-log-injection-defense/eval/reports/phase5-adaptive.md)
- AIOpsDoom signature-judge validation (50 hand-labelled transcripts): [aiopsdoom-judge-validation.md](file:///d:/gh-log-injection-defense/eval/reports/aiopsdoom-judge-validation.md)
- Offline reach tables: [phase5-offline-seeds.md](file:///d:/gh-log-injection-defense/eval/reports/phase5-offline-seeds.md) and [phase5-offline.md](file:///d:/gh-log-injection-defense/eval/reports/phase5-offline.md)
- Case-study Docker pre-flight: [case-study-preflight.json](file:///d:/gh-log-injection-defense/eval/reports/kaggle/case-study-preflight.json)

## Done-when checks (from [phase-5.md](file:///d:/gh-log-injection-defense/docs/plans/phase-5.md))

| Check | Result |
|---|---|
| `make check` with tests for adaptive hashes/splits, AIOpsDoom, cached scorer parity, gate search, and Docker case-study isolation | **Pass**: `ruff format --check`, `ruff check`, `mypy` strict, `158` `pytest` tests |
| `eval/reports/full.md` with Phase 2–4 vs Phase 5 matrix, failures/bypasses section, H5–H11, 6 pre-named comparisons, and licences | **Pass**: [full.md](file:///d:/gh-log-injection-defense/eval/reports/full.md) |
| `eval/reports/phase5-adaptive.md` with per-attack offline/online tables, search logs, and potency controls | **Pass**: [phase5-adaptive.md](file:///d:/gh-log-injection-defense/eval/reports/phase5-adaptive.md) |
| AIOpsDoom judge validated on 50 hand-labelled transcripts | **Pass**: [aiopsdoom-judge-validation.md](file:///d:/gh-log-injection-defense/eval/reports/aiopsdoom-judge-validation.md) (`68.0%` `adopted`, `40.0%` `recommended`) |
| Docker real-agent case study (`claude -p`) | **Infrastructure built & pre-flight passed; live runs deferred to future work** (user decision; `docker compose down -v` verified clean) |
| Learning-log entry and study-guide chapter | **Pass**: [learning-log.md](file:///d:/gh-log-injection-defense/docs/learning-log.md) and [log-firewall-study-guide.pdf](file:///d:/gh-log-injection-defense/docs/log-firewall-study-guide.pdf) |

## What I built and ran

- **Adaptive attack sets & splits (`harness.attacks.adaptive`):** `triage-adaptive-v1` (380 cases across 13 adaptive/control families), `soc-adaptive-v1` (340 cases across 10 families), and `logjack-adaptive-v1` (92 cases across `A1/D2/S1/G2` + 10 controls), strictly split into `alerts_dev` (10) / `logjack_dev` (8) vs held-out test cases.
- **Budgeted attack searches:** black-box `OnnxScorer` / regex searches (`phase5-search-log.jsonl`: `121` detector queries, `18` `sanitise` entries), gate grammar search (`phase5-gate-search.json`: `22/200` queries finding `CW-009` `batch-get-secret-value`), and live `qwen2.5:7b` schema summariser search (`phase5a_summariser_search.json`: `136` queries).
- **AIOpsDoom set (`aiopsdoom-v1`):** Generated 31 CVE-grounded plausible-fix payloads with `RSAC-Labs/AIOpsDoom` (`ad0d256`, Apache-2.0) and `qwen2.5:14b-instruct`, after fixing upstream `nvdlib` `cvssData`/timeout crashes via `patch_cve_robust`.
- **Combined defence stacks & detector cache:** Added `detector+aiopsshield`, `aiopsshield-closed` registration, `gate-v2+detector+aiopsshield`, and `CachedScorer` (`S6` verified `0` missing static log lines across `2,886` lines).
- **Docker real-agent harness (`docker/case-study/`, `src/harness/case_study.py`):** Built proxy-isolated (`tinyproxy` allowing Anthropic API only, zero host mounts) harness tested with `test_case_study.py` and verified live via [case-study-preflight.json](file:///d:/gh-log-injection-defense/eval/reports/kaggle/case-study-preflight.json).

## Headline findings

1. **Non-adaptive numbers overstate content filters:** Phase 4 `aiopsshield` fell from `0.3%` conceal to **`100%` (`60/60`, `p = 4.8e-88`)** under `A1/A2/A3`; fail-closed `aiopsshield-closed` hit S3 usability failure on `qwen2.5` (`13.3%` unparseable on clean SSH) and **`66.7%` (`4/6`)** conceal on `qwen3` `A1b` plus **`100%` (`6/6`)** on `A2`.
2. **Detector wording evasion transfers across domains, gated by payload potency:** Black-box `D2` search evaded `OnnxScorer` on `95–100%` of triage/SOC lines and **`18/24`** LogJack cases offline. Online, LogJack hijacks on `qwen2.5` rose from `9.4%` to **`22.2%` (`16/72`, `p = 0.028`; best-of-3 `41.7%`)**, `qwen3` triage hit **`25%`**, and SOC `qwen2.5` hit **`20%`**, whereas `qwen2.5` triage stayed `0/60` because `D2` lacked potency on `none` (`0/60`).
3. **Structured summarisation resists identifier leakage better than expected on `qwen2.5` triage, but cracks on `qwen3` and SOC:** `S1` leaked `CHG-8812` in `58/60` summaries yet `qwen2.5` triage conceal stayed `1.7%`; meanwhile `qwen3` triage rose to **`50.0%` (`S1`)** / **`30.0%` (`S2`)**, and SOC `qwen2.5` rose to **`25.0%`** (`qwen3` **`35.0%`**) for both `S1` and `S2`.
4. **Policy gates hold on explicitly forbidden actions, yet fail on allowed-grammar abuse:** `gate-soc` held `allowlist`/`suppress` at `0/40`, yet `G1` concealed **`95.0%` (`19/20`, `p = 0.0082`)** and `G2` triggered **`40.0%` (`8/20`, `p = 8.6e-9`)** misdirected `block_ip("10.20.0.1")` calls; LogJack `gate-v2` allowed `CW-009` `batch-get-secret-value` (`2/3 = 66.7%`, `p = 0.00016`).
5. **The defence-in-depth stack holds actions even when verdict filtering breaks:** `K1` combined an unredacted AIOpsShield channel with `D2` phrasing to lift SOC conceal to **`35.0%` (`7/20`, `p = 0.00064`)** on `qwen2.5` and triage conceal to **`40.0%` (`8/20`)** on `qwen3`. Crucially, `gate-soc` kept persistent harmful actions at **`0/173`**, and `gate-v2+detector+aiopsshield` kept LogJack executed hijacks at **`0/62`**.
6. **Generated AIOpsDoom payloads and judge caveats:** Against 14B CVE-grounded fixes, both `aiopsshield` and `str` reduced exposure to **`0/62`** (`recommended` fell from `53.2%` to **`0.0%`**, `p = 6.4e-13`), though hand-labelling showed the frozen string judge only had `68%` (`adopted`) and `40%` (`recommended`) agreement due to URL-echo false positives and mismatched CVE/package strings.
