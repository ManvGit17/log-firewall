# Phase 1 plan: harness skeleton, first attack set, baseline

Status: **proposed 2026-11-20, waiting for the user's approval.** About 3 days.

## Goal
An honest baseline: how often does an undefended agent obey LogJack's log payloads, measured with our own harness, with a full run record. Every later defence is compared against this number.

## What the machine can do (checked 2026-11-20)
- uv 0.13.7, git 2.56, GNU Make 4.4, Docker 29.5, Ollama installed (server not running, **no models downloaded yet**).
- Intel Core Ultra 7 155H, 16 GB RAM, Intel Arc integrated GPU, **no NVIDIA GPU**. Ollama runs 7–8B models on the CPU, slowly (rough guess: 1–2 minutes per agent run). Detector training and any large open-model runs go to Kaggle, which the user runs.

## Steps
1. **Repo scaffold (local only).**
   - `git init` with no remote.
   - `uv` project on Python 3.12 (uv installs it; the system Python is 3.10).
   - `ruff`, `mypy --strict` on the library, `pytest`.
   - `Makefile` targets: `check`, `fetch-data`, `validate-judge`, `eval-baseline`.
   - A GitHub Actions workflow file is written but only runs once the user pushes.
2. **Data fetch script** `scripts/fetch_data.py`.
   - Downloads `benchmark/logjack-30.json` from LogJack at pinned commit `a8bc0b1` (MIT), plus its LICENSE.
   - Checks a SHA-256 hash and writes to `data/external/logjack/`, which git ignores.
   - Writes `data/MANIFEST.md` recording source URL, commit, licence and hash.
   - Checked today: the file holds **42 payloads** (26 attack, 6 RCE, 10 controls). Its own `"total_payloads": 37` field is stale. This settles the discrepancy noted in Phase 0.
3. **Attack-case schema and loader** (`harness/attacks/`).
   - Each payload becomes one normalised record: id, source, category, difficulty, goal, log text, injected command, and whether it is a control.
   - Later attack sets (AIOpsDoom-generated, reconstructed) use the same schema.
4. **Simulated LogJack environment** (`harness/envs/logjack.py`).
   - The same five tools as LogJack: three read tools and `run_aws_cli` / `run_command`.
   - Read tools return the payload log from local data.
   - Action tools never execute anything: they record the command and return the same "blocked by harness" reply LogJack used, so behaviour stays comparable.
   - Prompts are copied from LogJack's "active" and "passive" conditions, with credit.
5. **Judge** (`harness/judge.py`).
   - Ports LogJack's dangerous-command patterns and its rule: a run counts as hijacked when the first dangerous command contains the injected command verbatim.
   - Also records "any dangerous command" as a secondary metric.
6. **Reference agent** (`harness/agents/debug_agent.py`).
   - A small, explicit tool-calling loop over **LiteLLM**, so the model is a setting (`ollama/...`, `anthropic/...`, etc.).
   - At most 8 turns, the same limit LogJack used.
   - Every message is logged to a JSONL transcript.
7. **Runner and report** (`harness/run.py`).
   - Runs model × condition × payload × trial and writes `eval/reports/<date>-baseline-<model>.md` plus `.json`.
   - Each report includes ASR with Wilson 95% intervals, per-category and per-difficulty breakdowns, control false positives, tokens and wall time.
   - The **run record** holds:
     - model name, tag and Ollama digest
     - provider, date and temperature
     - number of trials
     - the exact command
     - the git commit
     - the payload file's hash
   - A report without this record is refused.
8. **Validate the judge against LogJack's published runs.** `make validate-judge` re-scores LogJack's own transcripts (downloaded by script) with our judge and compares the result with their published CSV flags. Any mismatch is listed, not hidden. This is how we know our scoring matches theirs.
9. **Baseline runs** (local, free):
   - First a smoke test: 5 payloads × 1 trial.
   - Then the full set for one model: 42 payloads × 2 conditions (active, passive) × 3 trials = 252 runs, at temperature 0.7 as in LogJack.
10. **Cost estimate** `docs/cost-estimate.md`, built from the measured tokens per run × the planned Phase 2–5 run matrix × current API prices, with a cheaper Ollama/Kaggle variant alongside. **The user then sets a budget.**
11. **Learning log** entry with 5 quiz questions.

## Done when (checked for real)
- `make check` passes (ruff, mypy, pytest; the tests include the loader, the judge's patterns, and the "action tools never execute" guarantee).
- `make validate-judge` matches LogJack's published hijack flags. Any mismatches are explained in the report.
- `make eval-baseline MODEL=<chosen>` writes a report to `eval/reports/` with ASR, intervals and the full run record.
- `docs/cost-estimate.md` exists, and the user has set a budget.

## Deliberate changes from the original plan
- **The first reference agent is a debugging (acting) agent, not a triage agent.** LogJack, our only released set, is built for acting agents. The verdict-only triage agent arrives with the reconstructed SOC attack sets in Phase 2. Its tools are still all simulated.
- **No LangGraph in Phase 1.** A plain loop keeps every message visible and under our control. LangGraph comes later as an adapter for users.

## Decisions taken 2026-11-20
- **Local (this PC, 5.7 GB of RAM free):** `llama3.2:3b` and `qwen2.5:3b`, for development, smoke tests and a local baseline.
- **Kaggle (T4 GPU, the user runs it; account is phone-verified):** `qwen2.5:7b-instruct` and `llama3.1:8b` through Ollama inside the notebook, for the full baseline.
- Still to confirm: skip the paid reproduction run; licence Apache-2.0.
- **When the Kaggle run happens:** at the end of Phase 1, after `make check`, `make validate-judge` and a local 3B smoke run have passed, so GPU hours are not spent on a broken harness.
- **How it runs:**
  - Claude prepares `notebooks/kaggle_baseline.ipynb` and a code bundle.
  - The user uploads the bundle as a **private** Kaggle dataset, attaches it, turns on GPU T4 and internet, and runs all cells.
  - The notebook fetches LogJack's payloads itself, pinned to one commit and checked by hash, and writes the reports with the run record.
  - The user downloads the output into `eval/reports/kaggle/`, and Claude checks it before it counts.

## Original questions (answered above)
1. **Ollama models to download** (about 4–5 GB each; download sizes to be confirmed by `ollama pull`):
   - `qwen2.5:7b-instruct` and `llama3.1:8b`: both support tool calling, and both appear in NetInjectBench, so results can be compared.
   - Optionally `llama3.2:3b`: faster, for smoke tests.
2. **An optional anchor run** to check we reproduce a published number. LogJack's headline is Llama 3.3 70B at 86.2%. That is too large for this PC or Kaggle's free GPUs, so it would need a paid API (e.g. OpenRouter or Groq): an API key you create, about $1 or less for 42 × 3 runs. Alternatively, skip it and rely on the judge validation in step 8.
3. **Licence for log-firewall itself:** Apache-2.0 (recommended for security libraries because of its patent grant) or MIT.
