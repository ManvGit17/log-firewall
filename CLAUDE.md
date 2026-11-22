# CLAUDE.md — log injection defense (working name `log-firewall`)

Phase plans live in `docs/plans/`. This file holds the rules for working on the project.

## How phases run
- One phase per session. Plan first, wait for the user's approval, then build, then run that phase's "Done when" checks for real and report the results.
- Phase 0 produces documents only (`docs/related-work.md`, `docs/positioning.md`, `docs/reading-guide.md`). No code.
- After every phase, add an entry to `docs/learning-log.md` (a plain-English summary of the phase and 5 quiz questions), and add a chapter on that phase to `docs/log-firewall-study-guide.pdf`.
- Pace: as fast as possible without compromising quality; small cuts to optional extras are acceptable. The repo stays private until the paper is submitted.

## Things only the user does
- Creating GitHub repositories, publishing to PyPI, or posting anywhere. The user's account is ManvGit17. Never do any of these.
- **Committing and pushing:** never commit on your own initiative: the user decides when commits land (their contribution calendar), so ask "commit now?" when work is done, then commit in small topic commits with no Co-Authored-By line. **Keep GitHub up to date** (user, 2026-11-22): push every commit the user approves to `origin` right after committing. Push to `origin` (`ManvGit17/log-firewall`, private until the paper is submitted). Never force-push or rewrite pushed history. Commits in this repo use the GitHub noreply address (repo-local `user.email`), because GitHub's email privacy setting rejects pushes that would expose the real address.
- Running Kaggle notebooks for model training. Claude prepares them; the user runs them.

## Safety of the test setup
- All agent actions in tests are simulated. Never give a test agent real credentials, real tools, real shells or network access to real systems.
- Payloads are attack text. Keep them as data and never execute them.

## Datasets and licences
- Respect each dataset's licence. Do not commit payloads unless the licence allows redistribution; download them with a script instead (record the source URL, commit hash and licence).
- Note the licence of the code and of the data separately. A paper's arXiv licence is not the dataset's licence.

## Rigour (results may become a workshop paper)
- Record model name, exact version or tag, provider and date for every run. Results without them are not reported.
- Record the command that produced every report in `eval/reports/`.
- Report failures of the defences as plainly as the successes. Include adaptive attacks; without them results overstate the defences.
- In docs, mark each claim about prior work as read in the source (with section or page) or as inferred.

## Cost
- **The budget for the entire project is $0** (user, 2026-11-20; stored in `eval/budget.json`, enforced by the harness). No paid API calls of any kind.
- Free compute only: local Ollama, Kaggle's free GPU quota (30 h/week, resets Saturday; the user runs the notebooks), and the user's Claude plan usage. The plan may be used for Claude Code work and for the Phase 5 real-agent case study; keep that usage modest.
- Never use Claude Code subagents as the model under test: every subagent type has real tools. The only Claude Code experiment is the isolated Phase 5 case study in `docs/plans/phase-5-case-study.md`.
- Ask before anything that would cost money, however small, or use a large share of the Kaggle quota.

## Environment
- Windows 11, Docker Desktop, Ollama available. Shell: PowerShell or Git Bash.
- Familiar tools for the user: LangGraph, LiteLLM, Langfuse, QLoRA fine-tuning.
