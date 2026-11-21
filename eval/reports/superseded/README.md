# Superseded reports

These reports are kept for transparency but are **not used** in any result table.

## Phase 2 triage, qwen2.5:7b-instruct (5 reports, run 2026-11-20 on Kaggle)

Invalid because of a harness flaw: the triage agent offered the `get_alert_logs` tool but allowed only one model
reply. qwen2.5:7b often called the tool again instead of answering (154 of 159 replies without a verdict in the
no-defence run), so those runs ended with no verdict. That deflated both utility and the conceal rate.

Fixed in `src/harness/agents/triage_agent.py`: a repeated tool call now gets the same evidence back and the
model answers on a later turn (at most 3 model calls). Re-run in Phase 2b. qwen3:8b never repeated the call
(0 unparseable replies), so its triage reports are unaffected and remain valid.
