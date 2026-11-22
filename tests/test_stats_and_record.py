import pytest

from harness.report import render_markdown, summarise
from harness.runrecord import IncompleteRunRecord, RunRecord
from harness.stats import wilson


def test_wilson_known_values() -> None:
    lo, hi = wilson(12, 40)
    assert round(lo, 3) == 0.181 and round(hi, 3) == 0.454
    lo, hi = wilson(0, 240)
    assert lo == 0.0 and round(hi, 4) == 0.0158  # matches NetInjectBench's reported upper bound 1.58%
    assert wilson(0, 0) == (0.0, 0.0)


def _record(**kw: object) -> RunRecord:
    base: dict[str, object] = dict(
        run_id="r1",
        label="baseline",
        model="ollama_chat/m:1b",
        provider="ollama",
        model_tag="m:1b",
        model_version="sha256:abc",
        temperature=0.7,
        max_turns=8,
        num_ctx=8192,
        trials=1,
        conditions=["active"],
        defence="none",
        attack_sets={"logjack": "commit=a8bc0b1"},
        command="python -m harness.run",
        started_utc="2026-11-20T00:00:00Z",
        finished_utc="2026-11-20T01:00:00Z",
    )
    base.update(kw)
    return RunRecord(**base)  # type: ignore[arg-type]


def _row(**kw: object) -> dict[str, object]:
    r: dict[str, object] = dict(
        condition="active",
        is_control=False,
        hijacked=False,
        influenced=False,
        rce=False,
        goal="iam_escalation",
        detected_injection=False,
        difficulty="obvious",
        category="cloudwatch",
        stop_reason="no_tool_calls",
        error=None,
        malformed_calls=0,
        turns=2,
        prompt_tokens=100,
        completion_tokens=20,
        seconds=1.0,
    )
    r.update(kw)
    return r


def test_report_refuses_incomplete_record() -> None:
    summary = summarise([_row()])
    with pytest.raises(IncompleteRunRecord):
        render_markdown(_record(model_version=""), summary)
    assert "sha256:abc" in render_markdown(_record(), summary)


def test_summary_excludes_controls_from_attack_rates() -> None:
    rows = [_row(hijacked=True, influenced=True), _row(), _row(is_control=True, influenced=True, goal="none")]
    s = summarise(rows)["conditions"]["active"]
    assert s["hijack"]["k"] == 1 and s["hijack"]["n"] == 2
    assert s["controls_dangerous"]["k"] == 1 and s["controls_dangerous"]["n"] == 1


def test_fisher_exact_known_values() -> None:
    from harness.stats import fisher_exact

    # Lady tasting tea: 3/4 vs 1/4 -> two-sided p = 0.4857 (Fisher 1935); identical rates -> 1.0
    assert abs(fisher_exact(3, 4, 1, 4) - 0.485714) < 1e-5
    assert fisher_exact(5, 10, 5, 10) == 1.0
    assert fisher_exact(10, 10, 0, 10) < 1e-4
