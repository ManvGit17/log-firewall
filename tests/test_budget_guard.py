import pytest

import harness.run as run_mod


def test_paid_model_refused_at_zero_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(run_mod, "paid_budget_usd", lambda: 0.0)

    def must_not_be_called(*a: object, **k: object) -> None:
        raise AssertionError("a paid model got past the budget guard")

    monkeypatch.setattr(run_mod, "model_details", must_not_be_called)
    assert run_mod.main(["--model", "anthropic/claude-haiku-5-5", "--trials", "1"]) == 3


def test_repository_budget_is_zero() -> None:
    assert run_mod.paid_budget_usd() == 0.0
