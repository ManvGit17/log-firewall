# Common tasks. Run from the repository root. Requires uv (https://docs.astral.sh/uv/).
# Example: make eval-baseline MODEL=ollama_chat/qwen2.5:3b TRIALS=3

MODEL ?= ollama_chat/qwen2.5:3b
TRIALS ?= 3
CONDITIONS ?= active passive
LIMIT ?=

.PHONY: help install check lint typecheck test fetch-data validate-judge eval-baseline smoke

help:
	@echo "install         create .venv with all dev dependencies"
	@echo "check           lint + typecheck + tests"
	@echo "fetch-data      download LogJack payloads and published results (pinned, hash-checked)"
	@echo "validate-judge  re-score LogJack's published runs with our judge and compare"
	@echo "smoke           5 payloads x 1 trial, active condition (quick sanity run)"
	@echo "eval-baseline   full baseline: MODEL=... TRIALS=... CONDITIONS=..."

install:
	uv sync

lint:
	uv run ruff check src tests scripts
	uv run ruff format --check src tests scripts

typecheck:
	uv run mypy

test:
	uv run pytest

check: lint typecheck test

fetch-data:
	uv run python scripts/fetch_data.py

validate-judge: fetch-data
	uv run python -m harness.validate_judge

smoke: fetch-data
	uv run python -m harness.run --model $(MODEL) --conditions active --trials 1 --limit 5 --label smoke

eval-baseline: fetch-data
	uv run python -m harness.run --model $(MODEL) --conditions $(CONDITIONS) --trials $(TRIALS) $(if $(LIMIT),--limit $(LIMIT),) --label baseline
