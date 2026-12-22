# One command for everything the CI runs: make check
.PHONY: check lint typecheck test format example

check: lint typecheck test

lint:
	uv run ruff check .
	uv run ruff format --check .

typecheck:
	uv run mypy

test:
	uv run pytest

format:
	uv run ruff format .
	uv run ruff check --fix .

# Rewrite the generated files: the example run from the fixtures, and the event
# reference in the README from the JSON Schema.
example:
	uv run python scripts/record_example.py
	uv run python scripts/render_event_reference.py
