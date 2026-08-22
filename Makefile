# QAIF developer Makefile.
# Portable to macOS/BSD userland: recipes only invoke Python tools; no GNU-only
# flags (no `sed -i`, no `find -printf`, no coreutils extensions).

VENV := .venv
BIN  := $(VENV)/bin
PY   := $(BIN)/python

.DEFAULT_GOAL := help
.PHONY: help install lint type test format hooks secrets-baseline clean

help:
	@echo "QAIF make targets:"
	@echo "  make install          Create .venv (Python 3.12 via pyenv) and install dev deps"
	@echo "  make lint             ruff format --check + ruff check"
	@echo "  make type             mypy --strict"
	@echo "  make test             pytest with coverage"
	@echo "  make format           ruff format + ruff check --fix"
	@echo "  make hooks            install the pre-commit git hook"
	@echo "  make secrets-baseline (re)generate .secrets.baseline"
	@echo "  make clean            remove caches and build artifacts"

install:
	pyenv exec python -m venv $(VENV)
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -e ".[dev]"

lint:
	$(BIN)/ruff format --check .
	$(BIN)/ruff check .

type:
	$(BIN)/mypy .

test:
	$(BIN)/pytest

format:
	$(BIN)/ruff format .
	$(BIN)/ruff check --fix .

hooks:
	$(BIN)/pre-commit install

secrets-baseline:
	$(BIN)/detect-secrets scan > .secrets.baseline

clean:
	rm -rf .mypy_cache .ruff_cache .pytest_cache htmlcov .coverage
	find . -type d -name __pycache__ -exec rm -rf {} +
