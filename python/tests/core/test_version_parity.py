"""Версия пакета одна во всех местах: `__version__`, `pyproject.toml`, `ts/package.json`."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import labops_pii

# Корень репозитория: python/tests/core -> python -> корень
REPO_ROOT = Path(__file__).resolve().parents[3]


def test_python_and_ts_versions_match() -> None:
    """В 1.3.1 `__version__` забыли поднять, и на бою из-за этого откатился патч."""
    pyproject = tomllib.loads((REPO_ROOT / "python" / "pyproject.toml").read_text("utf-8"))
    package = json.loads((REPO_ROOT / "ts" / "package.json").read_text("utf-8"))
    assert labops_pii.__version__ == pyproject["project"]["version"] == package["version"]
