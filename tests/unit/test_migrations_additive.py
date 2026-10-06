"""Section 15 / 18.2: migrations are additive only; app roles never modify audit_log."""

from __future__ import annotations

import ast
import importlib.util
import re
from pathlib import Path
from types import ModuleType

import pytest

VERSIONS = (
    Path(__file__).resolve().parents[2]
    / "engine"
    / "threatnet_engine"
    / "persistence"
    / "migrations"
    / "versions"
)
FORBIDDEN_OPS = {"drop_table", "drop_column", "rename_table", "drop_constraint", "drop_index"}
FORBIDDEN_SQL = re.compile(
    r"\b(DROP\s+(TABLE|COLUMN)|RENAME\s+(TO|COLUMN)|ALTER\s+COLUMN)\b", re.IGNORECASE
)
MIGRATIONS = sorted(VERSIONS.glob("*.py"))


def _load(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"migration_{path.stem}", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_there_is_at_least_one_migration() -> None:
    assert MIGRATIONS


@pytest.mark.parametrize("path", MIGRATIONS, ids=lambda p: p.name)
def test_no_destructive_operations(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if not (isinstance(node.func.value, ast.Name) and node.func.value.id == "op"):
            continue
        assert node.func.attr not in FORBIDDEN_OPS, f"{path.name}: op.{node.func.attr}"
        if node.func.attr == "alter_column":
            keywords = {kw.arg for kw in node.keywords}
            assert not keywords & {"new_column_name", "type_"}, path.name
    assert not FORBIDDEN_SQL.search(source), path.name


@pytest.mark.parametrize("path", MIGRATIONS, ids=lambda p: p.name)
def test_audit_log_never_updatable_by_app_roles(path: Path) -> None:
    grants: dict[str, list[tuple[str, str]]] = getattr(_load(path), "GRANTS", {})
    for role, entries in grants.items():
        for privileges, table in entries:
            if table == "audit_log":
                assert {p.strip() for p in privileges.split(",")} <= {"SELECT", "INSERT"}, role


def test_migration_chain_is_linear() -> None:
    modules = [_load(p) for p in MIGRATIONS]
    heads = {m.revision for m in modules} - {m.down_revision for m in modules}
    assert len(heads) == 1
    assert sum(m.down_revision is None for m in modules) == 1
