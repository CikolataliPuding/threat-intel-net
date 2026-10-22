"""policy.yaml loading, validation and hot reload (PROJECT_SPEC Section 17.3, ADR-011).

Rules:
1. The file is polled by modification time (and reloaded on a `config.reload` message).
2. The new content is validated with Pydantic; if it is invalid, the old policy stays.
3. A `version` that is not greater than the current one is rejected.
4. The swap is atomic: a caller that already holds a `LoadedPolicy` keeps using it.
5. Writing `config_versions` and raising alerts is the caller's job (I/O); this module only
   reports what happened.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError
from threatnet_shared.schemas import PolicyConfig

log = logging.getLogger(__name__)


class PolicyError(Exception):
    """The policy file could not be read or did not validate."""


@dataclass(frozen=True)
class LoadedPolicy:
    """A validated policy. `raw` is the parsed YAML, for code that reads sections as mappings."""

    config: PolicyConfig
    raw: dict[str, Any]

    @property
    def version(self) -> int:
        return self.config.version


class ReloadOutcome(StrEnum):
    UNCHANGED = "unchanged"
    LOADED = "loaded"
    INVALID = "invalid"  # alert: old policy kept (Section 21)
    VERSION_NOT_INCREASED = "version_not_increased"  # alert: old policy kept


@dataclass(frozen=True)
class ReloadResult:
    outcome: ReloadOutcome
    version: int
    error: str | None = None


def parse_policy(text: str) -> LoadedPolicy:
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyError("policy file must contain a mapping")
    try:
        config = PolicyConfig.model_validate(raw)
    except ValidationError as exc:
        raise PolicyError(str(exc)) from exc
    return LoadedPolicy(config=config, raw=raw)


def load_policy(path: Path) -> LoadedPolicy:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read {path}: {exc}") from exc
    return parse_policy(text)


class PolicyStore:
    """Holds the current policy of one engine instance (Section 17.3)."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._current = load_policy(path)  # no valid policy at start-up: the engine must not start
        self._mtime = self._read_mtime()
        log.info("policy loaded", extra={"extra_fields": {"policy_version": self.current.version}})

    @property
    def current(self) -> LoadedPolicy:
        return self._current

    def reload_if_changed(self) -> ReloadResult:
        mtime = self._read_mtime()
        if mtime == self._mtime:
            return ReloadResult(ReloadOutcome.UNCHANGED, self._current.version)
        self._mtime = mtime
        return self.reload()

    def reload(self) -> ReloadResult:
        old = self._current.version
        try:
            candidate = load_policy(self._path)
        except PolicyError as exc:
            log.warning(
                "invalid policy, old policy kept", extra={"extra_fields": {"error": str(exc)}}
            )
            return ReloadResult(ReloadOutcome.INVALID, old, str(exc))
        if candidate.version <= old:
            error = f"version {candidate.version} is not greater than {old}"
            log.warning(
                "policy rejected, old policy kept", extra={"extra_fields": {"error": error}}
            )
            return ReloadResult(ReloadOutcome.VERSION_NOT_INCREASED, old, error)
        self._current = candidate  # one assignment: the swap is atomic for readers
        log.info("policy reloaded", extra={"extra_fields": {"policy_version": candidate.version}})
        return ReloadResult(ReloadOutcome.LOADED, candidate.version)

    def _read_mtime(self) -> float:
        try:
            return self._path.stat().st_mtime
        except OSError:
            return -1.0
