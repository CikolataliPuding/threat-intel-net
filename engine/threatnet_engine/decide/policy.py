"""Decision policy (PROJECT_SPEC Section 13.4). ORDER MATTERS:

1 whitelisted -> MONITOR
2 source_confidence == 0 (quarantined/disabled sensor) -> MONITOR
3 zone == internal -> ALERT
4 active block exists -> only update the score
5 PENDING_APPROVAL and score >= threshold -> escalate to AUTO_BLOCK
6 score >= auto_block_threshold -> AUTO_BLOCK
7 approval_threshold <= score -> PENDING_APPROVAL
8 otherwise -> MONITOR
"""

from __future__ import annotations

from typing import Any

from threatnet_shared.schemas import Decision

from ..pipeline import PipelineContext


class Policy:
    def __init__(self, policy: dict[str, Any]) -> None:
        self._policy = policy

    def decide(self, ctx: PipelineContext) -> Decision | None:
        """None: no new decision is produced (step 4 — with an active block only the score is updated)."""
        raise NotImplementedError("TODO(spec: Section 13.4)")
