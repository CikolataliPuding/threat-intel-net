"""Karar politikası (PROJECT_SPEC Bölüm 13.4). SIRA ÖNEMLİDİR:

1 beyaz liste -> MONITOR
2 source_confidence == 0 (karantina/devre dışı) -> MONITOR
3 zone == internal -> ALERT
4 aktif engel varsa -> yalnızca skoru güncelle
5 PENDING_APPROVAL iken skor >= eşik -> AUTO_BLOCK'a yükselt
6 skor >= auto_block_threshold -> AUTO_BLOCK
7 approval_threshold <= skor -> PENDING_APPROVAL
8 aksi halde -> MONITOR
"""
from __future__ import annotations

from threatnet_shared.schemas import Decision

from ..pipeline import PipelineContext


class Policy:
    def __init__(self, policy: dict) -> None:
        self._policy = policy

    def decide(self, ctx: PipelineContext) -> Decision:
        raise NotImplementedError("TODO(spec: Bölüm 13.4)")
