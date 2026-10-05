"""Cache-aside for provider results (PROJECT_SPEC Section 13.2, ADR-006).

key: ti:{provider}:{ip}    value: ProviderResult JSON    TTL: per provider, shorter if negative
"""

from __future__ import annotations

from redis.asyncio import Redis
from threatnet_shared.enums import ProviderStatus
from threatnet_shared.schemas import ProviderResult


class ReputationCache:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    @staticmethod
    def key(provider: str, ip: str) -> str:
        return f"ti:{provider}:{ip}"

    async def get(self, provider: str, ip: str) -> ProviderResult | None:
        raw = await self._redis.get(self.key(provider, ip))
        if raw is None:
            return None
        hit = ProviderResult.model_validate_json(raw)
        return hit.model_copy(update={"status": ProviderStatus.CACHED})

    async def set(self, result: ProviderResult, ip: str, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        await self._redis.set(
            self.key(result.provider, ip), result.model_dump_json(), ex=ttl_seconds
        )
