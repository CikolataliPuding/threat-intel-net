"""Motor girişi (PROJECT_SPEC Bölüm 13, 18.4).

Durumsuzdur; iki örnek aynı kuyruğu dinler (ADR-012).
SIGTERM: yeni mesaj alma, elindekini bitir, ack'le, çık (en fazla 20 sn).
Sıra: ÖNCE YAZ, SONRA YAYINLA, EN SON ACK.
"""
from __future__ import annotations

import asyncio

from threatnet_shared.logging import setup

log = setup("engine")


async def main() -> None:
    log.info("engine starting")
    raise NotImplementedError("TODO(spec: Bölüm 13)")


if __name__ == "__main__":
    asyncio.run(main())
