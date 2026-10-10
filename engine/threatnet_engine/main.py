"""Engine entry point (PROJECT_SPEC Sections 13, 18.4).

Stateless; two instances consume the same queue (ADR-012).
SIGTERM: stop consuming, finish in-flight messages, ack, exit (at most 20 s).
Order: WRITE FIRST, THEN PUBLISH, ACK LAST.
"""

from __future__ import annotations

import asyncio

from threatnet_shared.logging import setup

log = setup("engine")


async def main() -> None:
    log.info("engine starting")
    raise NotImplementedError("TODO(spec: Section 13)")


if __name__ == "__main__":
    asyncio.run(main())
