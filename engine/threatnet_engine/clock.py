"""Injectable clock (PROJECT_SPEC Section 29): time-dependent logic is tested without sleep."""

from __future__ import annotations

import time
from collections.abc import Callable

# Seconds since the epoch, like time.time().
Clock = Callable[[], float]

system_clock: Clock = time.time
