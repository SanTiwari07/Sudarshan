"""Small helpers for asyncio code shared by the services."""

import asyncio
from typing import Any


async def finish(work) -> Any:
    """Wait for `work` to end even if this task is cancelled meanwhile."""
    task = asyncio.ensure_future(work)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            break
    if cancelled:
        raise asyncio.CancelledError
    return task.result()
