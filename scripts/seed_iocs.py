"""Seed the documentation-safe CTI sample feed."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

from app.db import init_db, session_scope  # noqa: E402
from app.services.bootstrap import seed_iocs  # noqa: E402


async def main() -> None:
    await init_db()
    async with session_scope() as session:
        inserted = await seed_iocs(session, only_if_empty=False)
        print(f"inserted={inserted}")


if __name__ == "__main__":
    asyncio.run(main())
