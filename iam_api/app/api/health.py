"""Liveness and readiness probes (SDD §14, Blueprint §9.1.1).

Health responses expose no dependency names, errors or tenant data. Liveness
never depends on external systems; readiness covers PostgreSQL (including the
least-privilege role check) and Redis, but not Entra.
"""

import asyncio
from typing import Protocol

from fastapi import APIRouter, Request, Response, status


class ReadinessProbe(Protocol):
    """A dependency that can report whether it is ready to serve traffic."""

    async def is_ready(self) -> bool:
        """Return whether the dependency is usable."""
        ...


router = APIRouter(prefix="/iam/health", include_in_schema=False)


@router.get("/live")
async def liveness() -> dict[str, str]:
    """Process is running."""
    return {"status": "ok"}


@router.get("/ready")
async def readiness(request: Request, response: Response) -> dict[str, str]:
    """All required dependencies are reachable and safely configured."""
    probes: list[ReadinessProbe] = list(request.app.state.readiness_probes)
    results = await asyncio.gather(*(probe.is_ready() for probe in probes))
    if not all(results):
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "unavailable"}
    return {"status": "ok"}
