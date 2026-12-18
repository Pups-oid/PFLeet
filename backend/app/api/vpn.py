from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Node, User
from ..pfsense import PfSenseError, pfsense_client
from ..services.serializers import sanitize_vpn_data
from .deps import get_current_user, get_db, get_runtime

router = APIRouter(prefix="/nodes/{node_id}/vpn", tags=["vpn"])

_KEYS = [
    "ipsec_sas",
    "openvpn_servers",
    "openvpn_clients",
    "wireguard_tunnels",
    "wireguard_peers",
]


@router.get("")
async def get_vpn_status(
    node_id: int,
    request: Request,
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    node = await db.get(Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Узел не найден")
    runtime = get_runtime(request)
    try:
        async with pfsense_client(runtime, node) as client:
            results = await asyncio.gather(
                client.get_ipsec_sas(),
                client.get_openvpn_servers(),
                client.get_openvpn_clients(),
                client.get_wireguard_tunnels(),
                client.get_wireguard_peers(),
                return_exceptions=True,
            )
    except PfSenseError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    data: dict[str, Any] = {}
    errors: list[str] = []
    for key, result in zip(_KEYS, results):
        if isinstance(result, Exception):
            errors.append(str(result))
            data[key] = []
        else:
            data[key] = sanitize_vpn_data(result or [])
    if len(errors) == len(_KEYS):
        raise HTTPException(status_code=502, detail=errors[0])
    data["errors"] = errors
    return data
