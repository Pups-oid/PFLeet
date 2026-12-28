from __future__ import annotations

from fastapi import APIRouter

from . import (
    alerts,
    audit,
    auth,
    backups,
    central,
    channels,
    dashboard,
    firewall,
    hygiene,
    logging as logging_api,
    network,
    nodes,
    packages,
    provisioning,
    users,
    verification,
    vpn,
)

api_router = APIRouter(prefix="/api")
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(nodes.router)
api_router.include_router(firewall.router)
api_router.include_router(backups.router)
api_router.include_router(vpn.router)
api_router.include_router(alerts.router)
api_router.include_router(channels.router)
api_router.include_router(audit.router)
api_router.include_router(dashboard.router)
api_router.include_router(central.router)
api_router.include_router(central.stats_router)
api_router.include_router(packages.router)
api_router.include_router(hygiene.router)
api_router.include_router(logging_api.router)
api_router.include_router(network.router)
api_router.include_router(verification.router)
api_router.include_router(provisioning.router)
