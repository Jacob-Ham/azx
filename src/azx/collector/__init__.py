"""Microsoft Graph to ROADrecon-compatible SQLite collector."""

from __future__ import annotations

from .client import BatchPagedResult, CollectorClient, Degraded
from .collectors import Runner, collect_all
from .errors import CollectionAuthError, CollectionError, StoreError
from .store import Store

__all__ = [
    "BatchPagedResult",
    "CollectionAuthError",
    "CollectionError",
    "CollectorClient",
    "Degraded",
    "Runner",
    "Store",
    "StoreError",
    "collect_all",
]
