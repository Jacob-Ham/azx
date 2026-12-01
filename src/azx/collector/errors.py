"""Collector-specific error types."""

from __future__ import annotations

from ..errors import AuthError, AzxError


class CollectionError(AzxError):
    """The collection completed without usable directory data."""

    exit_code = 2


class CollectionAuthError(AuthError):
    """The collector could not acquire or keep a Microsoft Graph token."""


class StoreError(AzxError):
    """The collector database could not be written safely."""
