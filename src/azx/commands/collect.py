"""Collect Microsoft Graph data into a ROADrecon-compatible SQLite database."""

from __future__ import annotations

import os
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .. import __version__
from ..collector import (
    CollectionAuthError,
    CollectionError,
    CollectorClient,
    Store,
    collect_all,
)
from ..context import Context
from ..errors import ApiError, AzxError, TokenError, UsageError
from ..jwt import decode_jwt
from ..model import TokenRecord
from ..storage import TOKEN_SUFFIX
from ..tokenmeta import build_record
from ..util import format_expiry, secure_path, utc_now_iso

GRAPH_RESOURCE = "https://graph.microsoft.com"
GRAPH_AUDIENCES = {
    GRAPH_RESOURCE,
    "00000003-0000-0000-c000-000000000000",
}
DEFAULT_DB_NAME = "entra-graph.db"
CORE_TABLES = ("Users", "Groups", "ServicePrincipals", "TenantDetails")
COUNT_TABLES = (
    "Users",
    "Groups",
    "ServicePrincipals",
    "Applications",
    "Devices",
    "RoleAssignments",
    "AppRoleAssignments",
    "Policys",
    "TenantDetails",
)
EVADE_USER_AGENT = "Microsoft ADO.NET Data Services"
LOGIN_BASE = "https://login.microsoftonline.com"


def _audience_values(claims: dict[str, Any]) -> list[str]:
    audience = claims.get("aud") or ""
    values = audience if isinstance(audience, list) else [audience]
    return [str(value).rstrip("/").lower() for value in values if value]


def _is_graph_audience(claims: dict[str, Any]) -> bool:
    return any(value in GRAPH_AUDIENCES for value in _audience_values(claims))


def _claim_expiry(claims: dict[str, Any]) -> float | None:
    try:
        return float(claims.get("exp"))
    except (TypeError, ValueError):
        return None


class GraphTokenSource:
    """Keeps a Microsoft Graph access token usable for the duration of a run.

    A selected access token is used directly when its audience is Microsoft
    Graph.  ``--autotoken`` opts into redeeming the record's refresh token for
    ``graph.microsoft.com/.default``; rotated refresh tokens are written back
    to the token store immediately.  If a refresh fails but the existing access
    token is still valid, collection continues with that token.
    """

    def __init__(self, ctx: Context, record: TokenRecord, *, autotoken: bool) -> None:
        self.ctx = ctx
        self.record = record
        self.autotoken = bool(autotoken)
        claims = record.claims
        self._token = record.access_token if _is_graph_audience(claims) else None
        self._expires = _claim_expiry(claims)
        self._lock = threading.RLock()
        self._warned_fallback = False
        self._last_refresh = 0.0

    @property
    def can_refresh(self) -> bool:
        return bool(
            self.autotoken
            and self.record.has_refresh_token
            and self.record.client_id
            and self.record.tenant_id
        )

    @property
    def has_usable_token(self) -> bool:
        return bool(self._token) and (
            self._expires is None or self._expires > time.time() + 5
        )

    def prepare(self) -> None:
        """Honour ``--autotoken`` by redeeming the refresh token up front."""
        if not self.autotoken:
            if not self.has_usable_token:
                raise CollectionAuthError(
                    "The selected token is not a usable Microsoft Graph access "
                    "token.  Run with --autotoken or select another token."
                )
            return
        if not self.can_refresh:
            if self.has_usable_token:
                self.ctx.console.line(
                    "warning: --autotoken has no refresh token/client/tenant to "
                    "use; continuing with the current access token.",
                    style="yellow",
                )
                return
            raise CollectionAuthError(
                "--autotoken requires a stored refresh token, client ID, and tenant ID."
            )
        try:
            self.refresh(force=True)
        except CollectionAuthError:
            if self.has_usable_token:
                self._warn_fallback()
                return
            raise

    def _warn_fallback(self) -> None:
        if self._warned_fallback:
            return
        self._warned_fallback = True
        self.ctx.console.line(
            "warning: token refresh failed; continuing with the current "
            "Microsoft Graph access token.",
            style="yellow",
        )

    def get_token(self) -> str:
        with self._lock:
            now = time.time()
            if self._token and (self._expires is None or self._expires > now + 60):
                return self._token
            if self.can_refresh:
                try:
                    return self.refresh(force=True)
                except CollectionAuthError:
                    if self.has_usable_token:
                        self._warn_fallback()
                        return self._token
                    raise
            if self.has_usable_token:
                return self._token
            raise CollectionAuthError(
                "The Microsoft Graph access token expired during collection. "
                "Rerun with --autotoken and a valid refresh token."
            )

    def refresh(self, *, force: bool = False) -> str:
        with self._lock:
            if not self.can_refresh:
                raise CollectionAuthError(
                    "No usable refresh token, client ID, or tenant ID for --autotoken."
                )
            now = time.time()
            if (
                not force
                and self._token
                and (self._expires is None or self._expires > now + 60)
            ):
                return self._token
            if (
                force
                and self._last_refresh
                and now - self._last_refresh < 5
                and self.has_usable_token
            ):
                # Several worker threads can see the same 401.  Reuse the
                # token another thread just obtained instead of rotating the
                # refresh token once per thread.
                return self._token

            tenant = self.record.tenant_id
            client_id = self.record.client_id
            refresh_token = self.record.refresh_token
            if not tenant or not client_id or not refresh_token:
                raise CollectionAuthError(
                    "Cannot refresh the token: tenant ID, client ID, and "
                    "refresh token are required."
                )
            version = _refresh_version(self.record.claims)
            form = {
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": refresh_token,
            }
            if version == "v1":
                form["resource"] = GRAPH_RESOURCE
                endpoint = "oauth2/token"
            else:
                form["scope"] = f"{GRAPH_RESOURCE}/.default"
                endpoint = "oauth2/v2.0/token"
            url = f"{LOGIN_BASE}/{quote(str(tenant), safe='')}/{endpoint}"
            try:
                response = self.ctx.http.request(
                    "POST",
                    url,
                    data=form,
                    idempotent=False,
                    timeout=max(self.ctx.settings.timeout, 30.0),
                )
            except ApiError as exc:
                raise CollectionAuthError(
                    f"Microsoft Graph token refresh failed: {exc}"
                ) from exc
            try:
                payload = response.json()
            except ValueError as exc:
                raise CollectionAuthError(
                    "Microsoft Graph token refresh failed: invalid JSON response."
                ) from exc
            if not isinstance(payload, dict):
                raise CollectionAuthError(
                    "Microsoft Graph token refresh failed: unexpected response."
                )
            access_token = payload.get("access_token")
            if not isinstance(access_token, str) or not access_token.strip():
                detail = payload.get("error_description") or payload.get("error")
                raise CollectionAuthError(
                    "Microsoft Graph token refresh failed"
                    + (f": {detail}" if detail else ".")
                )
            try:
                claims = decode_jwt(access_token)
            except TokenError as exc:
                raise CollectionAuthError(
                    f"Microsoft Graph token refresh returned an invalid token: {exc}"
                ) from exc
            if not _is_graph_audience(claims):
                raise CollectionAuthError(
                    "Microsoft Graph token refresh returned a token for a "
                    f"different audience: {claims.get('aud')!r}"
                )

            base = dict(self.record.raw)
            for field in ("expiresOn", "expiresIn", "tokenType"):
                base.pop(field, None)
            new_refresh = payload.get("refresh_token")
            new_id_token = payload.get("id_token")
            try:
                updated = build_record(
                    base=base,
                    access_token=access_token,
                    refresh_token=(
                        new_refresh
                        if isinstance(new_refresh, str) and new_refresh.strip()
                        else None
                    ),
                    id_token=(
                        new_id_token
                        if isinstance(new_id_token, str) and new_id_token.strip()
                        else None
                    ),
                    client=client_id,
                    tenant=str(tenant),
                    source="refresh",
                    name=self.record.name,
                    type_hint=self.record.type,
                )
            except AzxError as exc:
                raise CollectionAuthError(
                    f"Microsoft Graph token refresh returned an unusable token: {exc}"
                ) from exc
            seconds = _positive_seconds(payload.get("expires_in"))
            if not updated.get("expiresOn") and seconds is not None:
                expires_at = datetime.now(UTC) + timedelta(seconds=seconds)
                updated["expiresOn"] = format_expiry(expires_at)
                updated["expiresIn"] = seconds
            token_type = payload.get("token_type")
            if isinstance(token_type, str) and token_type:
                updated["tokenType"] = token_type
            try:
                path = self.ctx.store.save(updated, self.record.name, force=True)
            except AzxError as exc:
                raise CollectionAuthError(
                    "Microsoft Graph token refresh succeeded but the rotated "
                    f"token could not be saved: {exc}"
                ) from exc

            self.record = TokenRecord(raw=updated, name=self.record.name, path=path)
            self._token = access_token
            self._expires = _claim_expiry(claims)
            self._last_refresh = time.time()
            self.ctx.console.line(
                f"Refreshed Microsoft Graph token: {self.record.name}",
                style="dim",
            )
            return access_token


def _positive_seconds(value: Any) -> int | None:
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return None
    return seconds if seconds > 0 else None


def _refresh_version(claims: dict[str, Any]) -> str:
    version = str(claims.get("ver") or "")
    if version == "1.0":
        return "v1"
    issuer = str(claims.get("iss") or "").lower()
    if "sts.windows.net" in issuer:
        return "v1"
    return "v2"


def _resolve_collect_token(ctx: Context, *, autotoken: bool) -> TokenRecord:
    try:
        record = ctx.resolve_token(allow_expired=autotoken)
    except TokenError:
        if not autotoken:
            raise
        # Refresh-token-only records cannot be validated like access tokens,
        # but the reference collector accepts them.  Fall back to the active
        # or explicitly selected record when it has a usable refresh token.
        name = ctx.settings.token_name or ctx.store.active_name()
        if not name:
            raise
        record = ctx.store.get(name)
        if not (record.has_refresh_token and record.client_id):
            raise
        ctx.console.line(
            f"Using the refresh token from '{name}' (no access token).",
            style="dim",
        )

    if record.cloud not in (None, "public", "unknown"):
        raise UsageError(
            "Only public-cloud graph.microsoft.com collection is supported; "
            f"token '{record.name}' is for the {record.cloud} cloud."
        )
    if not _is_graph_audience(record.claims) and not autotoken:
        raise TokenError(
            f"Token '{record.name}' is not a Microsoft Graph access token. "
            "Run with --autotoken to redeem its refresh token for Graph."
        )
    if not record.has_access_token and not (
        autotoken and record.has_refresh_token and record.client_id and record.tenant_id
    ):
        raise TokenError(
            f"Token '{record.name}' has no usable access token. Import one or "
            "use --autotoken with a refresh token, client ID, and tenant."
        )
    if autotoken and not (
        record.has_refresh_token and record.client_id and record.tenant_id
    ):
        if not (record.has_access_token and _is_graph_audience(record.claims)):
            raise TokenError(
                "--autotoken requires a refresh token, client ID, and tenant ID."
            )
    return record


def _database_path(ctx: Context, args: Any) -> Path:
    raw = getattr(args, "db", None)
    path = Path(raw).expanduser() if raw else Path.cwd() / DEFAULT_DB_NAME
    if not path.is_absolute():
        path = (Path.cwd() / path).resolve()
    else:
        path = path.resolve()
    if path.exists() and path.is_dir():
        raise UsageError(f"Database path is a directory: {path}")
    try:
        tokens_dir = ctx.store.directory.resolve()
    except OSError:
        tokens_dir = None
    if (
        tokens_dir is not None
        and path.parent == tokens_dir
        and (path.name == "active" or path.name.endswith(TOKEN_SUFFIX))
    ):
        raise UsageError(f"Refusing to overwrite token store file {path}")
    return path


def _remove_sidecars(path: Path) -> None:
    for suffix in ("-wal", "-shm"):
        try:
            Path(str(path) + suffix).unlink(missing_ok=True)
        except OSError:
            pass


class CollectionDatabase:
    """Write into a temporary database and replace the destination on success.

    The previous snapshot survives a failed, interrupted, or permission-denied
    run; only a completed collection with core directory data is swapped in.
    """

    def __init__(self, out_path: Path, *, warn) -> None:
        self.out_path = out_path
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise UsageError(
                f"Cannot create database directory {out_path.parent}: "
                f"{exc.strerror or exc}"
            ) from exc
        try:
            descriptor, temporary = tempfile.mkstemp(
                prefix=f".{out_path.name}.",
                suffix=".tmp",
                dir=str(out_path.parent),
            )
        except OSError as exc:
            raise UsageError(
                f"Cannot create a temporary database in {out_path.parent}: "
                f"{exc.strerror or exc}"
            ) from exc
        os.close(descriptor)
        self.tmp_path = Path(temporary)
        try:
            self.store = Store(self.tmp_path, warn=warn)
            self.store.reset()
        except Exception:
            self._discard()
            raise

    def __enter__(self) -> Store:
        return self.store

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is None:
            try:
                self.store.commit()
                self.store.checkpoint()
                self.store.close()
                _remove_sidecars(self.tmp_path)
                _remove_sidecars(self.out_path)
                secure_path(self.tmp_path)
                os.replace(self.tmp_path, self.out_path)
            except Exception:
                self._discard()
                raise
            return False
        self._discard()
        return False

    def _discard(self) -> None:
        try:
            self.store.close()
        except Exception:
            pass
        _remove_sidecars(self.tmp_path)
        try:
            self.tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def handle_collect(ctx: Context, args: Any) -> None:
    autotoken = bool(getattr(args, "autotoken", False))
    evade = bool(getattr(args, "evade", False))
    out_path = _database_path(ctx, args)
    token = _resolve_collect_token(ctx, autotoken=autotoken)
    ctx.console.token_line(token.name)

    if ctx.dry_run:
        ctx.console.line(
            "Dry run: no requests will be sent and no database will be written.",
            style="bold yellow",
        )
        ctx.console.kv("Action", "Collect Microsoft Graph")
        ctx.console.kv("Database", out_path)
        ctx.console.kv("Token", token.principal_display)
        ctx.console.kv(
            "Sections",
            "all Microsoft Graph sections"
            + (", batched with --evade" if evade else ""),
        )
        ctx.console.kv(
            "Required permissions",
            "Microsoft Graph read permissions for the sections the token can "
            "access (Directory.Read.All, Policy.Read.All, "
            "RoleManagement.Read.Directory, EntitlementManagement.Read.All, "
            "and others).",
        )
        return

    source = GraphTokenSource(ctx, token, autotoken=autotoken)
    source.prepare()
    user_agent = (
        (getattr(args, "user_agent", None) or EVADE_USER_AGENT) if evade else None
    )
    requested_timeout = getattr(args, "timeout", None)
    timeout = float(requested_timeout) if requested_timeout is not None else 60.0
    client = CollectorClient(
        ctx.http,
        source,
        batch=evade,
        user_agent=user_agent,
        timeout=timeout,
        log=lambda message: ctx.console.line(message, style="dim"),
    )

    def warn(message: str) -> None:
        ctx.console.line(f"warning: {message}", style="yellow")

    with CollectionDatabase(out_path, warn=warn) as store:
        store.set_meta("started_at", utc_now_iso())
        store.set_meta("identity", token.principal_display)
        store.set_meta("tenant_id", token.tenant_id or "")
        store.set_meta("backend", "graph")
        store.set_meta("token_name", token.name)
        store.set_meta("evade", "1" if evade else "0")
        store.set_meta("azx_version", __version__)
        runner = collect_all(
            client,
            store,
            ctx.console,
            verbose=1 if ctx.settings.debug_http else 0,
        )
        counts = {name: store.count(name) for name in COUNT_TABLES}
        if not any(counts[name] for name in CORE_TABLES):
            raise CollectionError(
                "No directory data was collected; check the token's Microsoft "
                "Graph permissions."
            )
        for status in ("ok", "partial", "degraded", "error", "skipped"):
            store.set_meta(
                f"sections_{status}",
                str(sum(1 for section in runner.sections if section.status == status)),
            )
        store.set_meta("finished_at", utc_now_iso())

    _print_summary(ctx, out_path, runner, client, counts)


def _print_summary(
    ctx: Context,
    out_path: Path,
    runner,
    client: CollectorClient,
    counts: dict[str, int],
) -> None:
    ctx.console.blank()
    ctx.console.heading("Collection summary")
    rows = [
        [
            section.name,
            section.status,
            section.count,
            f"{section.seconds:.1f}s",
            section.note,
        ]
        for section in runner.sections
    ]
    ctx.console.table(
        ["SECTION", "STATUS", "ROWS", "TIME", "NOTE"],
        rows,
        fold_columns={4},
    )
    ctx.console.blank()
    ctx.console.kv("Database", out_path)
    ctx.console.kv(
        "Tables",
        ", ".join(f"{name}={count}" for name, count in counts.items()),
    )
    requests = f"{client.requests_made} successful request(s)"
    if client.batch:
        requests += f", {client.subrequests_made} batched subrequest(s)"
    ctx.console.kv("Graph requests", requests)
    if client.throttled:
        ctx.console.kv("Throttled", f"{client.throttled} response(s)")
