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
from ..tokenmeta import build_record
from ..storage import TOKEN_SUFFIX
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


REFRESH_SKEW_SECONDS = 60.0


def _refresh_version(claims: dict[str, Any]) -> str:
    version = str(claims.get("ver") or "")
    if version == "1.0":
        return "v1"
    issuer = str(claims.get("iss") or "").lower()
    if "sts.windows.net" in issuer:
        return "v1"
    return "v2"


class GraphTokenSource:
    """Serve the selected Graph token and optionally refresh it on expiry.

    ``--autorefresh`` redeems the record's refresh token for a new Graph access
    token when the current token is expired or within
    :data:`REFRESH_SKEW_SECONDS` of expiring.  A notification is printed only
    when a refresh actually happens; rotated refresh tokens are saved
    immediately.
    """

    def __init__(
        self,
        ctx: Context,
        record: TokenRecord,
        *,
        autorefresh: bool,
    ) -> None:
        self.ctx = ctx
        self.record = record
        self.autorefresh = bool(autorefresh)
        self._token = record.access_token or ""
        self._expires = _claim_expiry(record.claims)
        self._lock = threading.Lock()

    @property
    def can_refresh(self) -> bool:
        return bool(
            self.record.has_refresh_token
            and self.record.client_id
            and self.record.tenant_id
        )

    def _near_expiry(self) -> bool:
        return (
            self._expires is not None
            and self._expires <= time.time() + REFRESH_SKEW_SECONDS
        )

    def prepare(self) -> None:
        """Refresh before collection if ``--autorefresh`` is needed."""
        if not self.autorefresh or not self._near_expiry():
            return
        if not self.can_refresh:
            raise CollectionAuthError(
                "The Microsoft Graph access token is expiring and "
                "--autorefresh has no refresh token, client ID, or tenant ID."
            )
        with self._lock:
            if self._near_expiry():
                self._refresh_locked()

    def get_token(self) -> str:
        with self._lock:
            if not self._near_expiry():
                return self._token
            if self.autorefresh and self.can_refresh:
                return self._refresh_locked()
            if self._expires is not None and self._expires > time.time():
                return self._token
            if self.autorefresh:
                raise CollectionAuthError(
                    "The Microsoft Graph access token expired and "
                    "--autorefresh cannot refresh it; a refresh token, client "
                    "ID, and tenant ID are required."
                )
            raise CollectionAuthError(
                "The Microsoft Graph access token expired during collection. "
                "Run `azx token refresh` and try again, or use --autorefresh."
            )

    def _refresh_locked(self) -> str:
        if not self.can_refresh:
            raise CollectionAuthError(
                "Cannot refresh the Microsoft Graph token: a refresh token, "
                "client ID, and tenant ID are required."
            )
        tenant = self.record.tenant_id
        client_id = self.record.client_id
        refresh_token = self.record.refresh_token
        if not tenant or not client_id or not refresh_token:
            raise CollectionAuthError(
                "Cannot refresh the Microsoft Graph token: a refresh token, "
                "client ID, and tenant ID are required."
            )
        expired = self._expires is not None and self._expires <= time.time()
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
        url = f"https://login.microsoftonline.com/{quote(str(tenant), safe='')}/{endpoint}"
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
        try:
            seconds = int(payload.get("expires_in"))
        except (TypeError, ValueError):
            seconds = None
        if not updated.get("expiresOn") and seconds and seconds > 0:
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
                "Microsoft Graph token refresh succeeded but the rotated token "
                f"could not be saved: {exc}"
            ) from exc

        self.record = TokenRecord(raw=updated, name=self.record.name, path=path)
        self._token = access_token
        self._expires = _claim_expiry(claims)
        reason = "expired" if expired else "was close to expiry"
        self.ctx.console.line(
            f"Microsoft Graph token {reason}; refreshed automatically for "
            f"'{self.record.name}'.",
            style="yellow",
        )
        return access_token


def _resolve_graph_token(ctx: Context, *, autorefresh: bool) -> TokenRecord:
    record = ctx.resolve_token(allow_expired=autorefresh)
    if record.cloud not in (None, "public", "unknown"):
        raise UsageError(
            "Only public-cloud graph.microsoft.com collection is supported; "
            f"token '{record.name}' is for the {record.cloud} cloud."
        )
    if not _is_graph_audience(record.claims):
        raise TokenError(
            f"Token '{record.name}' is not a Microsoft Graph access token. "
            "Select or import a Graph token, or refresh it with "
            "`azx token refresh`."
        )
    if not record.access_token:
        raise TokenError(
            f"Token '{record.name}' has no usable access token. Import a Graph "
            "access token or refresh the stored token."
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
    autorefresh = bool(getattr(args, "autorefresh", False))
    evade = bool(getattr(args, "evade", False))
    out_path = _database_path(ctx, args)
    token = _resolve_graph_token(ctx, autorefresh=autorefresh)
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
            "Auto-refresh",
            "enabled" if autorefresh else "disabled",
        )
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

    source = GraphTokenSource(ctx, token, autorefresh=autorefresh)
    if autorefresh and not source.can_refresh:
        ctx.console.line(
            "warning: --autorefresh has no refresh token, client ID, or tenant "
            "ID to use; collection will stop if the token expires.",
            style="yellow",
        )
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
        # Graph regularly returns newer scalar properties than the fixed
        # ROADrecon 2.x schema.  Keep the run quiet by default and list the
        # dropped fields only with --debug.
        if ctx.settings.debug_http:
            ctx.console.line(f"warning: {message}", style="yellow")

    with CollectionDatabase(out_path, warn=warn) as store:
        store.set_meta("started_at", utc_now_iso())
        store.set_meta("identity", token.principal_display)
        store.set_meta("tenant_id", token.tenant_id or "")
        store.set_meta("backend", "graph")
        store.set_meta("token_name", token.name)
        store.set_meta("evade", "1" if evade else "0")
        store.set_meta("autorefresh", "1" if autorefresh else "0")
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

    _print_result(ctx, out_path, client, counts)


def _print_result(
    ctx: Context,
    out_path: Path,
    client: CollectorClient,
    counts: dict[str, int],
) -> None:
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
