"""Microsoft Graph HTTP client used by the collector.

Only ``https://graph.microsoft.com`` is ever contacted.  Every absolute URL
(including ``@odata.nextLink`` and ``$batch`` subrequests) is validated before
a bearer token is attached.  Paging and JSON batching are included; a failed
section raises :class:`Degraded` so the collector can continue with the rest of
the snapshot.
"""

from __future__ import annotations

import datetime as dt
import email.utils
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Protocol
from urllib.parse import urljoin, urlparse

import httpx

from ..errors import ApiError, AzxError
from ..http import HttpClient
from .errors import CollectionAuthError

GRAPH_BASE = "https://graph.microsoft.com"
GRAPH_HOST = "graph.microsoft.com"
GRAPH_API_VERSIONS = frozenset({"v1.0", "beta"})
GRAPH_BATCH_LIMIT = 20
GRAPH_BATCH_WORKERS = 2


class Degraded(Exception):
    """Raised when an endpoint fails; collectors skip that section."""

    def __init__(self, status: int, url: str, body: str = "") -> None:
        self.status = status
        self.url = url
        self.body = body
        super().__init__(f"{status} {url} {body[:200]}")


class BatchPagedResult:
    """Collected items and error state for one URL in a Graph batch."""

    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self.error = ""
        self.status = 0
        self.body = ""


class TokenSource(Protocol):
    """Minimal interface the collector needs from the token manager."""

    @property
    def can_refresh(self) -> bool: ...

    def get_token(self) -> str: ...

    def refresh(self, *, force: bool = False) -> str: ...


def _validate_graph_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise Degraded(0, url, "refusing a non-HTTPS Graph URL")
    try:
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError as exc:
        raise Degraded(0, url, "invalid Graph URL") from exc
    if hostname != GRAPH_HOST:
        raise Degraded(0, url, f"refusing to send a Graph token to {hostname or '?'}")
    if port not in (None, 443):
        raise Degraded(0, url, f"refusing Graph URL with port {port}")
    if parsed.username or parsed.password:
        raise Degraded(0, url, "refusing Graph URL with embedded credentials")
    return url


def _retry_after(headers: Any, default: int = 5) -> int:
    """Parse delta-seconds or HTTP-date Retry-After values."""
    headers = headers or {}
    raw = headers.get("Retry-After") or headers.get("retry-after") or default
    value = default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        try:
            when = email.utils.parsedate_to_datetime(str(raw))
            if when is not None:
                if when.tzinfo is None:
                    when = when.replace(tzinfo=dt.timezone.utc)
                value = int((when - dt.datetime.now(dt.timezone.utc)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            value = default
    return max(0, min(value, 60))


class CollectorClient:
    def __init__(
        self,
        http: HttpClient,
        tokens: TokenSource,
        *,
        batch: bool = False,
        user_agent: str | None = None,
        timeout: float = 60.0,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.http = http
        self.tokens = tokens
        self.batch = bool(batch)
        self.user_agent = user_agent
        self.timeout = max(1.0, float(timeout))
        self._log = log
        self._count_lock = threading.Lock()
        self.requests_made = 0
        self.subrequests_made = 0
        self.throttled = 0

    # -- request plumbing ------------------------------------------------
    def log(self, message: str) -> None:
        if self._log is not None:
            self._log(message)

    def _headers(self) -> dict[str, str]:
        if not self.user_agent:
            return {}
        return {"User-Agent": self.user_agent}

    def _absolute(self, path: str, api: str = "v1.0") -> str:
        path = str(path or "")
        if path.lower().startswith(("http://", "https://")):
            return _validate_graph_url(path)
        if api not in GRAPH_API_VERSIONS:
            raise Degraded(0, path, f"unsupported Graph API version {api!r}")
        if not path.startswith("/"):
            path = "/" + path
        return f"{GRAPH_BASE}/{api}{path}"

    def _request(
        self,
        method: str,
        url: str,
        *,
        json_body: Any = None,
        idempotent: bool = True,
        timeout: float | None = None,
    ) -> httpx.Response:
        _validate_graph_url(url)
        refreshed = False
        while True:
            token = self.tokens.get_token()
            try:
                response = self.http.request(
                    method,
                    url,
                    token=token,
                    headers=self._headers(),
                    json_body=json_body,
                    idempotent=idempotent,
                    timeout=timeout if timeout is not None else self.timeout,
                )
            except ApiError as exc:
                if exc.status_code == 429:
                    with self._count_lock:
                        self.throttled += 1
                    self.log(f"[graph] throttled: HTTP 429 ({url})")
                if exc.status_code == 401 and not refreshed and self.tokens.can_refresh:
                    refreshed = True
                    self.tokens.refresh(force=True)
                    continue
                raise Degraded(exc.status_code, url, exc.body or exc.message) from exc
            except CollectionAuthError:
                raise
            except AzxError as exc:
                raise Degraded(0, url, str(exc)) from exc
            with self._count_lock:
                self.requests_made += 1
            return response

    @staticmethod
    def _json(response: httpx.Response) -> dict[str, Any]:
        if not response.content:
            return {}
        try:
            data = response.json()
        except ValueError as exc:
            raise Degraded(
                response.status_code, str(response.url), "invalid JSON response"
            ) from exc
        if not isinstance(data, dict):
            raise Degraded(
                response.status_code, str(response.url), "unexpected JSON response"
            )
        return data

    # -- paging ----------------------------------------------------------
    def get(self, path: str, api: str = "v1.0") -> httpx.Response:
        url = self._absolute(path, api)
        return self._request("GET", url)

    def get_json(self, path: str, api: str = "v1.0") -> dict[str, Any]:
        url = self._absolute(path, api)
        return self._json(self._request("GET", url))

    def paged(
        self,
        path: str,
        api: str = "v1.0",
        max_pages: int = 5000,
    ) -> Iterator[dict[str, Any]]:
        """Yield items from a collection, following ``@odata.nextLink``."""
        url = self._absolute(path, api)
        pages = 0
        while url:
            data = self._json(self._request("GET", url))
            values = data.get("value")
            if isinstance(values, list):
                for item in values:
                    if isinstance(item, dict):
                        yield item
            elif values is not None:
                raise Degraded(0, url, "unexpected value collection in response")
            elif data.get("id"):
                # Singular endpoints such as security defaults.
                yield data
                return
            link = data.get("@odata.nextLink")
            if not link:
                return
            url = _validate_graph_url(urljoin(url, str(link)))
            pages += 1
            if pages >= max_pages:
                raise Degraded(0, path, "pagination cap reached")

    # -- JSON batching ---------------------------------------------------
    def _batch_post(
        self, api: str, entries: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """POST one JSON batch and return the raw response list."""
        if not entries:
            return []
        batch_url = f"{GRAPH_BASE}/{api}/$batch"
        prefix = f"{GRAPH_BASE}/{api}"
        subrequests: list[dict[str, str]] = []
        for index, entry in enumerate(entries):
            sub_url = _validate_graph_url(str(entry["url"]))
            if not (sub_url == prefix or sub_url.startswith(prefix + "/")):
                raise Degraded(0, sub_url, f"batch subrequest is not under {prefix}")
            relative = sub_url[len(prefix) :] or "/"
            subrequests.append(
                {
                    "id": str(index),
                    "method": "GET",
                    "url": relative.replace(" ", "%20"),
                }
            )
        payload = {"requests": subrequests}
        response = self._request(
            "POST",
            batch_url,
            json_body=payload,
            idempotent=True,
            timeout=max(self.timeout, 120.0),
        )
        data = self._json(response)
        responses = data.get("responses")
        if not isinstance(responses, list):
            raise Degraded(response.status_code, batch_url, "missing batch responses")
        with self._count_lock:
            self.subrequests_made += len(entries)
        return [item for item in responses if isinstance(item, dict)]

    def batch_paged_many(
        self,
        batch_requests: list[dict[str, Any]],
        max_pages: int = 5000,
    ) -> dict[str, BatchPagedResult]:
        """Fetch independent paged collections in Graph JSON batches.

        ``batch_requests`` entries need a unique ``key``, a ``path`` and an
        optional ``api`` (default ``v1.0``).  Pages from all keys are fetched
        in rounds, with at most Graph's 20-subrequest limit per batch.
        """
        pending: dict[str, dict[str, Any]] = {}
        results: dict[str, BatchPagedResult] = {}
        for request in batch_requests:
            key = str(request["key"])
            api = str(request.get("api") or "v1.0")
            path = str(request["path"])
            url = self._absolute(path, api)
            pending[key] = {"api": api, "urls": [url], "pages": 0, "attempts": 0}
            results[key] = BatchPagedResult()

        while pending:
            groups: dict[str, list[dict[str, str]]] = {}
            for key, state in list(pending.items()):
                if not state["urls"]:
                    del pending[key]
                    continue
                url = state["urls"].pop(0)
                groups.setdefault(state["api"], []).append({"key": key, "url": url})
            if not groups:
                break

            wait = 0
            round_throttled = 0
            chunks: list[tuple[str, list[dict[str, str]]]] = []
            for api, entries in groups.items():
                for offset in range(0, len(entries), GRAPH_BATCH_LIMIT):
                    chunks.append((api, entries[offset : offset + GRAPH_BATCH_LIMIT]))

            with ThreadPoolExecutor(
                max_workers=min(GRAPH_BATCH_WORKERS, len(chunks) or 1)
            ) as executor:
                futures = [
                    (chunk, executor.submit(self._batch_post, api, chunk))
                    for api, chunk in chunks
                ]
                for chunk, future in futures:
                    try:
                        responses = future.result()
                    except CollectionAuthError:
                        raise
                    except Degraded as exc:
                        for entry in chunk:
                            result = results[entry["key"]]
                            result.error = str(exc)
                            result.status = exc.status
                            result.body = exc.body
                        continue
                    by_id = {
                        str(item.get("id")): item
                        for item in responses
                        if isinstance(item, dict)
                    }
                    for index, entry in enumerate(chunk):
                        key = entry["key"]
                        state = pending.get(key)
                        result = results[key]
                        if state is None:
                            continue
                        item = by_id.get(str(index), {})
                        status = int(item.get("status") or 0)
                        headers = item.get("headers") or {}
                        body = item.get("body")
                        if status == 200:
                            # A successful page starts a fresh retry budget;
                            # the budget is per URL, not per collection.
                            state["attempts"] = 0
                            if isinstance(body, dict):
                                values = body.get("value")
                                if isinstance(values, list):
                                    result.items.extend(
                                        value
                                        for value in values
                                        if isinstance(value, dict)
                                    )
                                elif body:
                                    result.items.append(body)
                                link = body.get("@odata.nextLink")
                                if link:
                                    try:
                                        link_url = _validate_graph_url(
                                            urljoin(entry["url"], str(link))
                                        )
                                    except Degraded as exc:
                                        result.status = exc.status
                                        result.error = str(exc)
                                        result.body = exc.body
                                        state["urls"] = []
                                    else:
                                        if state["pages"] >= max_pages:
                                            result.error = "pagination cap reached"
                                            state["urls"] = []
                                        else:
                                            state["urls"].append(link_url)
                                            state["pages"] += 1
                            elif isinstance(body, list):
                                result.items.extend(
                                    value for value in body if isinstance(value, dict)
                                )
                        elif status == 429:
                            with self._count_lock:
                                self.throttled += 1
                            round_throttled += 1
                            retry = _retry_after(headers)
                            wait = max(wait, min(retry, 60))
                            state["attempts"] += 1
                            if state["attempts"] > 5:
                                result.status = status
                                result.error = f"429 {entry['url']}"
                                result.body = str(body)[:500]
                                state["urls"] = []
                            else:
                                state["urls"].append(entry["url"])
                        elif status in (500, 502, 503, 504):
                            state["attempts"] += 1
                            if state["attempts"] > 5:
                                result.status = status
                                result.error = f"{status} {entry['url']}"
                                result.body = str(body)[:500]
                                state["urls"] = []
                            else:
                                wait = max(wait, min(1 + state["attempts"], 30))
                                state["urls"].append(entry["url"])
                        else:
                            result.status = status
                            result.error = f"{status} {entry['url']}"
                            result.body = str(body)[:500] if body else ""
                            state["urls"] = []
            if wait:
                if round_throttled:
                    noun = "subrequest" if round_throttled == 1 else "subrequests"
                    self.log(
                        f"[graph] throttled: {round_throttled} {noun}, "
                        f"waiting {wait + 1:g}s"
                    )
                time.sleep(wait + 1)
            pending = {key: state for key, state in pending.items() if state["urls"]}
        return results
