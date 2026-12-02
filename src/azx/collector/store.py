"""SQLite writer for the ROADrecon-compatible Graph collection schema.

The bundled ``schema.sql`` is the ROADrecon 2.x schema used by
entra-surface's graph collector.  Rows are upserted by primary key and link
rows are deduplicated in memory because the ``lnk_*`` tables have no primary
key.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from .errors import StoreError

SCHEMA_PATH = Path(__file__).with_name("schema.sql")


class Store:
    def __init__(
        self,
        out_db: str | Path,
        *,
        warn: Callable[[str], None] | None = None,
    ) -> None:
        self.path = Path(out_db)
        self._warn = warn
        self.conn = sqlite3.connect(str(self.path), timeout=30.0)
        self.conn.execute("PRAGMA foreign_keys=OFF")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        try:
            schema = SCHEMA_PATH.read_text(encoding="utf-8")
        except OSError as exc:
            raise StoreError(
                f"Cannot read the bundled ROADrecon schema: {exc}"
            ) from exc
        schema = schema.replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ")
        self.conn.executescript(schema)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS _meta (key TEXT PRIMARY KEY, value TEXT)"
        )
        self._columns_cache: dict[str, list[str]] = {}
        self._link_seen: set[tuple[str, tuple[tuple[str, Any], ...]]] = set()
        self._warned_columns: set[tuple[str, str]] = set()

    # -- helpers -------------------------------------------------------
    def _columns(self, table: str) -> list[str]:
        if table not in self._columns_cache:
            rows = self.conn.execute(f'PRAGMA table_info("{table}")').fetchall()
            self._columns_cache[table] = [str(row[1]) for row in rows]
        return self._columns_cache[table]

    @staticmethod
    def _encode(value: Any) -> Any:
        if value is None or isinstance(value, str):
            return value
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, (int, float)):
            return value
        return json.dumps(value, separators=(",", ":"), default=str)

    @staticmethod
    def _pk_columns(pk: str | Iterable[str]) -> tuple[str, ...]:
        if isinstance(pk, str):
            return (pk,)
        return tuple(pk)

    def _warn_unknown(self, table: str, unknown: Iterable[str]) -> None:
        """Report schema drift instead of silently dropping collected fields."""
        for name in sorted(set(unknown)):
            if not name:
                continue
            key = (table, name)
            if key in self._warned_columns:
                continue
            self._warned_columns.add(key)
            if self._warn is not None:
                self._warn(f"{table} has no column for {name}")

    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO _meta (key, value) VALUES (?, ?)",
            (key, str(value)),
        )

    # -- object tables -------------------------------------------------
    def upsert(self, table: str, pk: str | Iterable[str], row: dict[str, Any]) -> None:
        """Upsert one row; ``pk`` names a single or composite primary key."""
        cols = self._columns(table)
        pk_cols = self._pk_columns(pk)
        if not pk_cols or any(col not in row or row[col] is None for col in pk_cols):
            return
        self._warn_unknown(table, (key for key in row if key not in cols))
        keep = {key: self._encode(value) for key, value in row.items() if key in cols}
        if not keep:
            return
        names = ", ".join(f'"{column}"' for column in keep)
        placeholders = ", ".join("?" for _ in keep)
        target = ", ".join(f'"{column}"' for column in pk_cols)
        update_cols = [column for column in keep if column not in pk_cols] or list(keep)
        sql = (
            f'INSERT INTO "{table}" ({names}) VALUES ({placeholders}) '
            f"ON CONFLICT({target}) DO UPDATE SET "
            + ", ".join(f'"{column}"=excluded."{column}"' for column in update_cols)
        )
        self.conn.execute(sql, list(keep.values()))

    # -- link tables ---------------------------------------------------
    def clear_links(self) -> None:
        tables = [
            row[0]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name LIKE 'lnk_%'"
            ).fetchall()
        ]
        for table in tables:
            self.conn.execute(f'DELETE FROM "{table}"')
        # Link insertion is deduplicated in memory; clearing only the tables
        # would make a later re-add of the same edge silently disappear.
        self._link_seen.clear()

    def add_link(self, table: str, row: dict[str, Any]) -> None:
        cols = self._columns(table)
        self._warn_unknown(table, (key for key in row if key not in cols))
        keep = {key: self._encode(value) for key, value in row.items() if key in cols}
        if not keep:
            return
        key = (table, tuple(sorted(keep.items())))
        if key in self._link_seen:
            return
        self._link_seen.add(key)
        names = ", ".join(f'"{column}"' for column in keep)
        placeholders = ", ".join("?" for _ in keep)
        self.conn.execute(
            f'INSERT INTO "{table}" ({names}) VALUES ({placeholders})',
            list(keep.values()),
        )

    def commit(self) -> None:
        self.conn.commit()

    def checkpoint(self) -> None:
        """Flush the WAL and leave a single self-contained database file."""
        try:
            result = self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        except sqlite3.Error as exc:
            raise StoreError(
                f"Cannot checkpoint the collection database: {exc}"
            ) from exc
        if result and int(result[0]) != 0:
            raise StoreError(
                "Cannot checkpoint the collection database: another connection "
                "is still using it."
            )
        try:
            mode = self.conn.execute("PRAGMA journal_mode=DELETE").fetchone()
        except sqlite3.Error as exc:
            raise StoreError(
                f"Cannot switch the collection database to DELETE journal mode: {exc}"
            ) from exc
        if mode and str(mode[0]).lower() != "delete":
            raise StoreError(
                "Cannot switch the collection database to DELETE journal mode."
            )
        self.conn.commit()

    def count(self, table: str) -> int:
        try:
            row = self.conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()
        except sqlite3.OperationalError:
            return 0
        return int(row[0]) if row else 0

    def close(self) -> None:
        try:
            self.conn.commit()
        finally:
            self.conn.close()

    def reset(self) -> None:
        """Empty every table so a collection starts from a clean snapshot."""
        tables = [
            row[0]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        self.conn.execute("PRAGMA foreign_keys=OFF")
        for table in tables:
            try:
                self.conn.execute(f'DELETE FROM "{table}"')
            except sqlite3.Error:
                pass
        self._link_seen.clear()
        self._warned_columns.clear()
        self.conn.commit()
