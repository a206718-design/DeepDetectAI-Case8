"""Flaw 3 Remediation (CWE-89): Parameterized SQL Queries for Forensics Media Search."""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List

MAX_QUERY_LENGTH = 64


class InvalidSearchQueryError(Exception):
    """Raised when a search filter exceeds length bounds or contains null bytes."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = 400


def _escape_like(term: str) -> str:
    """Escape SQLite LIKE wildcard metacharacters using backslash as the escape character."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def search_media_assets(
    conn: sqlite3.Connection,
    authenticated_tenant_id: str,
    search_term: str,
) -> List[Dict[str, Any]]:
    """Execute a strictly parameterized, tenant-scoped media search.

    SQL injection payloads such as "' OR '1'='1" are bound as literal strings rather than
    parsed as SQL syntax, and LIKE wildcards (%, _) are explicitly escaped.
    """
    if not authenticated_tenant_id or not isinstance(authenticated_tenant_id, str):
        raise InvalidSearchQueryError("Authenticated tenant context is required.")
    if not isinstance(search_term, str) or "\x00" in search_term:
        raise InvalidSearchQueryError("Invalid characters in search query.")

    cleaned = search_term.strip()
    if len(cleaned) > MAX_QUERY_LENGTH:
        raise InvalidSearchQueryError("Search query exceeds 64 characters.")

    pattern = f"%{_escape_like(cleaned)}%"
    cursor = conn.execute(
        "SELECT media_id, tenant_id, filename, classification "
        "FROM media_assets "
        "WHERE tenant_id = ? AND filename LIKE ? ESCAPE '\\' "
        "ORDER BY media_id ASC",
        (authenticated_tenant_id, pattern),
    )
    return [
        {
            "media_id": row[0],
            "tenant_id": row[1],
            "filename": row[2],
            "classification": row[3],
        }
        for row in cursor.fetchall()
    ]
