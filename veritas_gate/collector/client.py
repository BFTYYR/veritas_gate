"""Opt-in endpoint sender. Off unless `--collector-url` is given: without it this module is never started and no network request exists.

It reads the local 0-PII audit database (counts, 8-hex fingerprints, severities; never a raw value), signs each batch with HMAC-SHA256 and posts it from
its own daemon thread, so the proxy never waits for it. A collector that is down, slow or refusing only raises `collector_dropped`; the batch is retried
on the next tick and the collector deduplicates, so a retry can never double count.
"""
from __future__ import annotations

import json
import sqlite3
import ssl
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from veritas_gate.collector.server import SIGNATURE_HEADER, sign

BATCH_ROWS = 200
TIMEOUT_SECONDS = 3.0
SELECT = "SELECT id, ts_utc, app_name, target_host, entity_type, count, fingerprint_8, severity FROM audit_events WHERE id > ? ORDER BY id LIMIT ?"


class CollectorClient:
    def __init__(self, url: str, token: str, db_path: Path, *, endpoint_id: str, department: str, profile: str = "default",
                 aegis_status: Callable[[], str] = lambda: "NOT_CONFIGURED", interval: float = 30.0, ca_path: str | None = None,
                 opener: Callable[..., object] = urllib.request.urlopen) -> None:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
            raise ValueError("--collector-url must be an http(s) address without credentials")
        if not token:
            raise ValueError("the collector token is empty")
        self._tls: ssl.SSLContext | None = None
        if parts.scheme == "https":
            try:
                self._tls = ssl.create_default_context(cafile=ca_path)  # a given CA bundle replaces the system store: only that CA is trusted
            except (ssl.SSLError, OSError, ValueError) as exc:
                raise ValueError("the --collector-ca bundle could not be loaded") from exc
            self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
        elif ca_path:
            raise ValueError("--collector-ca only applies to an https:// collector URL")
        self.endpoint = url.rstrip("/") + "/v1/ingest"
        self._token, self._db = token, Path(db_path)
        self._identity = {"endpoint_id": endpoint_id, "department": department, "profile": profile}
        self._aegis, self._interval, self._opener = aegis_status, interval, opener
        self._cursor = 0
        self._sent = self._dropped = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def status(self) -> dict:
        with self._lock:
            return {"enabled": True, "collector_sent": self._sent, "collector_dropped": self._dropped}

    def _batch(self) -> tuple[list[dict], int]:
        if not self._db.is_file():
            return [], self._cursor
        try:
            with closing(sqlite3.connect(f"file:{self._db.as_posix()}?mode=ro", uri=True, timeout=2)) as conn:
                rows = conn.execute(SELECT, (self._cursor, BATCH_ROWS)).fetchall()
        except sqlite3.Error:
            return [], self._cursor
        status = self._aegis()
        events = [{**self._identity, "app_name": app, "target_host": host, "entity_type": entity, "count": count, "fingerprint_8": fingerprint,
                   "severity": severity, "ts_utc": stamp, "aegis_status": status} for _id, stamp, app, host, entity, count, fingerprint, severity in rows]
        return events, rows[-1][0] if rows else self._cursor

    def push_once(self) -> bool:
        """True when a batch was delivered (or there was nothing to send). Never raises."""
        events, last_id = self._batch()
        if not events:
            return True
        body = json.dumps({"events": events}, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        request = urllib.request.Request(self.endpoint, data=body, method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self._token}", SIGNATURE_HEADER: sign(self._token, body)})
        poison = False
        try:
            with self._opener(request, timeout=TIMEOUT_SECONDS, **({"context": self._tls} if self._tls is not None else {})) as reply:
                delivered = getattr(reply, "status", 0) == 200
        except urllib.error.HTTPError as refused:
            delivered, poison = False, refused.code == 400  # 400: the collector will never take this batch; retrying it forever would block the rest
        except (urllib.error.URLError, OSError, ValueError):
            delivered = False
        with self._lock:
            if delivered:
                self._cursor = last_id
                self._sent += len(events)
            else:
                self._dropped += len(events)
                if poison:
                    self._cursor = last_id
        return delivered

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            self.push_once()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="veritas-collector-client", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=TIMEOUT_SECONDS + 1)
