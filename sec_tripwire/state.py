"""State persistence using sqlite.

Two tables:
  seen_items   — fingerprints of raw items already processed (dedup)
  incidents    — clustered incidents with their alert state

Sqlite is fine for this — we're not high-throughput, and a single-file DB
is easy to back up and inspect.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from sec_tripwire.models import (
    Incident,
    InventoryMatch,
    RawItem,
    Severity,
    TriageDecision,
)


SCHEMA = """
CREATE TABLE IF NOT EXISTS seen_items (
    fingerprint TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    source_id TEXT NOT NULL,
    title TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    last_updated TEXT NOT NULL,
    final_severity TEXT NOT NULL,
    cluster_key TEXT NOT NULL,
    payload TEXT NOT NULL,
    alerted INTEGER NOT NULL DEFAULT 0,
    last_alert_at TEXT,
    resolved INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_incidents_cluster ON incidents(cluster_key);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(final_severity);
"""


class State:
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        with self._conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    # ---------- seen_items (dedup) ----------

    def is_seen(self, fingerprint: str) -> bool:
        with self._conn() as c:
            row = c.execute(
                "SELECT 1 FROM seen_items WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
            return row is not None

    def mark_seen(self, item: RawItem) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT OR IGNORE INTO seen_items (fingerprint, first_seen, source_id, title) "
                "VALUES (?, ?, ?, ?)",
                (
                    item.fingerprint(),
                    datetime.now(timezone.utc).isoformat(),
                    item.source_id,
                    item.title[:200],
                ),
            )

    def mark_seen_bulk(self, items: list[RawItem]) -> None:
        """Mark many items seen in a single transaction — faster than one-by-one."""
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            c.executemany(
                "INSERT OR IGNORE INTO seen_items "
                "(fingerprint, first_seen, source_id, title) VALUES (?, ?, ?, ?)",
                [
                    (item.fingerprint(), now, item.source_id, item.title[:200])
                    for item in items
                ],
            )

    def filter_unseen(self, items: list[RawItem]) -> list[RawItem]:
        return [i for i in items if not self.is_seen(i.fingerprint())]

    # ---------- incidents ----------

    def find_incident_by_cluster(self, cluster_key: str) -> Optional[Incident]:
        with self._conn() as c:
            row = c.execute(
                "SELECT payload FROM incidents WHERE cluster_key = ? "
                "AND resolved = 0 ORDER BY last_updated DESC LIMIT 1",
                (cluster_key,),
            ).fetchone()
            if not row:
                return None
            return _decode_incident(row["payload"])

    def save_incident(self, incident: Incident, cluster_key: str) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO incidents "
                "(incident_id, first_seen, last_updated, final_severity, "
                " cluster_key, payload, alerted, last_alert_at, resolved) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, "
                "  (SELECT last_alert_at FROM incidents WHERE incident_id = ?), "
                "  ?)",
                (
                    incident.incident_id,
                    incident.first_seen.isoformat(),
                    incident.last_updated.isoformat(),
                    incident.final_severity.value,
                    cluster_key,
                    _encode_incident(incident),
                    1 if incident.alerted else 0,
                    incident.incident_id,
                    1 if incident.resolved else 0,
                ),
            )

    def mark_alerted(self, incident_id: str) -> None:
        with self._conn() as c:
            c.execute(
                "UPDATE incidents SET alerted = 1, last_alert_at = ? "
                "WHERE incident_id = ?",
                (datetime.now(timezone.utc).isoformat(), incident_id),
            )

    def last_alert_at(self, incident_id: str) -> Optional[datetime]:
        with self._conn() as c:
            row = c.execute(
                "SELECT last_alert_at FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if not row or not row["last_alert_at"]:
                return None
            return datetime.fromisoformat(row["last_alert_at"])

    def get_p2_for_digest(self, since: datetime) -> list[Incident]:
        """For weekly digest. P2s since the given timestamp."""
        with self._conn() as c:
            rows = c.execute(
                "SELECT payload FROM incidents "
                "WHERE final_severity = 'P2' AND last_updated >= ? "
                "ORDER BY last_updated DESC",
                (since.isoformat(),),
            ).fetchall()
            return [_decode_incident(r["payload"]) for r in rows]


# ---------- serialization helpers ----------


def _encode_incident(incident: Incident) -> str:
    return json.dumps({
        "incident_id": incident.incident_id,
        "first_seen": incident.first_seen.isoformat(),
        "last_updated": incident.last_updated.isoformat(),
        "final_severity": incident.final_severity.value,
        "decisions": [_encode_decision(d) for d in incident.decisions],
        "inventory_matches": [
            {
                "asset_type": m.asset_type,
                "asset_id": m.asset_id,
                "matched_on": m.matched_on,
                "owner_team": m.owner_team,
            }
            for m in incident.inventory_matches
        ],
        "raw_item_fingerprints": incident.raw_item_fingerprints,
        "alerted": incident.alerted,
        "resolved": incident.resolved,
    })


def _encode_decision(d: TriageDecision) -> dict:
    return {
        "severity": d.severity.value,
        "triggers_matched": d.triggers_matched,
        "evidence": [
            {"trigger": e.trigger, "source_quote": e.source_quote, "source_id": e.source_id}
            for e in d.evidence
        ],
        "affected_products": d.affected_products,
        "affected_vendors": d.affected_vendors,
        "affected_ecosystems": d.affected_ecosystems,
        "affected_packages": d.affected_packages,
        "cves": d.cves,
        "flags": d.flags,
        "fix_available": d.fix_available,
        "confidence": d.confidence,
        "summary_for_human": d.summary_for_human,
    }


def _decode_incident(payload: str) -> Incident:
    d = json.loads(payload)
    decisions = [_decode_decision(x) for x in d["decisions"]]
    matches = [
        InventoryMatch(**m) for m in d["inventory_matches"]
    ]
    return Incident(
        incident_id=d["incident_id"],
        first_seen=datetime.fromisoformat(d["first_seen"]),
        last_updated=datetime.fromisoformat(d["last_updated"]),
        final_severity=Severity(d["final_severity"]),
        decisions=decisions,
        inventory_matches=matches,
        raw_item_fingerprints=d["raw_item_fingerprints"],
        alerted=d["alerted"],
        resolved=d["resolved"],
    )


def _decode_decision(d: dict) -> TriageDecision:
    from sec_tripwire.models import Evidence
    return TriageDecision(
        severity=Severity(d["severity"]),
        triggers_matched=d["triggers_matched"],
        evidence=[Evidence(**e) for e in d["evidence"]],
        affected_products=d["affected_products"],
        affected_vendors=d["affected_vendors"],
        affected_ecosystems=d["affected_ecosystems"],
        affected_packages=d["affected_packages"],
        cves=d["cves"],
        flags=d["flags"],
        fix_available=d["fix_available"],
        confidence=d["confidence"],
        summary_for_human=d["summary_for_human"],
    )
