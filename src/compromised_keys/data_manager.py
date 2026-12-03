import json
import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, Iterator, List, Optional, Tuple

from compromised_keys import config
from compromised_keys.crypto_utils import extract_spki_metadata_from_hex, normalize_issuer
from compromised_keys.lookup import LookupOutcome, LookupRecordResult

logger = logging.getLogger(__name__)


SCHEMA_VERSION = 4
SUPPORTED_LEGACY_VERSIONS = (3,)
VERIFIED_CRL_STATUSES = ("verified_ccadb_ca", "verified_delegated_signer")


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _retry_delay_hours(attempts: int, *, age_days: Optional[float] = None) -> int:
    """Tiered backoff for completed source-specific misses.

    Never creates a permanent exclusion, but avoids re-querying years-old
    non-TLS misses every month.
    """
    if attempts < 3:
        return 24 * 7
    if attempts < 10:
        return 24 * 30
    if age_days is not None and age_days > 365:
        return 24 * 180
    return 24 * 30


class _ClosingConnection(sqlite3.Connection):
    """SQLite connection that commits/rolls back AND closes when used as a context manager."""

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            return super().__exit__(exc_type, exc_val, exc_tb)
        finally:
            self.close()


class DataManager:
    def __init__(self, db_path: str = ""):
        self.db_path = db_path or config.DB_PATH
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path, factory=_ClosingConnection, timeout=30.0)

    def enable_wal(self) -> None:
        """Enable WAL mode for faster batched writes during sync runs."""
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")

    def _init_db(self):
        with self._connect() as conn:
            cursor = conn.cursor()
            existing = cursor.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'revoked_certs'"
            ).fetchone()
            version = cursor.execute("PRAGMA user_version").fetchone()[0]
            if existing and version not in (*SUPPORTED_LEGACY_VERSIONS, SCHEMA_VERSION):
                raise RuntimeError(
                    f"Unsupported database schema version: {version}; expected {SCHEMA_VERSION}"
                )

            cursor.execute("BEGIN IMMEDIATE")
            try:
                self._create_operational_tables(cursor)
                if not existing:
                    self._create_revoked_table(cursor)
                    self._create_crl_status_table(cursor)
                elif version == 3:
                    self._migrate_v3_to_v4(cursor)
                else:
                    self._create_crl_status_table(cursor)
                self._create_trust_and_evidence_tables(cursor)
                self._create_indexes(cursor)
                cursor.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    @staticmethod
    def _migrate_v3_to_v4(cursor):
        """Losslessly migrate a v3 database to v4 while preserving all historical rows."""
        logger.info("Migrating SQLite schema from version 3 to version 4...")
        existing_revoked_cols = {
            row[1] for row in cursor.execute("PRAGMA table_info('revoked_certs')").fetchall()
        }
        revoked_additions = (
            ("spki_sha256", "TEXT"),
            ("ec_curve", "TEXT"),
            ("first_observed_at", "TEXT"),
            ("last_observed_at", "TEXT"),
            ("first_revocation_date", "TEXT"),
            ("evidence_crl_sha256", "TEXT"),
            ("evidence_crl_url", "TEXT"),
            ("evidence_crl_this_update", "TEXT"),
            ("evidence_crl_number", "TEXT"),
            ("evidence_ca_cert_sha256", "TEXT"),
            ("evidence_observed_at", "TEXT"),
            (
                "crl_verification_status",
                "TEXT CHECK (crl_verification_status IN "
                "('verified_ccadb_ca', 'verified_delegated_signer', 'legacy_unverified', 'unverified'))",
            ),
            ("cert_sig_verified", "INTEGER CHECK (cert_sig_verified IN (0, 1))"),
        )
        for col_name, col_def in revoked_additions:
            if col_name not in existing_revoked_cols:
                cursor.execute(f"ALTER TABLE revoked_certs ADD COLUMN {col_name} {col_def}")

        # Mark pre-existing rows honestly as legacy_unverified and preserve original revocation_date.
        cursor.execute(
            """
            UPDATE revoked_certs
            SET crl_verification_status = COALESCE(crl_verification_status, 'legacy_unverified'),
                first_revocation_date = COALESCE(first_revocation_date, revocation_date)
            WHERE crl_verification_status IS NULL OR first_revocation_date IS NULL
            """
        )

        existing_crl_cols = {
            row[1] for row in cursor.execute("PRAGMA table_info('crl_status')").fetchall()
        }
        crl_additions = (
            ("etag", "TEXT"),
            ("last_modified", "TEXT"),
            ("last_verified_status", "TEXT"),
            ("last_ca_cert_sha256", "TEXT"),
            ("last_this_update", "TEXT"),
            ("smime_capable", "INTEGER"),
            ("code_signing_capable", "INTEGER"),
            ("technically_constrained", "INTEGER"),
            ("root_store_status", "TEXT"),
        )
        for col_name, col_def in crl_additions:
            if col_name not in existing_crl_cols:
                cursor.execute(f"ALTER TABLE crl_status ADD COLUMN {col_name} {col_def}")
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_revoked_evidence_crl "
            "ON revoked_certs(evidence_crl_sha256)"
        )
        logger.info("Schema v3 -> v4 migration complete.")

    @staticmethod
    def _create_revoked_table(cursor):
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS revoked_certs (
                serial_number TEXT NOT NULL CHECK (serial_number != ''),
                issuer TEXT NOT NULL CHECK (issuer != ''),
                revocation_date TEXT,
                authority_key_identifier TEXT,
                aki_source TEXT,
                public_key TEXT,
                key_hash TEXT,
                is_precert INTEGER CHECK (is_precert IN (0, 1)),
                key_algorithm TEXT,
                key_size INTEGER,
                validated_type TEXT CHECK (validated_type IN ('DV', 'OV', 'IV', 'EV')),
                notbefore TEXT,
                notafter TEXT,
                cert_sha256 TEXT,
                public_key_source TEXT,
                public_key_obtained_at TEXT,
                cleaned_at TEXT,
                cleanup_reason TEXT,
                spki_sha256 TEXT,
                ec_curve TEXT,
                first_observed_at TEXT,
                last_observed_at TEXT,
                first_revocation_date TEXT,
                evidence_crl_sha256 TEXT,
                evidence_crl_url TEXT,
                evidence_crl_this_update TEXT,
                evidence_crl_number TEXT,
                evidence_ca_cert_sha256 TEXT,
                evidence_observed_at TEXT,
                crl_verification_status TEXT CHECK (
                    crl_verification_status IN (
                        'verified_ccadb_ca',
                        'verified_delegated_signer',
                        'legacy_unverified',
                        'unverified'
                    )
                ),
                cert_sig_verified INTEGER CHECK (cert_sig_verified IN (0, 1)),
                PRIMARY KEY (serial_number, issuer)
            )
        """)

    @staticmethod
    def _create_crl_status_table(cursor):
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS crl_status (
                url TEXT NOT NULL PRIMARY KEY,
                last_hash TEXT,
                last_update TEXT,
                parsed_hash TEXT,
                download_status INTEGER,
                consecutive_failures INTEGER DEFAULT 0,
                last_error TEXT,
                last_failure_at TEXT,
                first_failure_at TEXT,
                ccadb_record_id TEXT,
                ca_owner TEXT,
                certificate_name TEXT,
                sha256_fp TEXT,
                etag TEXT,
                last_modified TEXT,
                last_verified_status TEXT,
                last_ca_cert_sha256 TEXT,
                last_this_update TEXT,
                smime_capable INTEGER,
                code_signing_capable INTEGER,
                technically_constrained INTEGER,
                root_store_status TEXT
            )
        """)

    @staticmethod
    def _create_trust_and_evidence_tables(cursor):
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ca_certificates (
                sha256_fp TEXT NOT NULL PRIMARY KEY,
                ccadb_record_id TEXT,
                ca_owner TEXT,
                certificate_name TEXT,
                record_type TEXT,
                subject_dn TEXT,
                normalized_subject TEXT,
                ski TEXT,
                aki TEXT,
                parent_sha256_fp TEXT,
                tls_capable INTEGER,
                smime_capable INTEGER,
                code_signing_capable INTEGER,
                technically_constrained INTEGER,
                mozilla_status TEXT,
                chrome_status TEXT,
                apple_status TEXT,
                microsoft_status TEXT,
                revocation_status TEXT,
                not_before TEXT,
                not_after TEXT,
                chain_trusted INTEGER,
                cert_der BLOB
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS crl_evidence (
                crl_sha256 TEXT NOT NULL PRIMARY KEY,
                url TEXT NOT NULL,
                issuer TEXT NOT NULL,
                aki TEXT,
                this_update TEXT,
                next_update TEXT,
                crl_number TEXT,
                ca_cert_sha256 TEXT,
                verification_status TEXT NOT NULL,
                chain_trusted INTEGER,
                fetched_at TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                key_compromise_count INTEGER NOT NULL,
                new_records_count INTEGER NOT NULL DEFAULT 0,
                backfilled_records_count INTEGER NOT NULL DEFAULT 0,
                archive_bundle TEXT,
                archive_uri TEXT,
                archived_at TEXT
            )
        """)

    @staticmethod
    def _create_operational_tables(cursor):
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS lookup_state (
                serial_number TEXT NOT NULL,
                issuer TEXT NOT NULL,
                source TEXT NOT NULL,
                last_outcome TEXT,
                consecutive_misses INTEGER NOT NULL DEFAULT 0,
                consecutive_errors INTEGER NOT NULL DEFAULT 0,
                last_attempt_at TEXT,
                last_completed_at TEXT,
                next_retry_after TEXT,
                last_status_code INTEGER,
                last_error_class TEXT,
                PRIMARY KEY (serial_number, issuer, source)
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS record_exclusions (
                serial_number TEXT NOT NULL,
                issuer TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                rationale TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                active INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (serial_number, issuer)
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sync_runs (
                run_id TEXT NOT NULL PRIMARY KEY,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                release_status TEXT,
                report_json TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS source_runs (
                run_id TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                stats_json TEXT NOT NULL,
                circuit_reason TEXT,
                PRIMARY KEY (run_id, source)
            )
        """)

    @staticmethod
    def _create_indexes(cursor):
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_crl_last_hash ON crl_status(last_hash)")
        # Index only pending records; public keys can be several KiB each.
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_revoked_pending "
            "ON revoked_certs(revocation_date DESC) "
            "WHERE cleaned_at IS NULL AND (public_key IS NULL OR key_hash IS NULL)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_revoked_cleaned ON revoked_certs(cleaned_at)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_revoked_evidence_crl "
            "ON revoked_certs(evidence_crl_sha256)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_lookup_due "
            "ON lookup_state(source, next_retry_after, last_outcome)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_ca_certs_subject ON ca_certificates(normalized_subject)"
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_ca_certs_ski ON ca_certificates(ski)")
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_crl_evidence_unpacked "
            "ON crl_evidence(fetched_at) WHERE archive_bundle IS NULL"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_crl_evidence_unarchived "
            "ON crl_evidence(archive_bundle) "
            "WHERE archive_bundle IS NOT NULL AND archive_uri IS NULL"
        )

    # ----- revoked_certs ---------------------------------------------------

    def save_revoked_certs(
        self,
        certs: List[Dict],
        *,
        crl_hash: Optional[str] = None,
        crl_evidence: Optional[Dict] = None,
        conn: Optional[sqlite3.Connection] = None,
        on_new_evidence: Optional[Callable[[], bool]] = None,
    ) -> Dict[str, int]:
        """Persist CRL keyCompromise revocations without rewriting unchanged verified rows.

        Automatically upgrades existing unverified historical records when a
        cryptographically verified CRL confirms them, and records a `crl_evidence`
        entry whenever the CRL introduces new records, backfills evidence, or
        observes a changed revocation_date.
        """
        now = _utcnow_iso()
        stats = {
            "inserted": 0,
            "backfilled": 0,
            "revocation_date_changed": 0,
            "aki_updated": 0,
            "unchanged": 0,
        }

        ev = crl_evidence or {}
        ev_status = ev.get("verification_status")
        is_verified = ev_status in VERIFIED_CRL_STATUSES
        ev_crl_sha256 = ev.get("crl_sha256") or (crl_hash if is_verified else None)
        ev_url = ev.get("url")
        ev_this_update = ev.get("this_update")
        ev_crl_number = ev.get("crl_number")
        ev_ca_sha256 = ev.get("ca_cert_sha256")
        ev_observed_at = ev.get("fetched_at") or now

        def _execute(active_conn: sqlite3.Connection) -> None:
            cursor = active_conn.cursor()

            # Pre-validate required fields so any malformed record rolls back cleanly.
            normalized_inputs = []
            for cert in certs:
                sn = cert["serial_number"]
                issuer = cert["issuer"]
                rev_date = cert.get("revocation_date")
                aki = cert.get("authority_key_identifier")
                aki_lower = aki.lower() if aki else None
                normalized_inputs.append((sn, issuer, rev_date, aki_lower))

            # Batch-fetch existing state for these (serial_number, issuer) keys.
            existing: Dict[Tuple[str, str], Tuple] = {}
            by_issuer: Dict[str, List[str]] = {}
            for sn, issuer, _rev, _aki in normalized_inputs:
                by_issuer.setdefault(issuer, []).append(sn)

            chunk_size = 450
            for issuer, serials in by_issuer.items():
                unique_serials = list(dict.fromkeys(serials))
                for offset in range(0, len(unique_serials), chunk_size):
                    chunk = unique_serials[offset : offset + chunk_size]
                    placeholders = ",".join("?" for _ in chunk)
                    rows = cursor.execute(
                        f"""
                        SELECT serial_number, issuer, revocation_date,
                               authority_key_identifier, aki_source,
                               crl_verification_status, evidence_crl_sha256,
                               first_revocation_date
                        FROM revoked_certs
                        WHERE issuer = ? AND serial_number IN ({placeholders})
                        """,
                        (issuer, *chunk),
                    ).fetchall()
                    for row in rows:
                        existing[(row[0], row[1])] = row

            # Preload unpacked CRL SHA-256s so newer evidence can coalesce same-week
            # still-present records while preserving evidence for expired/removed certs.
            unpacked_evidence_shas = (
                {
                    row[0]
                    for row in cursor.execute(
                        "SELECT crl_sha256 FROM crl_evidence WHERE archive_bundle IS NULL"
                    ).fetchall()
                }
                if is_verified and ev_crl_sha256
                else set()
            )

            inserts = []
            backfill_updates = []
            coalesce_updates = []
            plain_updates = []
            seen_in_batch = set()

            for sn, issuer, rev_date, aki_lower in normalized_inputs:
                key = (sn, issuer)
                if key in seen_in_batch:
                    continue
                seen_in_batch.add(key)

                row = existing.get(key)
                if row is None:
                    inserts.append(
                        (
                            sn,
                            issuer,
                            rev_date,
                            aki_lower,
                            "crl" if aki_lower else None,
                            now,
                            now,
                            rev_date,
                            ev_crl_sha256 if is_verified else None,
                            ev_url if is_verified else None,
                            ev_this_update if is_verified else None,
                            ev_crl_number if is_verified else None,
                            ev_ca_sha256 if is_verified else None,
                            ev_observed_at if is_verified else None,
                            ev_status if is_verified else "unverified",
                        )
                    )
                    stats["inserted"] += 1
                    continue

                (
                    _sn,
                    _iss,
                    cur_rev_date,
                    cur_aki,
                    cur_aki_source,
                    cur_ver_status,
                    cur_ev_sha,
                    cur_first_rev,
                ) = row

                needs_aki = aki_lower is not None and (
                    cur_aki != aki_lower or cur_aki_source != "crl"
                )
                needs_backfill = is_verified and (
                    cur_ver_status not in VERIFIED_CRL_STATUSES or not cur_ev_sha
                )
                rev_changed = rev_date is not None and cur_rev_date != rev_date
                can_coalesce = (
                    is_verified
                    and ev_crl_sha256
                    and not needs_backfill
                    and not rev_changed
                    and bool(cur_ev_sha)
                    and cur_ev_sha != ev_crl_sha256
                    and cur_ev_sha in unpacked_evidence_shas
                )
                if can_coalesce:
                    coalesce_updates.append(
                        (
                            ev_status,
                            ev_crl_sha256,
                            ev_url,
                            ev_this_update,
                            ev_crl_number,
                            ev_ca_sha256,
                            ev_observed_at,
                            now,
                            sn,
                            issuer,
                        )
                    )

                if not (needs_aki or needs_backfill or rev_changed):
                    stats["unchanged"] += 1
                    continue

                if needs_backfill:
                    stats["backfilled"] += 1
                if rev_changed:
                    stats["revocation_date_changed"] += 1
                if needs_aki:
                    stats["aki_updated"] += 1

                next_aki = aki_lower if aki_lower is not None else cur_aki
                next_aki_source = "crl" if aki_lower is not None else cur_aki_source
                next_first_rev = cur_first_rev or cur_rev_date or rev_date
                next_rev_date = rev_date if rev_date is not None else cur_rev_date

                if needs_backfill or (rev_changed and is_verified and ev_crl_sha256):
                    backfill_updates.append(
                        (
                            next_rev_date,
                            next_first_rev,
                            next_aki,
                            next_aki_source,
                            now,
                            ev_status,
                            ev_crl_sha256,
                            ev_url,
                            ev_this_update,
                            ev_crl_number,
                            ev_ca_sha256,
                            ev_observed_at,
                            sn,
                            issuer,
                        )
                    )
                else:
                    plain_updates.append(
                        (
                            next_rev_date,
                            next_first_rev,
                            next_aki,
                            next_aki_source,
                            now,
                            sn,
                            issuer,
                        )
                    )

            has_new_evidence = (
                stats["inserted"] > 0
                or stats["backfilled"] > 0
                or stats["revocation_date_changed"] > 0
            )
            staged_ok = True
            if is_verified and ev_crl_sha256 and has_new_evidence and on_new_evidence is not None:
                staged_ok = bool(on_new_evidence())

            if inserts:
                cursor.executemany(
                    """
                    INSERT INTO revoked_certs (
                        serial_number, issuer, revocation_date,
                        authority_key_identifier, aki_source,
                        first_observed_at, last_observed_at, first_revocation_date,
                        evidence_crl_sha256, evidence_crl_url, evidence_crl_this_update,
                        evidence_crl_number, evidence_ca_cert_sha256, evidence_observed_at,
                        crl_verification_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    inserts,
                )

            if backfill_updates:
                cursor.executemany(
                    """
                    UPDATE revoked_certs
                    SET revocation_date = ?,
                        first_revocation_date = ?,
                        authority_key_identifier = ?,
                        aki_source = ?,
                        last_observed_at = ?,
                        crl_verification_status = ?,
                        evidence_crl_sha256 = ?,
                        evidence_crl_url = ?,
                        evidence_crl_this_update = ?,
                        evidence_crl_number = ?,
                        evidence_ca_cert_sha256 = ?,
                        evidence_observed_at = ?
                    WHERE serial_number = ? AND issuer = ?
                    """,
                    backfill_updates,
                )

            if plain_updates:
                cursor.executemany(
                    """
                    UPDATE revoked_certs
                    SET revocation_date = ?,
                        first_revocation_date = ?,
                        authority_key_identifier = ?,
                        aki_source = ?,
                        last_observed_at = ?
                    WHERE serial_number = ? AND issuer = ?
                    """,
                    plain_updates,
                )

            if is_verified and ev_crl_sha256 and has_new_evidence and staged_ok:
                if coalesce_updates:
                    cursor.executemany(
                        """
                        UPDATE revoked_certs
                        SET crl_verification_status = ?,
                            evidence_crl_sha256 = ?,
                            evidence_crl_url = ?,
                            evidence_crl_this_update = ?,
                            evidence_crl_number = ?,
                            evidence_ca_cert_sha256 = ?,
                            evidence_observed_at = ?,
                            last_observed_at = ?
                        WHERE serial_number = ? AND issuer = ?
                        """,
                        coalesce_updates,
                    )
                cursor.execute(
                    """
                    INSERT INTO crl_evidence (
                        crl_sha256, url, issuer, aki, this_update, next_update,
                        crl_number, ca_cert_sha256, verification_status, chain_trusted,
                        fetched_at, size_bytes, key_compromise_count,
                        new_records_count, backfilled_records_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(crl_sha256) DO UPDATE SET
                        new_records_count = crl_evidence.new_records_count + excluded.new_records_count,
                        backfilled_records_count = crl_evidence.backfilled_records_count + excluded.backfilled_records_count
                    """,
                    (
                        ev_crl_sha256,
                        ev_url or "",
                        ev.get("issuer") or "",
                        ev.get("aki"),
                        ev_this_update,
                        ev.get("next_update"),
                        ev_crl_number,
                        ev_ca_sha256,
                        ev_status,
                        1
                        if ev.get("chain_trusted")
                        else (0 if ev.get("chain_trusted") is False else None),
                        ev_observed_at,
                        int(ev.get("size_bytes") or 0),
                        len(seen_in_batch),
                        stats["inserted"],
                        stats["backfilled"],
                    ),
                )

            if crl_hash is not None:
                if ev_status or ev_ca_sha256 or ev_this_update:
                    cursor.execute(
                        """
                        UPDATE crl_status
                        SET parsed_hash = ?,
                            last_verified_status = COALESCE(?, last_verified_status),
                            last_ca_cert_sha256 = COALESCE(?, last_ca_cert_sha256),
                            last_this_update = COALESCE(?, last_this_update)
                        WHERE last_hash = ?
                        """,
                        (crl_hash, ev_status, ev_ca_sha256, ev_this_update, crl_hash),
                    )
                else:
                    cursor.execute(
                        "UPDATE crl_status SET parsed_hash = ? WHERE last_hash = ?",
                        (crl_hash, crl_hash),
                    )

        if conn is not None:
            _execute(conn)
            conn.commit()
        else:
            with self._connect() as active_conn:
                _execute(active_conn)
                active_conn.commit()

        return stats

    def crl_needs_parsing(self, url: str, content_hash: str) -> bool:
        """A downloaded file is not a checkpoint until its revocations commit."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT parsed_hash FROM crl_status WHERE url = ?", (url,)
            ).fetchone()
        return row is None or row[0] != content_hash

    def get_crl_cache_state(self) -> Dict[str, Dict[str, Optional[str]]]:
        """Preload CRL hashes and HTTP validators once before a sync pass."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT url, last_hash, parsed_hash, etag, last_modified, sha256_fp FROM crl_status"
            ).fetchall()
        return {
            row[0]: {
                "last_hash": row[1],
                "parsed_hash": row[2],
                "etag": row[3],
                "last_modified": row[4],
                "sha256_fp": row[5],
            }
            for row in rows
        }

    def propagate_unique_crl_aki_by_issuer(self) -> Dict[str, int]:
        from collections import defaultdict

        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN IMMEDIATE")
            direct_rows = conn.execute(
                """
                SELECT DISTINCT issuer, authority_key_identifier
                FROM revoked_certs
                WHERE aki_source = 'crl'
                  AND authority_key_identifier IS NOT NULL
                  AND authority_key_identifier != ''
                """
            ).fetchall()

            candidates = defaultdict(set)
            for row in direct_rows:
                issuer_norm = normalize_issuer(row["issuer"])
                if issuer_norm:
                    candidates[issuer_norm].add(row["authority_key_identifier"].lower())

            unique = {
                issuer_norm: next(iter(akis))
                for issuer_norm, akis in candidates.items()
                if len(akis) == 1
            }
            conflicts = {issuer_norm for issuer_norm, akis in candidates.items() if len(akis) > 1}

            target_rows = conn.execute(
                """
                SELECT rowid, issuer, authority_key_identifier, aki_source
                FROM revoked_certs
                WHERE COALESCE(aki_source, '') != 'crl'
                """
            ).fetchall()
            updates = []
            clears = []
            for row in target_rows:
                issuer_norm = normalize_issuer(row["issuer"])
                aki_hex = unique.get(issuer_norm)
                if not aki_hex:
                    if row["aki_source"] == "crl_issuer":
                        clears.append((row["rowid"],))
                    continue
                if row["authority_key_identifier"] == aki_hex and row["aki_source"] == "crl_issuer":
                    continue
                updates.append((aki_hex, row["rowid"]))

            cleared = 0
            if clears:
                cursor = conn.executemany(
                    """
                    UPDATE revoked_certs
                    SET authority_key_identifier = NULL, aki_source = NULL
                    WHERE rowid = ? AND aki_source = 'crl_issuer'
                    """,
                    clears,
                )
                cleared = cursor.rowcount

            updated = 0
            if updates:
                cursor = conn.executemany(
                    """
                    UPDATE revoked_certs
                    SET authority_key_identifier = ?, aki_source = 'crl_issuer'
                    WHERE rowid = ? AND COALESCE(aki_source, '') != 'crl'
                    """,
                    updates,
                )
                updated = cursor.rowcount
            conn.commit()

        return {
            "direct_records": len(direct_rows),
            "unique_issuers": len(unique),
            "conflicting_issuers": len(conflicts),
            "updated": updated,
            "cleared": cleared,
        }

    # ----- historical backfill & maintenance -------------------------------

    def backfill_spki_metadata(self, batch_size: int = 10000) -> Dict[str, int]:
        """Compute spki_sha256 and ec_curve offline for existing records with public_key."""
        updated = 0
        failed = 0
        with self._connect() as conn:
            while True:
                rows = conn.execute(
                    """
                    SELECT rowid, public_key
                    FROM revoked_certs
                    WHERE public_key IS NOT NULL
                      AND public_key != ''
                      AND spki_sha256 IS NULL
                    LIMIT ?
                    """,
                    (batch_size,),
                ).fetchall()
                if not rows:
                    break
                updates = []
                for rowid, spki_hex in rows:
                    spki_sha256, ec_curve = extract_spki_metadata_from_hex(spki_hex)
                    if spki_sha256:
                        updates.append((spki_sha256, ec_curve, rowid))
                    else:
                        failed += 1
                if not updates:
                    break
                conn.executemany(
                    "UPDATE revoked_certs SET spki_sha256 = ?, ec_curve = ? WHERE rowid = ?",
                    updates,
                )
                conn.commit()
                updated += len(updates)
        return {"updated": updated, "failed": failed}

    def prune_resolved_lookup_state(self) -> int:
        """Delete lookup_state rows for records that already have an accepted public key."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM lookup_state
                WHERE EXISTS (
                    SELECT 1 FROM revoked_certs r
                    WHERE r.serial_number = lookup_state.serial_number
                      AND r.issuer = lookup_state.issuer
                      AND r.public_key IS NOT NULL
                      AND r.key_hash IS NOT NULL
                )
                """
            )
            conn.commit()
            return cursor.rowcount

    # ----- CA trust store & CRL evidence -----------------------------------

    def upsert_ca_certificates(self, certs: List[Dict]) -> int:
        """Persist CCADB CA certificates and root-store capability metadata."""
        if not certs:
            return 0
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO ca_certificates (
                    sha256_fp, ccadb_record_id, ca_owner, certificate_name,
                    record_type, subject_dn, normalized_subject, ski, aki,
                    parent_sha256_fp, tls_capable, smime_capable,
                    code_signing_capable, technically_constrained,
                    mozilla_status, chrome_status, apple_status, microsoft_status,
                    revocation_status, not_before, not_after, chain_trusted, cert_der
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256_fp) DO UPDATE SET
                    ccadb_record_id = COALESCE(NULLIF(excluded.ccadb_record_id, ''), ca_certificates.ccadb_record_id),
                    ca_owner = COALESCE(NULLIF(excluded.ca_owner, ''), ca_certificates.ca_owner),
                    certificate_name = COALESCE(NULLIF(excluded.certificate_name, ''), ca_certificates.certificate_name),
                    record_type = COALESCE(NULLIF(excluded.record_type, ''), ca_certificates.record_type),
                    subject_dn = COALESCE(NULLIF(excluded.subject_dn, ''), ca_certificates.subject_dn),
                    normalized_subject = COALESCE(NULLIF(excluded.normalized_subject, ''), ca_certificates.normalized_subject),
                    ski = COALESCE(NULLIF(excluded.ski, ''), ca_certificates.ski),
                    aki = COALESCE(NULLIF(excluded.aki, ''), ca_certificates.aki),
                    parent_sha256_fp = COALESCE(NULLIF(excluded.parent_sha256_fp, ''), ca_certificates.parent_sha256_fp),
                    tls_capable = COALESCE(excluded.tls_capable, ca_certificates.tls_capable),
                    smime_capable = COALESCE(excluded.smime_capable, ca_certificates.smime_capable),
                    code_signing_capable = COALESCE(excluded.code_signing_capable, ca_certificates.code_signing_capable),
                    technically_constrained = COALESCE(excluded.technically_constrained, ca_certificates.technically_constrained),
                    mozilla_status = COALESCE(NULLIF(excluded.mozilla_status, ''), ca_certificates.mozilla_status),
                    chrome_status = COALESCE(NULLIF(excluded.chrome_status, ''), ca_certificates.chrome_status),
                    apple_status = COALESCE(NULLIF(excluded.apple_status, ''), ca_certificates.apple_status),
                    microsoft_status = COALESCE(NULLIF(excluded.microsoft_status, ''), ca_certificates.microsoft_status),
                    revocation_status = COALESCE(NULLIF(excluded.revocation_status, ''), ca_certificates.revocation_status),
                    not_before = COALESCE(NULLIF(excluded.not_before, ''), ca_certificates.not_before),
                    not_after = COALESCE(NULLIF(excluded.not_after, ''), ca_certificates.not_after),
                    chain_trusted = COALESCE(excluded.chain_trusted, ca_certificates.chain_trusted),
                    cert_der = COALESCE(excluded.cert_der, ca_certificates.cert_der)
                """,
                (
                    (
                        c["sha256_fp"].lower(),
                        c.get("ccadb_record_id", ""),
                        c.get("ca_owner", ""),
                        c.get("certificate_name", ""),
                        c.get("record_type", ""),
                        c.get("subject_dn", ""),
                        c.get("normalized_subject", ""),
                        (c.get("ski") or "").lower() or None,
                        (c.get("aki") or "").lower() or None,
                        (c.get("parent_sha256_fp") or "").lower() or None,
                        c.get("tls_capable"),
                        c.get("smime_capable"),
                        c.get("code_signing_capable"),
                        c.get("technically_constrained"),
                        c.get("mozilla_status", ""),
                        c.get("chrome_status", ""),
                        c.get("apple_status", ""),
                        c.get("microsoft_status", ""),
                        c.get("revocation_status", ""),
                        c.get("not_before", ""),
                        c.get("not_after", ""),
                        c.get("chain_trusted"),
                        c.get("cert_der"),
                    )
                    for c in certs
                ),
            )
            conn.commit()
        return len(certs)

    def get_ca_certificates(self, *, with_der_only: bool = True) -> List[Dict]:
        clause = "WHERE cert_der IS NOT NULL" if with_der_only else ""
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(f"SELECT * FROM ca_certificates {clause}").fetchall()
        return [dict(row) for row in rows]

    def get_unpacked_crl_evidence(self) -> List[Dict]:
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM crl_evidence WHERE archive_bundle IS NULL ORDER BY fetched_at ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    def prune_unreferenced_unpacked_crl_evidence(self) -> List[str]:
        """Remove unpacked crl_evidence rows no longer referenced by any revoked_certs row."""
        with self._connect() as conn:
            unpacked = [
                row[0]
                for row in conn.execute(
                    "SELECT crl_sha256 FROM crl_evidence WHERE archive_bundle IS NULL"
                ).fetchall()
            ]
            if not unpacked:
                return []
            referenced = {
                row[0]
                for row in conn.execute(
                    "SELECT DISTINCT evidence_crl_sha256 FROM revoked_certs "
                    "WHERE evidence_crl_sha256 IS NOT NULL"
                ).fetchall()
            }
            pruned = [digest for digest in unpacked if digest not in referenced]
            if pruned:
                conn.executemany(
                    "DELETE FROM crl_evidence WHERE crl_sha256 = ? AND archive_bundle IS NULL",
                    [(digest,) for digest in pruned],
                )
                conn.commit()
            return pruned

    def iter_crl_evidence(self, batch_size: int = 5000) -> Iterator[Dict]:
        """Stream all CRL evidence records ordered deterministically by SHA-256."""
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM crl_evidence ORDER BY crl_sha256")
            while True:
                rows = cursor.fetchmany(batch_size)
                if not rows:
                    break
                for row in rows:
                    yield dict(row)
        finally:
            conn.close()

    def mark_evidence_packed(self, crl_sha256_list: List[str], bundle_name: str) -> int:
        if not crl_sha256_list:
            return 0
        with self._connect() as conn:
            cursor = conn.executemany(
                "UPDATE crl_evidence SET archive_bundle = ? WHERE crl_sha256 = ?",
                [(bundle_name, digest) for digest in crl_sha256_list],
            )
            conn.commit()
            return cursor.rowcount

    def mark_evidence_archived(self, updates: List[Tuple[str, str]]) -> int:
        """Record external archive URI (e.g. Internet Archive URL) for packed CRL evidence."""
        if not updates:
            return 0
        now = _utcnow_iso()
        with self._connect() as conn:
            cursor = conn.executemany(
                "UPDATE crl_evidence SET archive_uri = ?, archived_at = ? WHERE crl_sha256 = ?",
                [(uri, now, digest) for digest, uri in updates],
            )
            conn.commit()
            return cursor.rowcount

    # ----- lookup_state ----------------------------------------------------

    def get_pending_lookup_records(
        self,
        source: str,
        *,
        require_aki: bool = False,
        limit: Optional[int] = None,
        ignore_retry: bool = False,
        newest_first: bool = False,
    ) -> List[Dict]:
        """Return missing-key records currently eligible for one lookup source."""
        now = _utcnow_iso()
        clauses = [
            "(r.public_key IS NULL OR r.key_hash IS NULL)",
            "r.cleaned_at IS NULL",
            "NOT EXISTS (SELECT 1 FROM record_exclusions e "
            "WHERE e.serial_number = r.serial_number AND e.issuer = r.issuer "
            "AND e.active = 1 AND (e.expires_at IS NULL OR e.expires_at > ?))",
        ]
        params: List = [source, now]
        if require_aki:
            clauses.extend(
                [
                    "r.authority_key_identifier IS NOT NULL",
                    "r.authority_key_identifier != ''",
                ]
            )
        if not ignore_retry:
            clauses.append("(s.next_retry_after IS NULL OR s.next_retry_after <= ?)")
            params.append(now)
        limit_sql = ""
        if limit is not None:
            limit_sql = " LIMIT ?"
            params.append(limit)

        order = (
            "julianday(r.revocation_date) DESC, r.serial_number, r.issuer"
            if newest_first
            else "CASE WHEN r.revocation_date > datetime('now', '-30 days') THEN 0 ELSE 1 END, "
            "COALESCE(s.consecutive_misses, 0) ASC, r.revocation_date DESC"
        )
        query = f"""
            SELECT r.serial_number, r.issuer, r.authority_key_identifier,
                   r.revocation_date, COALESCE(s.consecutive_misses, 0) AS source_misses
            FROM revoked_certs r INDEXED BY idx_revoked_pending
            LEFT JOIN lookup_state s
              ON s.serial_number = r.serial_number
             AND s.issuer = r.issuer
             AND s.source = ?
            WHERE {" AND ".join(clauses)}
            ORDER BY {order}
            {limit_sql}
        """
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute(query, params).fetchall()]

    @staticmethod
    def _miss_retry_at(revocation_date: Optional[str], misses: int) -> str:
        now = datetime.now(timezone.utc)
        recent = False
        age_days: Optional[float] = None
        if revocation_date:
            try:
                parsed = datetime.fromisoformat(revocation_date.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                delta = now - parsed
                age_days = delta.total_seconds() / 86400.0
                recent = parsed >= now - timedelta(days=30)
            except ValueError:
                pass
        hours = 24 if recent else _retry_delay_hours(misses, age_days=age_days)
        return (now + timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _update_public_key(cursor, result: LookupRecordResult, source: str, now: str):
        info = result.info or {}
        spki_hex = info.get("publickey")
        spki_sha256 = info.get("spki_sha256")
        ec_curve = info.get("ec_curve")
        if spki_hex and not spki_sha256:
            derived_sha, derived_curve = extract_spki_metadata_from_hex(spki_hex)
            spki_sha256 = spki_sha256 or derived_sha
            ec_curve = ec_curve or derived_curve
        cert_sig_verified = info.get("cert_sig_verified")
        if cert_sig_verified is not None:
            cert_sig_verified = 1 if cert_sig_verified else 0

        cursor.execute(
            """
            UPDATE revoked_certs
            SET public_key = ?, key_hash = ?, spki_sha256 = ?, ec_curve = ?,
                is_precert = ?, key_algorithm = ?, key_size = ?, validated_type = ?,
                notbefore = ?, notafter = ?, cert_sha256 = ?,
                public_key_source = ?, public_key_obtained_at = ?,
                cert_sig_verified = COALESCE(?, cert_sig_verified)
            WHERE serial_number = ? AND issuer = ?
            """,
            (
                spki_hex,
                info.get("key_hash"),
                spki_sha256,
                ec_curve,
                1 if info.get("is_precert") else 0,
                info.get("key_algorithm"),
                info.get("key_size"),
                info.get("validated_type"),
                info.get("notbefore"),
                info.get("notafter"),
                info.get("cert_sha256"),
                source,
                now,
                cert_sig_verified,
                result.record["serial_number"],
                result.record["issuer"],
            ),
        )

    def record_lookup_results(
        self, source: str, results: List[LookupRecordResult]
    ) -> Dict[str, int]:
        """Persist record outcomes without sharing retry state between sources."""
        now = _utcnow_iso()
        counts: Dict[str, int] = {}
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            for result in results:
                outcome = result.outcome
                counts[outcome.value] = counts.get(outcome.value, 0) + 1
                serial_number = result.record["serial_number"]
                issuer = result.record["issuer"]
                current = cursor.execute(
                    """
                    SELECT consecutive_misses, consecutive_errors, last_completed_at
                    FROM lookup_state
                    WHERE serial_number = ? AND issuer = ? AND source = ?
                    """,
                    (serial_number, issuer, source),
                ).fetchone()
                misses = current[0] if current else 0
                errors = current[1] if current else 0
                completed_at = current[2] if current else None
                next_retry = None

                if outcome == LookupOutcome.FOUND:
                    self._update_public_key(cursor, result, source, now)
                    misses = 0
                    errors = 0
                    completed_at = now
                elif outcome == LookupOutcome.NOT_FOUND:
                    misses += 1
                    errors = 0
                    completed_at = now
                    revocation_row = cursor.execute(
                        """
                        SELECT revocation_date FROM revoked_certs
                        WHERE serial_number = ? AND issuer = ?
                        """,
                        (serial_number, issuer),
                    ).fetchone()
                    next_retry = self._miss_retry_at(
                        revocation_row[0] if revocation_row else None, misses
                    )
                else:
                    errors += 1

                cursor.execute(
                    """
                    INSERT INTO lookup_state (
                        serial_number, issuer, source, last_outcome,
                        consecutive_misses, consecutive_errors, last_attempt_at,
                        last_completed_at, next_retry_after, last_status_code,
                        last_error_class
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(serial_number, issuer, source) DO UPDATE SET
                        last_outcome = excluded.last_outcome,
                        consecutive_misses = excluded.consecutive_misses,
                        consecutive_errors = excluded.consecutive_errors,
                        last_attempt_at = excluded.last_attempt_at,
                        last_completed_at = excluded.last_completed_at,
                        next_retry_after = excluded.next_retry_after,
                        last_status_code = excluded.last_status_code,
                        last_error_class = excluded.last_error_class
                    """,
                    (
                        serial_number,
                        issuer,
                        source,
                        outcome.value,
                        misses,
                        errors,
                        now,
                        completed_at,
                        next_retry,
                        result.status_code,
                        result.error_class or None,
                    ),
                )
            conn.commit()
        return counts

    def get_lookup_state(self, serial_number: str, issuer: str, source: str) -> Optional[Dict]:
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                """
                SELECT * FROM lookup_state
                WHERE serial_number = ? AND issuer = ? AND source = ?
                """,
                (serial_number, issuer, source),
            ).fetchone()
            return dict(row) if row else None

    # ----- synchronization audit -----------------------------------------

    def start_sync_run(self, run_id: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sync_runs (
                    run_id, started_at, release_status, report_json
                ) VALUES (?, ?, 'running', ?)
                """,
                (
                    run_id,
                    _utcnow_iso(),
                    json.dumps({}, sort_keys=True),
                ),
            )
            conn.commit()

    def record_source_run(
        self,
        run_id: str,
        source: str,
        status: str,
        stats: Dict,
        circuit_reason: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO source_runs (
                    run_id, source, status, stats_json, circuit_reason
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, source, status, json.dumps(stats, sort_keys=True), circuit_reason or None),
            )
            conn.commit()

    def finish_sync_run(self, run_id: str, release_status: str, report: Dict) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE sync_runs
                SET finished_at = ?, release_status = ?, report_json = ?
                WHERE run_id = ?
                """,
                (_utcnow_iso(), release_status, json.dumps(report, sort_keys=True), run_id),
            )
            conn.commit()

    def get_previous_source_stats(self, source: str, exclude_run_id: str = "") -> Optional[Dict]:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT sr.stats_json
                FROM source_runs sr JOIN sync_runs r ON r.run_id = sr.run_id
                WHERE sr.source = ? AND sr.run_id != ? AND r.release_status != 'blocked'
                ORDER BY r.started_at DESC LIMIT 1
                """,
                (source, exclude_run_id),
            ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except (TypeError, json.JSONDecodeError):
            return None

    def integrity_check(self) -> str:
        with self._connect() as conn:
            return conn.execute("PRAGMA integrity_check").fetchone()[0]

    def iter_all_compromised_keys(self, batch_size: int = 5000) -> Iterator[Dict]:
        """Stream all active records with a public key without loading the full table into RAM."""
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT * FROM revoked_certs
                WHERE public_key IS NOT NULL AND cleaned_at IS NULL
                ORDER BY serial_number, issuer
                """
            )
            while True:
                rows = cursor.fetchmany(batch_size)
                if not rows:
                    break
                for row in rows:
                    yield dict(row)
        finally:
            conn.close()

    def get_all_compromised_keys(self) -> List[Dict]:
        """Return all records that have a public key and have not been cleaned up."""
        return list(self.iter_all_compromised_keys())

    def get_misses_report(self) -> Dict:
        """Return breakdown statistics for revoked records still missing a public key."""
        out: Dict = {}
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            cur.execute(
                """
                SELECT count(*) AS n FROM revoked_certs
                WHERE public_key IS NULL AND cleaned_at IS NULL
                """
            )
            out["total_missing"] = cur.fetchone()["n"]

            cur.execute(
                """
                SELECT count(*) AS n FROM revoked_certs
                WHERE public_key IS NULL AND cleaned_at IS NULL AND EXISTS (
                    SELECT 1 FROM record_exclusions e
                    WHERE e.serial_number = revoked_certs.serial_number
                      AND e.issuer = revoked_certs.issuer
                      AND e.active = 1
                      AND (e.expires_at IS NULL OR e.expires_at > datetime('now'))
                  )
                """
            )
            out["active_exclusions"] = cur.fetchone()["n"]

            cur.execute(
                """
                SELECT source, count(*) AS n FROM lookup_state s
                JOIN revoked_certs r USING (serial_number, issuer)
                WHERE r.public_key IS NULL AND r.cleaned_at IS NULL
                  AND s.next_retry_after > datetime('now')
                GROUP BY source ORDER BY source
                """
            )
            out["in_backoff_by_source"] = [dict(row) for row in cur.fetchall()]

            cur.execute(
                """
                SELECT source, last_outcome AS outcome, count(*) AS n
                FROM lookup_state s JOIN revoked_certs r USING (serial_number, issuer)
                WHERE r.public_key IS NULL AND r.cleaned_at IS NULL
                GROUP BY source, last_outcome ORDER BY source, n DESC
                """
            )
            out["lookup_outcomes"] = [dict(row) for row in cur.fetchall()]

            cur.execute(
                """
                SELECT source, count(*) AS n FROM lookup_state s
                JOIN revoked_certs r USING (serial_number, issuer)
                WHERE r.public_key IS NULL AND r.cleaned_at IS NULL
                  AND s.last_outcome = 'missing_der'
                GROUP BY source ORDER BY source
                """
            )
            out["missing_der_by_source"] = [dict(row) for row in cur.fetchall()]

            cur.execute(
                """
                SELECT substr(revocation_date, 1, 4) AS year, count(*) AS n
                FROM revoked_certs
                WHERE public_key IS NULL AND cleaned_at IS NULL
                GROUP BY year ORDER BY year DESC LIMIT 15
                """
            )
            out["by_year"] = [dict(r) for r in cur.fetchall()]

            cur.execute(
                """
                SELECT issuer, count(*) AS n
                FROM revoked_certs
                WHERE public_key IS NULL AND cleaned_at IS NULL
                GROUP BY issuer ORDER BY n DESC LIMIT 20
                """
            )
            out["top_issuers"] = [dict(r) for r in cur.fetchall()]

            cur.execute(
                """
                SELECT COALESCE(crl_verification_status, 'legacy_unverified') AS status, count(*) AS n
                FROM revoked_certs
                WHERE public_key IS NULL AND cleaned_at IS NULL
                GROUP BY status ORDER BY n DESC
                """
            )
            out["by_crl_verification_status"] = [dict(r) for r in cur.fetchall()]

            ca_profiles: Dict[str, str] = {}
            for row in cur.execute(
                "SELECT normalized_subject, tls_capable, smime_capable, code_signing_capable "
                "FROM ca_certificates WHERE normalized_subject IS NOT NULL AND normalized_subject != ''"
            ).fetchall():
                norm_sub = row["normalized_subject"]
                is_multi = bool(row["smime_capable"]) or bool(row["code_signing_capable"])
                if norm_sub not in ca_profiles or is_multi:
                    ca_profiles[norm_sub] = "multipurpose_non_tls_ca" if is_multi else "tls_only_ca"

            profile_counts = {"multipurpose_non_tls_ca": 0, "tls_only_ca": 0, "unknown_ca": 0}
            for row in cur.execute(
                """
                SELECT issuer, count(*) AS n
                FROM revoked_certs
                WHERE public_key IS NULL AND cleaned_at IS NULL
                GROUP BY issuer
                """
            ).fetchall():
                profile = ca_profiles.get(normalize_issuer(row["issuer"]), "unknown_ca")
                profile_counts[profile] += row["n"]
            out["by_ca_profile"] = profile_counts
        return out

    def get_db_stats(self) -> Dict:
        with self._connect() as conn:
            cursor = conn.cursor()
            stats = {}
            cursor.execute("SELECT count(*) FROM revoked_certs WHERE cleaned_at IS NULL")
            stats["total_revoked"] = cursor.fetchone()[0]

            cursor.execute(
                "SELECT count(*) FROM revoked_certs WHERE public_key IS NOT NULL AND cleaned_at IS NULL"
            )
            stats["total_with_public_key"] = cursor.fetchone()[0]

            cursor.execute(
                "SELECT count(DISTINCT public_key) FROM revoked_certs WHERE public_key IS NOT NULL AND cleaned_at IS NULL"
            )
            stats["unique_public_keys"] = cursor.fetchone()[0]

            cursor.execute(
                """
                SELECT count(*) FROM record_exclusions
                WHERE active = 1 AND (expires_at IS NULL OR expires_at > ?)
                """,
                (_utcnow_iso(),),
            )
            stats["active_exclusions"] = cursor.fetchone()[0]

            cursor.execute(
                """
                SELECT count(*) FROM revoked_certs
                WHERE (public_key IS NULL OR key_hash IS NULL) AND cleaned_at IS NULL
                """
            )
            stats["missing_public_key"] = cursor.fetchone()[0]

            cursor.execute("SELECT count(*) FROM revoked_certs WHERE cleaned_at IS NOT NULL")
            stats["cleaned"] = cursor.fetchone()[0]

            cursor.execute(
                """
                SELECT count(*) FROM revoked_certs
                WHERE cleaned_at IS NULL
                  AND crl_verification_status IN ('verified_ccadb_ca', 'verified_delegated_signer')
                """
            )
            stats["crl_verified"] = cursor.fetchone()[0]

            cursor.execute(
                """
                SELECT count(*) FROM revoked_certs
                WHERE cleaned_at IS NULL AND cert_sig_verified = 1
                """
            )
            stats["cert_sig_verified"] = cursor.fetchone()[0]

            cursor.execute(
                """
                SELECT count(*) FROM revoked_certs
                WHERE cleaned_at IS NULL AND spki_sha256 IS NOT NULL
                """
            )
            stats["with_spki_sha256"] = cursor.fetchone()[0]

            cursor.execute("SELECT count(*) FROM crl_evidence")
            stats["crl_evidence_count"] = cursor.fetchone()[0]

            return stats

    def get_record_by_serial_and_issuer(self, serial_number: str, issuer: str) -> Optional[Dict]:
        """Look up a specific record by serial number and issuer."""
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM revoked_certs WHERE serial_number = ? AND issuer = ?",
                (serial_number, issuer),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    # ----- exact record exclusions ----------------------------------------

    def set_record_exclusion(
        self,
        serial_number: str,
        issuer: str,
        *,
        reason_code: str,
        rationale: str,
        created_by: str,
        expires_at: Optional[str] = None,
    ) -> bool:
        """Exclude one exact record; broad issuer-pattern exclusions are unsupported."""
        with self._connect() as conn:
            exists = conn.execute(
                "SELECT 1 FROM revoked_certs WHERE serial_number = ? AND issuer = ?",
                (serial_number, issuer),
            ).fetchone()
            if not exists:
                return False
            conn.execute(
                """
                INSERT INTO record_exclusions (
                    serial_number, issuer, reason_code, rationale,
                    created_by, created_at, expires_at, active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(serial_number, issuer) DO UPDATE SET
                    reason_code = excluded.reason_code,
                    rationale = excluded.rationale,
                    created_by = excluded.created_by,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at,
                    active = 1
                """,
                (
                    serial_number,
                    issuer,
                    reason_code,
                    rationale,
                    created_by,
                    _utcnow_iso(),
                    expires_at,
                ),
            )
            conn.commit()
            return True

    def clear_record_exclusion(self, serial_number: str, issuer: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE record_exclusions SET active = 0
                WHERE serial_number = ? AND issuer = ? AND active = 1
                """,
                (serial_number, issuer),
            )
            conn.commit()
            return cursor.rowcount == 1

    # ----- crl_status ------------------------------------------------------

    def register_crl_sources(self, sources: List[Dict]):
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.executemany(
                """
                INSERT INTO crl_status (
                    url, ccadb_record_id, ca_owner, certificate_name, sha256_fp,
                    smime_capable, code_signing_capable, technically_constrained,
                    root_store_status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    ccadb_record_id = COALESCE(NULLIF(excluded.ccadb_record_id, ''), crl_status.ccadb_record_id),
                    ca_owner        = COALESCE(NULLIF(excluded.ca_owner, ''),        crl_status.ca_owner),
                    certificate_name= COALESCE(NULLIF(excluded.certificate_name, ''),crl_status.certificate_name),
                    sha256_fp       = COALESCE(NULLIF(excluded.sha256_fp, ''),       crl_status.sha256_fp),
                    smime_capable   = COALESCE(excluded.smime_capable,               crl_status.smime_capable),
                    code_signing_capable = COALESCE(excluded.code_signing_capable,   crl_status.code_signing_capable),
                    technically_constrained = COALESCE(excluded.technically_constrained, crl_status.technically_constrained),
                    root_store_status = COALESCE(NULLIF(excluded.root_store_status, ''), crl_status.root_store_status)
                """,
                (
                    (
                        s["url"],
                        s.get("ccadb_record_id", ""),
                        s.get("ca_owner", ""),
                        s.get("certificate_name", ""),
                        s.get("sha256_fp", ""),
                        s.get("smime_capable"),
                        s.get("code_signing_capable"),
                        s.get("technically_constrained"),
                        s.get("root_store_status", ""),
                    )
                    for s in sources
                ),
            )
            conn.commit()

    def record_crl_success(
        self,
        url: str,
        content_hash: str,
        *,
        etag: Optional[str] = None,
        last_modified: Optional[str] = None,
    ):
        self.record_crl_batch(
            [(url, content_hash, etag, last_modified)],
            [],
        )

    def record_crl_failure(self, url: str, status_code: int, error: str):
        self.record_crl_batch([], [(url, status_code, error)])

    def record_crl_batch(
        self,
        successes: List[Tuple[str, str, Optional[str], Optional[str]]],
        failures: List[Tuple[str, int, str]],
    ) -> None:
        """Persist CRL download outcomes in one SQLite transaction."""
        if not successes and not failures:
            return
        now = _utcnow_iso()
        with self._connect() as conn:
            cursor = conn.cursor()
            if successes:
                cursor.executemany(
                    """
                    INSERT INTO crl_status (
                        url, last_hash, last_update, download_status,
                        consecutive_failures, etag, last_modified
                    )
                    VALUES (?, ?, ?, 200, 0, ?, ?)
                    ON CONFLICT(url) DO UPDATE SET
                        last_hash = excluded.last_hash,
                        last_update = excluded.last_update,
                        download_status = 200,
                        consecutive_failures = 0,
                        last_error = NULL,
                        last_failure_at = NULL,
                        first_failure_at = NULL,
                        etag = COALESCE(excluded.etag, crl_status.etag),
                        last_modified = COALESCE(excluded.last_modified, crl_status.last_modified)
                    """,
                    (
                        (url, content_hash, now, etag, last_modified)
                        for url, content_hash, etag, last_modified in successes
                    ),
                )
            if failures:
                cursor.executemany(
                    """
                    INSERT INTO crl_status (
                        url, download_status, consecutive_failures, last_error,
                        last_failure_at, first_failure_at
                    )
                    VALUES (?, ?, 1, ?, ?, ?)
                    ON CONFLICT(url) DO UPDATE SET
                        download_status = excluded.download_status,
                        consecutive_failures = COALESCE(crl_status.consecutive_failures, 0) + 1,
                        last_error = excluded.last_error,
                        last_failure_at = excluded.last_failure_at,
                        first_failure_at = COALESCE(crl_status.first_failure_at, excluded.first_failure_at)
                    """,
                    ((url, status_code, error, now, now) for url, status_code, error in failures),
                )
            conn.commit()

    def get_crl_failures(self) -> List[Dict]:
        """Return all CRL URLs that currently have at least one consecutive failure."""
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT url, download_status, consecutive_failures, last_error,
                       last_failure_at, first_failure_at, ccadb_record_id,
                       ca_owner, certificate_name, sha256_fp, last_verified_status
                FROM crl_status
                WHERE COALESCE(consecutive_failures, 0) > 0
                ORDER BY consecutive_failures DESC
                """
            )
            return [dict(row) for row in cursor.fetchall()]
