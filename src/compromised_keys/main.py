import asyncio
import contextlib
import hashlib
import json
import logging
import os
import sqlite3
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from uuid import uuid4

from compromised_keys import config
from compromised_keys.atomic_io import atomic_write, sha256_file, utcnow_iso_z
from compromised_keys.ca_store import CATrustStore, build_ca_certificate_records
from compromised_keys.ct_client import CTClient
from compromised_keys.data_manager import DataManager
from compromised_keys.downloader import Downloader
from compromised_keys.exporter import Exporter
from compromised_keys.lookup import LookupOutcome
from compromised_keys.parser import CCADBParser, CRLParser, load_crl_bytes

logger = logging.getLogger(__name__)

_WORKER_CA_STORE: Optional[CATrustStore] = None


def _worker_init_ca_store(db_path: str, verify_signatures: bool) -> None:
    """Initialize read-only CCADB CA trust store once per parser worker."""
    global _WORKER_CA_STORE
    if not verify_signatures or not db_path or not os.path.isfile(db_path):
        _WORKER_CA_STORE = None
        return
    try:
        uri = Path(db_path).resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT sha256_fp, subject_dn, normalized_subject, ski, aki, "
                "ca_owner, record_type, chain_trusted, cert_der "
                "FROM ca_certificates WHERE cert_der IS NOT NULL"
            ).fetchall()
        _WORKER_CA_STORE = CATrustStore.from_der_records([dict(row) for row in rows])
    except sqlite3.Error as error:
        logger.warning("Worker could not load CA trust store from %s: %s", db_path, error)
        _WORKER_CA_STORE = None


def _worker_parse_crl(path: str, expected_ca_sha256: str, url: str) -> Dict:
    return CRLParser.parse_and_verify(
        path,
        ca_store=_WORKER_CA_STORE,
        expected_ca_sha256=expected_ca_sha256,
        url=url,
    )


def _ensure_crl_evidence_staged(
    source_path: str, crl_sha256: str, evidence_dir: str
) -> Tuple[bool, bool]:
    """Durably copy a verified signed CRL DER into staging and confirm its SHA-256.

    Returns (staged_ok, newly_staged). Never reports staged_ok=True unless the
    target file exists on disk and hashes to crl_sha256.
    """
    digest = crl_sha256.lower()
    staging_root = Path(evidence_dir) / "staging" / digest[:2]
    target = staging_root / f"{digest}.crl"
    if target.is_file():
        try:
            if sha256_file(target) == digest:
                return True, False
            target.unlink(missing_ok=True)
        except OSError:
            return False, False

    try:
        raw = Path(source_path).read_bytes()
        if hashlib.sha256(raw).hexdigest() == digest:
            der_bytes = raw
        else:
            _crl, der_bytes = load_crl_bytes(raw)
            if hashlib.sha256(der_bytes).hexdigest() != digest:
                logger.warning("CRL SHA-256 mismatch while staging %s", digest[:12])
                return False, False
        staging_root.mkdir(parents=True, exist_ok=True)
        with atomic_write(target, "wb") as dst:
            dst.write(der_bytes)
        if sha256_file(target) != digest:
            target.unlink(missing_ok=True)
            return False, False
        return True, True
    except (OSError, ValueError) as error:
        logger.warning("Failed to stage CRL evidence %s: %s", digest[:12], error)
        target.unlink(missing_ok=True)
        return False, False


def _stage_crl_evidence(source_path: str, crl_sha256: str, evidence_dir: str) -> bool:
    """Copy a verified signed CRL DER into content-addressed staging directory."""
    _ok, newly_staged = _ensure_crl_evidence_staged(source_path, crl_sha256, evidence_dir)
    return newly_staged


def _make_stage_callback(source_path: str, crl_sha256: str, evidence_dir: str):
    """Build a pre-commit staging callback and capture flag for one CRL."""
    newly_staged = [False]

    def _callback() -> bool:
        ok, created = _ensure_crl_evidence_staged(source_path, crl_sha256, evidence_dir)
        if created:
            newly_staged[0] = True
        return ok

    return _callback, newly_staged


class SyncError(RuntimeError):
    """Raised when a required synchronization stage cannot complete."""

    def __init__(
        self, message: str, report: Optional[Dict] = None, diagnostic: Optional[Dict] = None
    ):
        super().__init__(message)
        self.report = report
        self.diagnostic = diagnostic or {}


def backfill_from_cached_crls(
    data_manager: DataManager,
    cache_dir: str = "",
    evidence_dir: str = "",
) -> Dict[str, int]:
    """Verify locally cached CRLs against CCADB CA certificates and upgrade historical records."""
    ca_store = CATrustStore.from_database(data_manager)
    cache_root = Path(cache_dir or config.CACHE_DIR)
    ev_dir = evidence_dir or config.EVIDENCE_DIR
    cache_state = data_manager.get_crl_cache_state()
    backfilled = 0
    captured = 0
    checked = 0
    rejected = 0
    data_manager.enable_wal()
    with (
        contextlib.closing(sqlite3.connect(data_manager.db_path, timeout=30.0)) as shared_conn,
        shared_conn,
    ):
        for url, info in cache_state.items():
            url_hash = hashlib.sha256(url.encode()).hexdigest()
            crl_path = cache_root / f"crl_{url_hash}.crl"
            if not crl_path.is_file():
                continue
            checked += 1
            try:
                parsed = CRLParser.parse_and_verify(
                    str(crl_path),
                    ca_store=ca_store,
                    expected_ca_sha256=(info.get("sha256_fp") or "").lower(),
                    url=url,
                )
            except Exception:
                continue
            ev = parsed["evidence"]
            if len(ca_store) > 0 and not ev["verified"]:
                if ev["verification_status"] in {"invalid_signature", "missing_crl_sign_ku"}:
                    rejected += 1
                continue
            stage_cb, newly_staged = _make_stage_callback(
                str(crl_path), parsed["crl_sha256"], ev_dir
            )
            write_stats = data_manager.save_revoked_certs(
                parsed["revoked_certs"],
                crl_hash=parsed["raw_sha256"],
                crl_evidence=ev,
                conn=shared_conn,
                on_new_evidence=stage_cb if ev["verified"] else None,
            )
            backfilled += write_stats.get("backfilled", 0)
            if newly_staged[0]:
                captured += 1
    return {
        "ca_certs_available": len(ca_store),
        "cached_crls_checked": checked,
        "records_backfilled": backfilled,
        "crl_evidence_captured": captured,
        "crl_signature_rejected": rejected,
    }


class CompromisedKeysManager:
    def __init__(self, ct_provider=None, evidence_dir: str = ""):
        self.data_manager = DataManager()
        self.downloader = Downloader(data_manager=self.data_manager)
        self.ct_client = ct_provider if ct_provider else CTClient()
        self.ct_enabled = ct_provider is not None or bool(config.CT_SERVER_HOST)
        self.exporter = Exporter()
        self.evidence_dir = evidence_dir or config.EVIDENCE_DIR
        self._last_ca_sync_error: Optional[str] = None

    # ------------------------------------------------------------------
    # CCADB CA trust store & CRL phase
    # ------------------------------------------------------------------

    def _register_crl_sources(self, sources: List[Dict]):
        """Register the current CCADB attribution in one transaction."""
        self.data_manager.register_crl_sources(
            [
                {**source, "url": url}
                for source in sources
                for url in source.get("urls", [source["url"]])
            ]
        )

    def _sync_ca_trust_store(self, ccadb_csv_path: str) -> int:
        """Download CCADB CA PEMs (cached) and update the SQLite ca_certificates trust store."""
        self._last_ca_sync_error = None
        download_pems = getattr(self.downloader, "download_ccadb_pems", None)
        upsert_cas = getattr(self.data_manager, "upsert_ca_certificates", None)
        if not callable(download_pems) or not callable(upsert_cas):
            return 0
        if not os.path.isfile(ccadb_csv_path):
            return 0
        try:
            pems_by_fp = download_pems()
            if not pems_by_fp:
                self._last_ca_sync_error = "empty_ccadb_pem_fetch"
                existing = self.data_manager.get_ca_certificates(with_der_only=True)
                if existing:
                    logger.warning(
                        "CCADB PEM fetch returned 0 certs; reusing %d cached CA certificates",
                        len(existing),
                    )
                return len(existing)
            ccadb_rows = CCADBParser.load_all_rows(ccadb_csv_path)
            records = build_ca_certificate_records(ccadb_rows, pems_by_fp)
            count = upsert_cas(records)
            logger.info("Synchronized %d CCADB CA certificates into trust store", count)
            return count
        except Exception as error:
            self._last_ca_sync_error = f"{type(error).__name__}: {error}"
            logger.warning("CCADB CA PEM sync degraded (using cached store if present): %s", error)
            get_cas = getattr(self.data_manager, "get_ca_certificates", None)
            return len(get_cas(with_der_only=True)) if callable(get_cas) else 0

    def _load_ca_store(self) -> Optional[CATrustStore]:
        get_cas = getattr(self.data_manager, "get_ca_certificates", None)
        if not callable(get_cas):
            return None
        certs = get_cas(with_der_only=True)
        return CATrustStore.from_der_records(certs) if certs else None

    async def crl_sync_only(
        self,
        *,
        force_backfill_evidence: bool = False,
        verify_signatures: Optional[bool] = None,
    ) -> Dict:
        """Download CRLs for TLS-capable CCADB intermediates, verify, and parse keyCompromise."""
        verify_sigs = (
            config.CRL_VERIFY_SIGNATURES if verify_signatures is None else verify_signatures
        )
        stats = {
            "crl_urls_found": 0,
            "crl_files_downloaded": 0,
            "crl_download_errors": 0,
            "total_revoked_found": 0,
            "revoked_inserted": 0,
            "evidence_backfilled": 0,
            "revocation_date_changed": 0,
            "crl_verified_count": 0,
            "crl_signature_rejected": 0,
            "crl_evidence_captured": 0,
            "ca_certificates_loaded": 0,
        }

        enable_wal = getattr(getattr(self, "data_manager", None), "enable_wal", None)
        if callable(enable_wal):
            enable_wal()

        ccadb_path = self.downloader.download_ccadb_records()
        if not ccadb_path:
            raise SyncError(
                "CCADB download failed; CRL sync cannot continue",
                diagnostic=getattr(self.downloader, "ccadb_failure", None),
            )

        try:
            scope = CCADBParser.load_intermediate_scope(ccadb_path)
        except ValueError as error:
            raise SyncError(f"CCADB scope validation failed: {error}") from error

        if verify_sigs:
            stats["ca_certificates_loaded"] = self._sync_ca_trust_store(ccadb_path)
            ca_sync_error = getattr(self, "_last_ca_sync_error", None)
            if ca_sync_error:
                stats["ca_trust_store_error"] = ca_sync_error

        sources = scope.crl_sources
        stats.update(
            {
                "ccadb_records_total": scope.records_total,
                "ccadb_eligible_intermediates": scope.eligible_intermediates,
            }
        )
        url_groups = [source.get("urls", [source["url"]]) for source in sources]
        declared_urls = scope.declared_crl_urls or len(
            {url for group in url_groups for url in group}
        )
        stats["crl_urls_found"] = declared_urls
        stats["crl_download_targets"] = len(url_groups)

        self._register_crl_sources(sources)

        # Map cached CRL file paths back to (url, expected_ca_sha256) for verification & attribution.
        path_meta: Dict[str, Tuple[str, str]] = {}
        cache_dir = getattr(self.downloader, "cache_dir", config.CACHE_DIR)
        for source in sources:
            fp = (source.get("sha256_fp") or "").lower()
            for url in source.get("urls", [source["url"]]):
                url_hash = hashlib.sha256(url.encode()).hexdigest()
                path_meta[os.path.join(cache_dir, f"crl_{url_hash}.crl")] = (url, fp)

        if force_backfill_evidence:
            crl_results = await self.downloader.download_crl_groups(url_groups, force_reparse=True)
        else:
            crl_results = await self.downloader.download_crl_groups(url_groups)

        all_downloaded = list(dict.fromkeys(path for path, _updated in crl_results if path))
        updated_crls = list(
            dict.fromkeys(path for path, updated in crl_results if path and updated)
        )
        stats["crl_parse_targets"] = len(updated_crls)
        stats["crl_parse_errors"] = 0
        stats["crl_unchanged_skipped"] = len(all_downloaded) - len(updated_crls)

        if updated_crls:
            db_path = getattr(self.data_manager, "db_path", "")
            ca_store_active = verify_sigs and stats["ca_certificates_loaded"] > 0
            evidence_dir = getattr(self, "evidence_dir", config.EVIDENCE_DIR)
            logger.info(
                "Starting single-pass parallel parsing for %d CRLs (verify_signatures=%s)...",
                len(updated_crls),
                ca_store_active,
            )
            shared_conn = sqlite3.connect(db_path) if db_path and os.path.isfile(db_path) else None
            try:
                if shared_conn is not None:
                    shared_conn.execute("PRAGMA synchronous = NORMAL")
                with ProcessPoolExecutor(
                    max_workers=config.CRL_PARSE_WORKERS,
                    initializer=_worker_init_ca_store,
                    initargs=(db_path, ca_store_active),
                ) as executor:
                    paths = iter(updated_crls)
                    pending = {}

                    def submit_next():
                        path = next(paths, None)
                        if path is not None:
                            url, expected_fp = path_meta.get(path, ("", ""))
                            pending[executor.submit(_worker_parse_crl, path, expected_fp, url)] = (
                                path,
                                url,
                            )

                    for _ in range(config.CRL_PARSE_WORKERS * 2):
                        submit_next()
                    while pending:
                        completed, _ = wait(pending, return_when=FIRST_COMPLETED)
                        for future in completed:
                            path, url = pending.pop(future)
                            try:
                                parsed = future.result()
                                evidence = parsed["evidence"]
                                crl_sha256 = parsed["crl_sha256"]
                                raw_sha256 = parsed["raw_sha256"]
                                revoked_certs = parsed["revoked_certs"]

                                if ca_store_active and evidence["verification_status"] in {
                                    "invalid_signature",
                                    "missing_crl_sign_ku",
                                }:
                                    stats["crl_signature_rejected"] += 1
                                    logger.warning(
                                        "Rejected CRL %s (%s): %s",
                                        url or path,
                                        crl_sha256[:12],
                                        evidence["verification_status"],
                                    )
                                    if url and hasattr(self.data_manager, "record_crl_failure"):
                                        self.data_manager.record_crl_failure(
                                            url, -3, f"crl_{evidence['verification_status']}"
                                        )
                                    submit_next()
                                    continue

                                if evidence["verified"]:
                                    stats["crl_verified_count"] += 1

                                stage_cb, newly_staged = _make_stage_callback(
                                    path, crl_sha256, evidence_dir
                                )
                                write_stats = self.data_manager.save_revoked_certs(
                                    revoked_certs,
                                    crl_hash=raw_sha256,
                                    crl_evidence=evidence,
                                    conn=shared_conn,
                                    on_new_evidence=stage_cb if evidence["verified"] else None,
                                )
                                stats["total_revoked_found"] += len(revoked_certs)
                                if isinstance(write_stats, dict):
                                    stats["revoked_inserted"] += write_stats.get("inserted", 0)
                                    stats["evidence_backfilled"] += write_stats.get("backfilled", 0)
                                    stats["revocation_date_changed"] += write_stats.get(
                                        "revocation_date_changed", 0
                                    )
                                    if newly_staged[0]:
                                        stats["crl_evidence_captured"] += 1
                            except Exception as error:
                                stats["crl_parse_errors"] += 1
                                logger.error("Error parsing or saving %s: %s", path, error)
                            submit_next()
            finally:
                if shared_conn is not None:
                    shared_conn.close()

        issuer_aki_stats = self.data_manager.propagate_unique_crl_aki_by_issuer()
        stats["crl_issuer_aki_updated"] = issuer_aki_stats["updated"]
        stats["crl_issuer_aki_conflicts"] = issuer_aki_stats["conflicting_issuers"]
        logger.info(
            "CRL issuer AKI propagation: %d updated, %d conflicting issuers",
            issuer_aki_stats["updated"],
            issuer_aki_stats["conflicting_issuers"],
        )

        stats["crl_files_downloaded"] = sum(1 for p, _u in crl_results if p)
        stats["crl_download_errors"] = len(url_groups) - stats["crl_files_downloaded"]
        stats["success_rate"] = (
            round(stats["crl_files_downloaded"] / len(url_groups), 6) if url_groups else 0.0
        )
        return stats

    # ------------------------------------------------------------------
    # CT phase
    # ------------------------------------------------------------------

    async def ct_sync_only(self, *, ignore_retry: bool = False) -> Dict:
        """Run the optional operator CT source over source-eligible records."""
        source = "operator_ct"
        stats = {
            "status": "ok",
            "source": source,
            "submitted": 0,
            "updated": 0,
            "requests_total": 0,
            "requests_failed": 0,
            "outcomes": {},
        }
        provider = getattr(self.ct_client, "provider", None)
        if provider is not None and getattr(provider, "ca_store", None) is None:
            ca_store = self._load_ca_store()
            if ca_store is not None:
                provider.ca_store = ca_store

        pending_records = self.data_manager.get_pending_lookup_records(
            source, require_aki=True, ignore_retry=ignore_retry
        )
        manager_batch_size = 5000
        stats["selected"] = len(pending_records)

        for offset in range(0, len(pending_records), manager_batch_size):
            current_batch = pending_records[offset : offset + manager_batch_size]
            logger.info(
                "CT batch: %d records (Total pending: %d)...",
                len(current_batch),
                len(pending_records),
            )
            outcome = await self.ct_client.query_records_async(
                current_batch, concurrency=config.CT_CONCURRENCY
            )
            counts = self.data_manager.record_lookup_results(source, outcome.records)
            stats["submitted"] += len(outcome.records)
            stats["updated"] += counts.get(LookupOutcome.FOUND.value, 0)
            stats["requests_total"] += outcome.requests_total
            stats["requests_failed"] += outcome.requests_failed
            for name, count in counts.items():
                stats["outcomes"][name] = stats["outcomes"].get(name, 0) + count
            missing_der = counts.get(LookupOutcome.MISSING_DER.value, 0)
            if missing_der:
                logger.warning("CT response omitted DER for %d requested records", missing_der)
            if outcome.circuit_open:
                stats["circuit_open"] = True
                stats["circuit_reason"] = outcome.circuit_reason
                break

        if stats["requests_failed"] or stats.get("circuit_open"):
            stats["status"] = "degraded"
        stats["deferred"] = stats["selected"] - stats["submitted"]
        return stats

    # ------------------------------------------------------------------
    # Combined run
    # ------------------------------------------------------------------

    def _export_all(self):
        iter_evidence = getattr(self.data_manager, "iter_crl_evidence", None)
        evidence_rows = iter_evidence() if callable(iter_evidence) else ()
        version = self.exporter.export_all(
            self.data_manager.iter_all_compromised_keys(),
            crl_evidence=evidence_rows,
        )
        return version, self.data_manager.get_db_stats()

    def _verify_exports(self) -> bool:
        try:
            with open(self.exporter.metadata_path, encoding="utf-8") as stream:
                metadata = json.load(stream)
            for item in metadata["files"].values():
                path = os.path.join(self.exporter.csv_dir, item["filename"])
                if self.exporter._calculate_sha256(path) != item["sha256"]:
                    return False
            return True
        except (OSError, KeyError, TypeError, json.JSONDecodeError):
            return False

    def _release_gate(
        self, report: Dict, baseline: Dict, db_stats: Dict, previous_crl: Optional[Dict]
    ) -> Dict:
        blockers = []
        warnings = []
        crl = report["stages"]["crl"]
        if crl.get("crl_parse_errors", 0):
            blockers.append("crl_parse_failed")
        if (
            crl.get("ccadb_records_total", 0) <= 0
            or crl.get("ccadb_eligible_intermediates", 0) <= 0
        ):
            blockers.append("ccadb_scope_empty")
        targets = crl.get("crl_download_targets", crl.get("crl_urls_found", 0))
        success_rate = crl.get("crl_files_downloaded", 0) / targets if targets else 0.0
        crl["success_rate"] = round(success_rate, 6)
        if success_rate < 0.95:
            blockers.append("crl_success_rate_below_95_percent")
        if (
            previous_crl
            and previous_crl.get("success_rate") is not None
            and success_rate < float(previous_crl["success_rate"]) - 0.02
        ):
            blockers.append("crl_success_rate_drop_over_2_points")
        if self.data_manager.integrity_check() != "ok":
            blockers.append("sqlite_integrity_check_failed")
        if db_stats["total_revoked"] < baseline["total_revoked"]:
            blockers.append("active_record_count_decreased")
        if db_stats["total_with_public_key"] < baseline["total_with_public_key"]:
            blockers.append("public_key_count_decreased")
        if not self._verify_exports():
            blockers.append("export_hash_mismatch")
        for source in ("ct", "crtsh"):
            if report["stages"].get(source, {}).get("status") in {"failed", "degraded"}:
                warnings.append(f"optional_source_{source}_degraded")
        if crl.get("crl_signature_rejected", 0):
            warnings.append("crl_signature_rejections_observed")
        status = "blocked" if blockers else ("degraded" if warnings else "ready")
        return {"status": status, "blockers": blockers, "warnings": warnings}

    async def run_once(
        self,
        crtsh_mode: str = "",
        crtsh_limit: int = 5000,
        include_crtsh: bool = True,
    ) -> Dict:
        logger.info("Starting a new update cycle...")
        run_id = str(uuid4())
        baseline = self.data_manager.get_db_stats()
        previous_crl = self.data_manager.get_previous_source_stats("crl", run_id)
        report: Dict = {
            "run_id": run_id,
            "started_at": utcnow_iso_z(),
            "database_before": baseline,
            "stages": {},
        }
        self.data_manager.start_sync_run(run_id)
        stage_started = time.monotonic()

        # 1) CCADB + CRL
        try:
            crl_stats = await self.crl_sync_only()
        except Exception as error:
            report["stages"]["crl"] = {"status": "failed", "error": str(error)}
            if isinstance(error, SyncError):
                report["stages"]["crl"].update(error.diagnostic)
            report["release"] = {
                "status": "blocked",
                "blockers": ["required_crl_stage_failed"],
                "warnings": [],
            }
            report["finished_at"] = utcnow_iso_z()
            self.data_manager.record_source_run(run_id, "crl", "failed", report["stages"]["crl"])
            self.data_manager.finish_sync_run(run_id, "blocked", report)
            raise SyncError(str(error), report=report) from error
        report["stages"]["crl"] = {"status": "ok", **crl_stats}
        report["stages"]["crl"]["duration_seconds"] = round(time.monotonic() - stage_started, 3)
        self.data_manager.record_source_run(run_id, "crl", "ok", report["stages"]["crl"])

        # 2) Optional CT supplementation
        stage_started = time.monotonic()
        if self.ct_enabled:
            try:
                ct_stats = await self.ct_sync_only()
                report["stages"]["ct"] = {"status": "ok", **ct_stats}
            except Exception as error:
                logger.exception("Optional CT supplementation failed")
                report["stages"]["ct"] = {
                    "status": "failed",
                    "error_class": type(error).__name__,
                }
        else:
            report["stages"]["ct"] = {
                "status": "skipped",
                "reason": "not_configured",
            }
        report["stages"]["ct"]["duration_seconds"] = round(time.monotonic() - stage_started, 3)
        self.data_manager.record_source_run(
            run_id,
            "operator_ct",
            report["stages"]["ct"]["status"],
            report["stages"]["ct"],
            report["stages"]["ct"].get("circuit_reason", ""),
        )

        # 3) Public crt.sh supplementation
        stage_started = time.monotonic()
        if include_crtsh:
            from compromised_keys.crt_sh_crawler import CrtShSupplementer

            try:
                supplementer = CrtShSupplementer(
                    mode=crtsh_mode,
                    db_path=self.data_manager.db_path,
                    ca_store=self._load_ca_store(),
                )
                report["stages"]["crtsh"] = await supplementer.run(
                    limit=crtsh_limit, export_results=False
                )
            except Exception as error:
                logger.exception("crt.sh supplementation failed")
                report["stages"]["crtsh"] = {
                    "status": "failed",
                    "mode": crtsh_mode or config.CRTSH_MODE,
                    "error_class": type(error).__name__,
                }
        else:
            report["stages"]["crtsh"] = {
                "status": "skipped",
                "reason": "disabled",
            }
        report["stages"]["crtsh"]["duration_seconds"] = round(time.monotonic() - stage_started, 3)
        self.data_manager.record_source_run(
            run_id,
            f"crtsh_{crtsh_mode or config.CRTSH_MODE}",
            report["stages"]["crtsh"]["status"],
            report["stages"]["crtsh"],
            report["stages"]["crtsh"].get("circuit_reason", ""),
        )

        # 3b) Offline SPKI metadata backfill & resolved lookup_state pruning
        backfill_fn = getattr(self.data_manager, "backfill_spki_metadata", None)
        if callable(backfill_fn):
            spki_stats = backfill_fn()
            if spki_stats.get("updated"):
                logger.info("Backfilled spki_sha256/ec_curve for %d records", spki_stats["updated"])
        prune_fn = getattr(self.data_manager, "prune_resolved_lookup_state", None)
        if callable(prune_fn):
            pruned = prune_fn()
            if pruned:
                logger.info("Pruned %d resolved lookup_state rows", pruned)

        # 4) Export and evaluate release gates after all database writes.
        stage_started = time.monotonic()
        try:
            version, db_stats = self._export_all()
        except Exception as error:
            report["stages"]["export"] = {"status": "failed", "error": str(error)}
            report["release"] = {"status": "blocked", "blockers": ["export_failed"], "warnings": []}
            report["finished_at"] = utcnow_iso_z()
            self.data_manager.finish_sync_run(run_id, "blocked", report)
            raise SyncError("Export failed", report=report) from error
        report["stages"]["export"] = {
            "status": "ok",
            "version": version,
            "total_keys": db_stats["total_with_public_key"],
            "duration_seconds": round(time.monotonic() - stage_started, 3),
        }
        report["database"] = db_stats
        report["release"] = self._release_gate(report, baseline, db_stats, previous_crl)
        report["finished_at"] = utcnow_iso_z()
        self.data_manager.finish_sync_run(run_id, report["release"]["status"], report)
        logger.info("=" * 50)
        logger.info(f"Cycle Summary (Version: {version}):")
        logger.info(
            f"  DL Success: {crl_stats.get('crl_files_downloaded', 0)}, "
            f"Revocations observed: {crl_stats.get('total_revoked_found', 0)}, "
            f"New: {crl_stats.get('revoked_inserted', 0)}, "
            f"Evidence backfilled: {crl_stats.get('evidence_backfilled', 0)}"
        )
        ct_report = report["stages"]["ct"]
        if ct_report["status"] == "ok":
            logger.info(
                f"  CT Requests: {ct_report.get('requests_total', 0)}, "
                f"New Keys: {ct_report.get('updated', 0)}"
            )
        else:
            logger.info(f"  CT Status: {ct_report['status']}")
        logger.info(
            f"  DB Total Records: {db_stats['total_revoked']}, "
            f"DB Total Keys: {db_stats['total_with_public_key']}, "
            f"CRL Verified: {db_stats.get('crl_verified', 0)}, "
            f"Exclusions: {db_stats['active_exclusions']}, "
            f"Cleaned: {db_stats['cleaned']}"
        )
        logger.info("=" * 50)
        return report

    async def run_forever(
        self,
        interval_hours: int = 0,
        crtsh_mode: str = "",
        crtsh_limit: int = 5000,
        include_crtsh: bool = True,
    ):
        interval_hours = interval_hours or config.SYNC_INTERVAL_HOURS
        while True:
            try:
                await self.run_once(
                    crtsh_mode=crtsh_mode,
                    crtsh_limit=crtsh_limit,
                    include_crtsh=include_crtsh,
                )
            except Exception as e:
                logger.error(f"Error in run_forever: {e}")
            logger.info(f"Sleeping for {interval_hours} hours...")
            await asyncio.sleep(interval_hours * 3600)
