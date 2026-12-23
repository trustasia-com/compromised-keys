"""Pack verified CRL evidence into per-file-accessible ZIP bundles and archive to Internet Archive."""

import base64
import hashlib
import json
import logging
import os
import re
import shutil
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlsplit

import requests

from compromised_keys import config
from compromised_keys.atomic_io import atomic_write, utcnow_iso_z
from compromised_keys.data_manager import DataManager

logger = logging.getLogger(__name__)

_BUNDLE_DATE_RE = re.compile(r"evidence-(\d{4}-\d{2})-\d{2}-part\d+\.zip$")
_BUNDLE_NAME_RE = re.compile(r"^evidence-\d{4}-\d{2}-\d{2}-part\d+\.zip$")
_IA_ITEM_PATH_RE = re.compile(
    r"^/download/[A-Za-z0-9._-]+/(evidence-\d{4}-\d{2}-\d{2}-part\d+\.zip)$"
)
IA_USER_AGENT = (
    "trustasia-compromised-keys/1.0 (+https://github.com/trustasia-com/compromised-keys)"
)


def _sha256_and_md5(path: Path) -> tuple[str, str]:
    sha = hashlib.sha256()
    md5 = hashlib.md5()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(chunk)
            md5.update(chunk)
    return sha.hexdigest(), base64.b64encode(md5.digest()).decode("ascii")


def pack_evidence_bundles(
    data_manager: DataManager,
    evidence_dir: str = "",
    *,
    date_label: str = "",
    max_bundle_bytes: int = 0,
    remove_staged: bool = False,
) -> List[Dict]:
    """Pack unpacked verified CRL files into volume-capped ZIP bundles with JSON manifests.

    ZIP with per-file DEFLATE is used intentionally so Internet Archive natively
    serves individual CRLs via direct URL and HTTP Range requests without
    requiring researchers to download a multi-gigabyte solid tarball.
    """
    base_dir = Path(evidence_dir or config.EVIDENCE_DIR)
    staging_dir = base_dir / "staging"
    bundles_dir = base_dir / "bundles"
    bundles_dir.mkdir(parents=True, exist_ok=True)
    max_bytes = max_bundle_bytes or config.EVIDENCE_ARCHIVE_MAX_BYTES
    label = date_label or datetime.now(timezone.utc).strftime("%Y-%m-%d")

    pruned = data_manager.prune_unreferenced_unpacked_crl_evidence()
    if pruned:
        for digest in pruned:
            (staging_dir / digest.lower()[:2] / f"{digest.lower()}.crl").unlink(missing_ok=True)
        logger.info("Pruned %d superseded intermediate CRLs before packing", len(pruned))

    rows = data_manager.get_unpacked_crl_evidence()
    if not rows:
        logger.info("No unpacked CRL evidence records pending.")
        return repack_oversized_pending_bundles(
            data_manager, str(base_dir), max_bundle_bytes=max_bytes
        )

    # Filter to rows whose staged CRL file exists and matches its SHA-256.
    valid_items: List[tuple[Dict, Path]] = []
    for row in rows:
        digest = row["crl_sha256"].lower()
        staged_path = staging_dir / digest[:2] / f"{digest}.crl"
        if not staged_path.is_file():
            logger.warning("Staged CRL missing for evidence %s; skipping", digest)
            continue
        actual_sha, _ = _sha256_and_md5(staged_path)
        if actual_sha != digest:
            logger.error(
                "Staged CRL checksum mismatch for %s (actual=%s); skipping",
                digest,
                actual_sha,
            )
            continue
        valid_items.append((row, staged_path))

    if not valid_items:
        return repack_oversized_pending_bundles(
            data_manager, str(base_dir), max_bundle_bytes=max_bytes
        )

    # Partition into volume-capped chunks based on uncompressed size estimate.
    chunks: List[List[tuple[Dict, Path]]] = []
    current_chunk: List[tuple[Dict, Path]] = []
    current_bytes = 0
    for row, staged_path in valid_items:
        file_size = staged_path.stat().st_size
        if current_chunk and current_bytes + file_size > max_bytes:
            chunks.append(current_chunk)
            current_chunk = []
            current_bytes = 0
        current_chunk.append((row, staged_path))
        current_bytes += file_size
    if current_chunk:
        chunks.append(current_chunk)

    part_num = 1
    created_manifests: List[Dict] = []
    for chunk in chunks:
        # Check for an unused part index before every chunk so numbering gaps
        # left by repacked bundles never cause overwrites.
        while (bundles_dir / f"evidence-{label}-part{part_num:02d}.zip").exists():
            part_num += 1
        bundle_name = f"evidence-{label}-part{part_num:02d}.zip"
        manifest_name = f"evidence-{label}-part{part_num:02d}.manifest.json"
        bundle_path = bundles_dir / bundle_name
        manifest_path = bundles_dir / manifest_name
        temp_zip = bundles_dir / f".{bundle_name}.tmp"

        entries = []
        packed_digests = []
        try:
            with zipfile.ZipFile(
                temp_zip, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
            ) as zf:
                for row, staged_path in chunk:
                    digest = row["crl_sha256"].lower()
                    member_path = f"{digest[:2]}/{digest}.crl"
                    zf.write(staged_path, arcname=member_path)
                    packed_digests.append(digest)
                    entries.append(
                        {
                            "crl_sha256": digest,
                            "member_path": member_path,
                            "url": row["url"],
                            "issuer": row["issuer"],
                            "aki": row["aki"],
                            "this_update": row["this_update"],
                            "next_update": row["next_update"],
                            "crl_number": row["crl_number"],
                            "ca_cert_sha256": row["ca_cert_sha256"],
                            "verification_status": row["verification_status"],
                            "chain_trusted": row["chain_trusted"],
                            "fetched_at": row["fetched_at"],
                            "size_bytes": row["size_bytes"],
                            "key_compromise_count": row["key_compromise_count"],
                            "new_records_count": row["new_records_count"],
                            "backfilled_records_count": row["backfilled_records_count"],
                        }
                    )
            with zipfile.ZipFile(temp_zip, mode="r") as check_zf:
                bad_member = check_zf.testzip()
                if bad_member is not None:
                    raise RuntimeError(
                        f"ZIP integrity check failed for {bundle_name}: {bad_member}"
                    )
            os.replace(temp_zip, bundle_path)
        finally:
            if temp_zip.exists():
                temp_zip.unlink()

        bundle_sha256, _ = _sha256_and_md5(bundle_path)
        manifest = {
            "schema_version": "1.0",
            "generated_at": utcnow_iso_z(),
            "bundle": bundle_name,
            "bundle_sha256": bundle_sha256,
            "bundle_size_bytes": bundle_path.stat().st_size,
            "crl_count": len(entries),
            "entries": entries,
        }
        with atomic_write(manifest_path, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")

        data_manager.mark_evidence_packed(packed_digests, bundle_name)
        if remove_staged:
            for _row, staged_path in chunk:
                staged_path.unlink(missing_ok=True)
        logger.info(
            "Packed %d verified CRLs into %s (%d bytes)",
            len(entries),
            bundle_path,
            manifest["bundle_size_bytes"],
        )
        created_manifests.append(manifest)
        part_num += 1

    repacked = repack_oversized_pending_bundles(
        data_manager, str(base_dir), max_bundle_bytes=max_bytes
    )
    created_manifests.extend(repacked)
    return created_manifests


def repack_oversized_pending_bundles(
    data_manager: DataManager,
    evidence_dir: str = "",
    *,
    max_bundle_bytes: int = 0,
) -> List[Dict]:
    """Losslessly split unarchived oversized multi-CRL bundles into smaller volumes."""
    base_dir = Path(evidence_dir or config.EVIDENCE_DIR)
    bundles_dir = base_dir / "bundles"
    if not bundles_dir.is_dir():
        return []
    max_bytes = max_bundle_bytes or config.EVIDENCE_ARCHIVE_MAX_BYTES

    with data_manager._connect() as conn:
        candidates = [
            row[0]
            for row in conn.execute(
                """
                SELECT archive_bundle
                FROM crl_evidence
                WHERE archive_bundle IS NOT NULL
                GROUP BY archive_bundle
                HAVING SUM(CASE WHEN archive_uri IS NOT NULL THEN 1 ELSE 0 END) = 0
                ORDER BY archive_bundle ASC
                """
            ).fetchall()
        ]

    created_manifests: List[Dict] = []
    for bundle_name in candidates:
        if not _BUNDLE_NAME_RE.fullmatch(bundle_name):
            continue
        bundle_path = bundles_dir / bundle_name
        manifest_name = bundle_name.replace(".zip", ".manifest.json")
        manifest_path = bundles_dir / manifest_name
        if not bundle_path.is_file() or not manifest_path.is_file():
            continue

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        entries = manifest.get("entries", [])
        if len(entries) <= 1:
            continue
        total_uncompressed = sum(int(entry.get("size_bytes") or 0) for entry in entries)
        if total_uncompressed <= max_bytes:
            continue

        chunks: List[List[Dict]] = []
        current_chunk: List[Dict] = []
        current_bytes = 0
        for entry in entries:
            entry_size = int(entry.get("size_bytes") or 0)
            if current_chunk and current_bytes + entry_size > max_bytes:
                chunks.append(current_chunk)
                current_chunk = []
                current_bytes = 0
            current_chunk.append(entry)
            current_bytes += entry_size
        if current_chunk:
            chunks.append(current_chunk)
        if len(chunks) <= 1:
            continue

        date_match = re.match(r"^evidence-(\d{4}-\d{2}-\d{2})-part\d+\.zip$", bundle_name)
        if not date_match:
            continue
        label = date_match.group(1)

        part_num = 1
        new_files_to_cleanup: List[Path] = []
        new_manifests: List[Dict] = []
        db_updates: List[tuple[str, str]] = []
        try:
            with zipfile.ZipFile(bundle_path, mode="r") as src_zf:
                for chunk in chunks:
                    while (bundles_dir / f"evidence-{label}-part{part_num:02d}.zip").exists():
                        part_num += 1
                    new_bundle_name = f"evidence-{label}-part{part_num:02d}.zip"
                    new_manifest_name = f"evidence-{label}-part{part_num:02d}.manifest.json"
                    new_bundle_path = bundles_dir / new_bundle_name
                    new_manifest_path = bundles_dir / new_manifest_name
                    temp_zip = bundles_dir / f".{new_bundle_name}.tmp"
                    try:
                        with zipfile.ZipFile(
                            temp_zip,
                            mode="w",
                            compression=zipfile.ZIP_DEFLATED,
                            compresslevel=6,
                        ) as dst_zf:
                            for entry in chunk:
                                digest = entry["crl_sha256"].lower()
                                member_path = entry["member_path"]
                                member_bytes = src_zf.read(member_path)
                                actual_sha = hashlib.sha256(member_bytes).hexdigest()
                                if actual_sha != digest:
                                    raise ValueError(
                                        f"CRL member checksum mismatch while repacking {bundle_name}: "
                                        f"{member_path} actual={actual_sha} expected={digest}"
                                    )
                                dst_zf.writestr(member_path, member_bytes)
                                db_updates.append((new_bundle_name, digest))
                        with zipfile.ZipFile(temp_zip, mode="r") as check_zf:
                            bad_member = check_zf.testzip()
                            if bad_member is not None:
                                raise RuntimeError(
                                    f"ZIP integrity check failed for {new_bundle_name}: {bad_member}"
                                )
                        os.replace(temp_zip, new_bundle_path)
                        new_files_to_cleanup.append(new_bundle_path)
                    finally:
                        if temp_zip.exists():
                            temp_zip.unlink()

                    new_sha256, _ = _sha256_and_md5(new_bundle_path)
                    new_manifest = {
                        "schema_version": "1.0",
                        "generated_at": utcnow_iso_z(),
                        "bundle": new_bundle_name,
                        "bundle_sha256": new_sha256,
                        "bundle_size_bytes": new_bundle_path.stat().st_size,
                        "crl_count": len(chunk),
                        "entries": chunk,
                    }
                    with atomic_write(new_manifest_path, "w", encoding="utf-8") as handle:
                        json.dump(
                            new_manifest, handle, indent=2, sort_keys=True, ensure_ascii=False
                        )
                        handle.write("\n")
                    new_files_to_cleanup.append(new_manifest_path)
                    new_manifests.append(new_manifest)
                    part_num += 1

            with data_manager._connect() as conn:
                conn.executemany(
                    "UPDATE crl_evidence SET archive_bundle = ? "
                    "WHERE crl_sha256 = ? AND archive_uri IS NULL",
                    db_updates,
                )
                conn.commit()
        except Exception:
            for created in new_files_to_cleanup:
                created.unlink(missing_ok=True)
            raise

        bundle_path.unlink(missing_ok=True)
        manifest_path.unlink(missing_ok=True)
        logger.info(
            "Repacked oversized pending bundle %s (%d CRLs, %d bytes uncompressed) into %d smaller parts",
            bundle_name,
            len(entries),
            total_uncompressed,
            len(new_manifests),
        )
        created_manifests.extend(new_manifests)

    return created_manifests


def _ia_item_id(bundle_name: str, item_prefix: str) -> str:
    match = _BUNDLE_DATE_RE.search(bundle_name)
    ym = match.group(1) if match else datetime.now(timezone.utc).strftime("%Y-%m")
    return f"{item_prefix}-{ym}"


def _sanitize_error_message(message: str, access_key: str, secret_key: str) -> str:
    sanitized = message
    if access_key:
        sanitized = sanitized.replace(access_key, "***")
    if secret_key:
        sanitized = sanitized.replace(secret_key, "***")
    return sanitized


def _ia_file_already_uploaded(
    session: requests.Session,
    item_id: str,
    filename: str,
    expected_md5_hex: str,
) -> bool:
    """Return True if IA metadata already lists filename with the exact MD5 digest."""
    if not hasattr(session, "get"):
        return False
    url = f"https://archive.org/metadata/{item_id}/files"
    try:
        resp = session.get(url, headers={"User-Agent": IA_USER_AGENT}, timeout=(15, 60))
        if resp.status_code != 200:
            return False
        payload = resp.json()
        entries = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(entries, list):
            return False
        target_md5 = expected_md5_hex.lower()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if entry.get("name") == filename and (entry.get("md5") or "").lower() == target_md5:
                return True
        return False
    except (requests.RequestException, ValueError, TypeError):
        return False


def _wait_for_ia_capacity(
    session: requests.Session,
    item_id: str,
    access_key: str,
    *,
    max_wait_seconds: int,
    base_delay: int,
    max_delay: int,
) -> None:
    """Poll IA S3 check_limit=1 until the queue reports capacity or deadline expires."""
    if not hasattr(session, "get") or max_wait_seconds <= 0:
        return
    deadline = time.monotonic() + max_wait_seconds
    attempt = 0
    while True:
        try:
            resp = session.get(
                "https://s3.us.archive.org/",
                params={"check_limit": "1", "accesskey": access_key, "bucket": item_id},
                headers={"User-Agent": IA_USER_AGENT},
                timeout=(15, 30),
            )
            payload = resp.json()
        except (requests.RequestException, ValueError, TypeError) as exc:
            logger.warning(
                "IA check_limit probe for %s skipped (%s); proceeding with upload attempt",
                item_id,
                type(exc).__name__,
            )
            return

        if not isinstance(payload, dict) or not payload.get("over_limit"):
            return

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(
                f"IA S3 queue remained over_limit for {item_id} after {max_wait_seconds}s"
            )
        detail = payload.get("detail") if isinstance(payload.get("detail"), dict) else {}
        delay = min(max(base_delay, 1) * (2**attempt), max_delay) if base_delay > 0 else 0
        sleep_seconds = min(delay, remaining)
        queued = detail.get("total_tasks_queued")
        if queued is None:
            queued = detail.get("tasks_queued")
        limit = detail.get("total_global_limit")
        if limit is None:
            limit = detail.get("tasks_limit")
        logger.warning(
            "IA S3 queue over_limit for %s (tasks_queued=%s, tasks_limit=%s); waiting %.0fs",
            item_id,
            queued,
            limit,
            sleep_seconds,
        )
        time.sleep(sleep_seconds)
        attempt += 1


def _retry_delay(
    attempt: int,
    base_delay: int,
    max_delay: int,
    response: Optional[requests.Response] = None,
) -> int:
    delay = min(base_delay * (2**attempt), max_delay)
    if response is not None:
        headers = getattr(response, "headers", None)
        raw_retry_after = headers.get("Retry-After") if headers else None
        if raw_retry_after is not None:
            try:
                parsed = int(float(raw_retry_after))
                delay = min(max(delay, parsed), max_delay)
            except (TypeError, ValueError):
                pass
        if response.status_code in (429, 503) and base_delay > 0 and max_delay >= 60:
            delay = min(max(delay, 60), max_delay)
    return delay


def _upload_file_to_ia(
    session: requests.Session,
    item_id: str,
    file_path: Path,
    *,
    access_key: str,
    secret_key: str,
    max_attempts: Optional[int] = None,
    base_delay: Optional[int] = None,
    max_delay: Optional[int] = None,
    capacity_wait_seconds: Optional[int] = None,
) -> str:
    """Upload one file to Internet Archive S3 API with derive disabled and MD5 check."""
    attempts = config.IA_UPLOAD_MAX_ATTEMPTS if max_attempts is None else max_attempts
    initial_delay = config.IA_UPLOAD_BASE_DELAY_SECONDS if base_delay is None else base_delay
    cap_delay = config.IA_UPLOAD_MAX_DELAY_SECONDS if max_delay is None else max_delay
    wait_budget = (
        config.IA_CAPACITY_WAIT_SECONDS if capacity_wait_seconds is None else capacity_wait_seconds
    )

    _sha256, content_md5 = _sha256_and_md5(file_path)
    md5_hex = base64.b64decode(content_md5).hex()
    file_size = file_path.stat().st_size
    download_url = f"https://archive.org/download/{item_id}/{file_path.name}"

    if _ia_file_already_uploaded(session, item_id, file_path.name, md5_hex):
        logger.info(
            "Skipping %s: already present on IA item %s with matching MD5", file_path.name, item_id
        )
        return download_url

    url = f"https://s3.us.archive.org/{item_id}/{file_path.name}"
    headers = {
        "User-Agent": IA_USER_AGENT,
        "Authorization": f"LOW {access_key}:{secret_key}",
        "Content-MD5": content_md5,
        "Connection": "close",
        "x-archive-size-hint": str(file_size),
        "x-archive-auto-make-bucket": "1",
        "x-archive-queue-derive": "0",
        "x-archive-meta-mediatype": "data",
        "x-archive-meta-creator": "TrustAsia Compromised Keys Project",
        "x-archive-meta-licenseurl": "https://cdla.dev/permissive-2-0/",
        "x-archive-meta-subject": "WebPKI;X.509;CRL;keyCompromise;PKI;Security",
        "x-archive-meta-description": (
            "Cryptographically verified X.509 CRL revocation evidence collected by "
            "https://github.com/trustasia-com/compromised-keys"
        ),
    }

    last_error: Optional[Exception] = None
    bad_content_failures = 0
    for attempt in range(attempts):
        _wait_for_ia_capacity(
            session,
            item_id,
            access_key,
            max_wait_seconds=wait_budget,
            base_delay=initial_delay,
            max_delay=cap_delay,
        )
        retry_response: Optional[requests.Response] = None
        try:
            with file_path.open("rb") as payload:
                resp = session.put(url, data=payload, headers=headers, timeout=(30, 1800))
            if resp.status_code in (200, 201):
                return download_url
            sanitized_body = _sanitize_error_message(resp.text[:600], access_key, secret_key)
            if resp.status_code in (429, 500, 502, 503, 504):
                retry_response = resp
                last_error = RuntimeError(f"IA temporary HTTP {resp.status_code}: {sanitized_body}")
            elif resp.status_code == 400 and "error checking archive file" in resp.text.lower():
                bad_content_failures += 1
                last_error = RuntimeError(
                    f"IA BadContent HTTP 400 ({bad_content_failures}/3): {sanitized_body}"
                )
                if bad_content_failures >= 3:
                    raise last_error
                retry_response = resp
            else:
                raise RuntimeError(f"IA upload rejected HTTP {resp.status_code}: {sanitized_body}")
        except requests.RequestException as exc:
            if _ia_file_already_uploaded(session, item_id, file_path.name, md5_hex):
                logger.info(
                    "Confirmed %s on IA item %s with matching MD5 after %s",
                    file_path.name,
                    item_id,
                    type(exc).__name__,
                )
                return download_url
            last_error = RuntimeError(_sanitize_error_message(str(exc), access_key, secret_key))
        if attempt + 1 < attempts:
            delay = _retry_delay(attempt, initial_delay, cap_delay, response=retry_response)
            logger.warning(
                "IA upload of %s attempt %d/%d failed (%s); retrying in %ds",
                file_path.name,
                attempt + 1,
                attempts,
                last_error,
                delay,
            )
            time.sleep(delay)
    raise RuntimeError(f"IA upload failed for {file_path.name}: {last_error}")


def upload_evidence_to_internet_archive(
    data_manager: DataManager,
    evidence_dir: str = "",
    *,
    item_prefix: str = "",
    access_key: str = "",
    secret_key: str = "",
    dry_run: bool = False,
    inter_bundle_delay: Optional[int] = None,
) -> Dict:
    """Sequentially upload packed evidence ZIP bundles & manifests to Internet Archive.

    Designed to run asynchronously outside the critical daily release gate.
    """
    base_dir = Path(evidence_dir or config.EVIDENCE_DIR)
    bundles_dir = base_dir / "bundles"
    prefix = item_prefix or config.IA_ITEM_PREFIX
    key = access_key or os.environ.get("IA_ACCESS_KEY", "")
    secret = secret_key or os.environ.get("IA_SECRET_KEY", "")
    pause_between = (
        config.IA_INTER_BUNDLE_DELAY_SECONDS if inter_bundle_delay is None else inter_bundle_delay
    )

    if not dry_run and (not key or not secret):
        raise ValueError("IA_ACCESS_KEY and IA_SECRET_KEY are required unless --dry-run is set")

    if not bundles_dir.is_dir():
        return {"uploaded_bundles": 0, "updated_records": 0, "bundles": []}

    # Identify packed bundles that still have unarchived crl_evidence rows.
    with data_manager._connect() as conn:
        pending_bundles = [
            row[0]
            for row in conn.execute(
                """
                SELECT DISTINCT archive_bundle FROM crl_evidence
                WHERE archive_bundle IS NOT NULL AND archive_uri IS NULL
                ORDER BY archive_bundle ASC
                """
            ).fetchall()
        ]

    summary = {"uploaded_bundles": 0, "updated_records": 0, "bundles": [], "dry_run": dry_run}
    with requests.Session() as session:
        for index, bundle_name in enumerate(pending_bundles):
            bundle_path = bundles_dir / bundle_name
            manifest_name = bundle_name.replace(".zip", ".manifest.json")
            manifest_path = bundles_dir / manifest_name
            if not bundle_path.is_file() or not manifest_path.is_file():
                logger.warning(
                    "Skipping incomplete bundle %s (missing zip or manifest)", bundle_name
                )
                continue

            item_id = _ia_item_id(bundle_name, prefix)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            bundle_url = f"https://archive.org/download/{item_id}/{bundle_name}"
            if dry_run:
                summary["bundles"].append(
                    {
                        "bundle": bundle_name,
                        "item_id": item_id,
                        "url": bundle_url,
                        "crl_count": manifest.get("crl_count", 0),
                    }
                )
                continue

            bundle_url = _upload_file_to_ia(
                session, item_id, bundle_path, access_key=key, secret_key=secret
            )
            _upload_file_to_ia(session, item_id, manifest_path, access_key=key, secret_key=secret)
            uri_updates = [
                (entry["crl_sha256"], f"{bundle_url}/{entry['member_path']}")
                for entry in manifest.get("entries", [])
            ]
            updated = data_manager.mark_evidence_archived(uri_updates)
            summary["uploaded_bundles"] += 1
            summary["updated_records"] += updated
            summary["bundles"].append(
                {
                    "bundle": bundle_name,
                    "item_id": item_id,
                    "url": bundle_url,
                    "crl_count": len(uri_updates),
                }
            )
            logger.info("Archived %s to %s (%d CRLs)", bundle_name, item_id, len(uri_updates))
            if index + 1 < len(pending_bundles) and pause_between > 0:
                time.sleep(pause_between)
    return summary


def stage_pending_bundles_for_upload(
    data_manager: DataManager,
    evidence_dir: str = "",
    *,
    out_dir: str,
) -> Dict:
    """Stage unarchived local evidence bundles & manifests into out_dir for relay upload."""
    base_dir = Path(evidence_dir or config.EVIDENCE_DIR)
    bundles_dir = base_dir / "bundles"
    out_path = Path(out_dir)
    if out_path.resolve() == bundles_dir.resolve():
        raise ValueError(
            "Staging output directory must be distinct from the local bundles directory"
        )
    out_path.mkdir(parents=True, exist_ok=True)

    with data_manager._connect() as conn:
        pending_bundles = [
            row[0]
            for row in conn.execute(
                """
                SELECT DISTINCT archive_bundle FROM crl_evidence
                WHERE archive_bundle IS NOT NULL AND archive_uri IS NULL
                ORDER BY archive_bundle ASC
                """
            ).fetchall()
        ]

    staged: List[Dict] = []
    for bundle_name in pending_bundles:
        if not _BUNDLE_NAME_RE.fullmatch(bundle_name):
            logger.warning("Skipping bundle with unexpected name: %s", bundle_name)
            continue
        bundle_path = bundles_dir / bundle_name
        manifest_name = bundle_name.replace(".zip", ".manifest.json")
        manifest_path = bundles_dir / manifest_name
        if not bundle_path.is_file() or not manifest_path.is_file():
            logger.warning("Skipping incomplete bundle %s (missing zip or manifest)", bundle_name)
            continue
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        actual_sha256, _ = _sha256_and_md5(bundle_path)
        expected_sha256 = (manifest.get("bundle_sha256") or "").lower()
        if not expected_sha256 or actual_sha256 != expected_sha256:
            raise ValueError(
                f"Bundle checksum mismatch for {bundle_name}: "
                f"actual={actual_sha256} expected={expected_sha256}"
            )
        for src in (bundle_path, manifest_path):
            dst = out_path / src.name
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            try:
                os.link(src, dst)
            except OSError:
                shutil.copy2(src, dst)
        staged.append(
            {
                "bundle": bundle_name,
                "bundle_sha256": actual_sha256,
                "bundle_size_bytes": bundle_path.stat().st_size,
                "crl_count": manifest.get("crl_count", 0),
            }
        )

    payload = {"bundle_count": len(staged), "bundles": staged}
    with atomic_write(out_path / "pending_bundles.json", "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True, ensure_ascii=False)
        handle.write("\n")
    return payload


def upload_staged_bundles_to_internet_archive(
    bundles_dir: str,
    *,
    item_prefix: str = "",
    access_key: str = "",
    secret_key: str = "",
    dry_run: bool = False,
    result_path: str = "",
    inter_bundle_delay: Optional[int] = None,
) -> Dict:
    """Upload staged ZIP bundles & manifests to IA without requiring SQLite access."""
    bundles_path = Path(bundles_dir)
    prefix = item_prefix or config.IA_ITEM_PREFIX
    key = access_key or os.environ.get("IA_ACCESS_KEY", "")
    secret = secret_key or os.environ.get("IA_SECRET_KEY", "")
    pause_between = (
        config.IA_INTER_BUNDLE_DELAY_SECONDS if inter_bundle_delay is None else inter_bundle_delay
    )

    if not dry_run and (not key or not secret):
        raise ValueError("IA_ACCESS_KEY and IA_SECRET_KEY are required unless --dry-run is set")

    index_path = bundles_path / "pending_bundles.json"
    if index_path.is_file():
        index_data = json.loads(index_path.read_text(encoding="utf-8"))
        bundle_names = [entry["bundle"] for entry in index_data.get("bundles", [])]
    elif bundles_path.is_dir():
        bundle_names = sorted(
            p.name
            for p in bundles_path.iterdir()
            if p.is_file() and _BUNDLE_NAME_RE.fullmatch(p.name)
        )
    else:
        bundle_names = []

    summary: Dict = {
        "uploaded_bundles": 0,
        "bundles": [],
        "failed_bundles": [],
        "dry_run": dry_run,
    }

    def _flush_result() -> None:
        if not result_path:
            return
        with atomic_write(Path(result_path), "w", encoding="utf-8") as handle:
            json.dump(summary, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")

    with requests.Session() as session:
        for index, bundle_name in enumerate(bundle_names):
            if not _BUNDLE_NAME_RE.fullmatch(bundle_name):
                raise ValueError(f"Invalid bundle name: {bundle_name}")
            bundle_path = bundles_path / bundle_name
            manifest_name = bundle_name.replace(".zip", ".manifest.json")
            manifest_path = bundles_path / manifest_name
            if not bundle_path.is_file() or not manifest_path.is_file():
                raise ValueError(f"Incomplete staged bundle {bundle_name}")

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            actual_sha256, _ = _sha256_and_md5(bundle_path)
            expected_sha256 = (manifest.get("bundle_sha256") or "").lower()
            if not expected_sha256 or actual_sha256 != expected_sha256:
                raise ValueError(
                    f"Staged bundle checksum mismatch for {bundle_name}: "
                    f"actual={actual_sha256} expected={expected_sha256}"
                )

            item_id = _ia_item_id(bundle_name, prefix)
            bundle_url = f"https://archive.org/download/{item_id}/{bundle_name}"
            if dry_run:
                summary["bundles"].append(
                    {
                        "bundle": bundle_name,
                        "bundle_sha256": actual_sha256,
                        "item_id": item_id,
                        "url": bundle_url,
                        "crl_count": manifest.get("crl_count", 0),
                    }
                )
                continue

            try:
                bundle_url = _upload_file_to_ia(
                    session, item_id, bundle_path, access_key=key, secret_key=secret
                )
                _upload_file_to_ia(
                    session, item_id, manifest_path, access_key=key, secret_key=secret
                )
            except (RuntimeError, OSError, ValueError) as exc:
                sanitized = _sanitize_error_message(str(exc), key, secret)
                logger.error(
                    "Failed uploading %s: %s; continuing with remaining bundles",
                    bundle_name,
                    sanitized,
                )
                summary["failed_bundles"].append({"bundle": bundle_name, "error": sanitized})
                _flush_result()
                continue
            summary["uploaded_bundles"] += 1
            summary["bundles"].append(
                {
                    "bundle": bundle_name,
                    "bundle_sha256": actual_sha256,
                    "item_id": item_id,
                    "url": bundle_url,
                    "crl_count": len(manifest.get("entries", [])),
                }
            )
            _flush_result()
            logger.info(
                "Uploaded %s to %s (%d CRLs)",
                bundle_name,
                item_id,
                len(manifest.get("entries", [])),
            )
            if index + 1 < len(bundle_names) and pause_between > 0:
                time.sleep(pause_between)

    _flush_result()
    if summary["failed_bundles"]:
        details = "; ".join(
            f"{item['bundle']}: {item['error']}" for item in summary["failed_bundles"]
        )
        raise RuntimeError(
            f"{len(summary['failed_bundles'])} bundle(s) failed to upload: {details}"
        )
    return summary


def record_archived_bundles(
    data_manager: DataManager,
    result_path: str,
    evidence_dir: str = "",
) -> Dict:
    """Verify relay upload results against local trusted manifests and update SQLite URIs."""
    payload = json.loads(Path(result_path).read_text(encoding="utf-8"))
    if payload.get("dry_run"):
        return {"recorded_bundles": 0, "updated_records": 0, "bundles": [], "dry_run": True}

    base_dir = Path(evidence_dir or config.EVIDENCE_DIR)
    bundles_dir = base_dir / "bundles"
    recorded: List[Dict] = []
    total_updated = 0

    for entry in payload.get("bundles", []):
        bundle_name = entry.get("bundle", "")
        bundle_url = entry.get("url", "")
        reported_sha = (entry.get("bundle_sha256") or "").lower()
        if not _BUNDLE_NAME_RE.fullmatch(bundle_name):
            raise ValueError(f"Invalid archived bundle name: {bundle_name}")
        parsed_url = urlsplit(bundle_url)
        path_match = _IA_ITEM_PATH_RE.fullmatch(parsed_url.path)
        if (
            parsed_url.scheme != "https"
            or parsed_url.netloc != "archive.org"
            or parsed_url.query
            or parsed_url.fragment
            or ".." in parsed_url.path
            or any(ch.isspace() for ch in bundle_url)
            or path_match is None
            or path_match.group(1) != bundle_name
        ):
            raise ValueError(f"Invalid Internet Archive bundle URL for {bundle_name}: {bundle_url}")

        manifest_name = bundle_name.replace(".zip", ".manifest.json")
        manifest_path = bundles_dir / manifest_name
        if not manifest_path.is_file():
            raise ValueError(f"Local trusted manifest missing for {bundle_name}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        local_sha = (manifest.get("bundle_sha256") or "").lower()
        if not local_sha or local_sha != reported_sha:
            raise ValueError(
                f"Archived bundle checksum mismatch for {bundle_name}: "
                f"local={local_sha} reported={reported_sha}"
            )

        uri_updates = [
            (item["crl_sha256"], f"{bundle_url}/{item['member_path']}")
            for item in manifest.get("entries", [])
        ]
        updated = data_manager.mark_evidence_archived(uri_updates)
        total_updated += updated
        recorded.append(
            {
                "bundle": bundle_name,
                "url": bundle_url,
                "crl_count": len(uri_updates),
                "updated_records": updated,
            }
        )
        logger.info("Recorded archive URIs for %s (%d updated)", bundle_name, updated)

    return {
        "recorded_bundles": len(recorded),
        "updated_records": total_updated,
        "bundles": recorded,
        "dry_run": False,
    }
