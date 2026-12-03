"""Pack verified CRL evidence into per-file-accessible ZIP bundles and archive to Internet Archive."""

import base64
import hashlib
import json
import logging
import os
import re
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import requests

from compromised_keys import config
from compromised_keys.atomic_io import atomic_write, utcnow_iso_z
from compromised_keys.data_manager import DataManager

logger = logging.getLogger(__name__)

_BUNDLE_DATE_RE = re.compile(r"evidence-(\d{4}-\d{2})-\d{2}-part\d+\.zip$")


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
        return []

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
        return []

    # Find next available part index for this date_label to keep bundles immutable.
    part_num = 1
    while (bundles_dir / f"evidence-{label}-part{part_num:02d}.zip").exists():
        part_num += 1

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

    created_manifests: List[Dict] = []
    for chunk in chunks:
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

    return created_manifests


def _ia_item_id(bundle_name: str, item_prefix: str) -> str:
    match = _BUNDLE_DATE_RE.search(bundle_name)
    ym = match.group(1) if match else datetime.now(timezone.utc).strftime("%Y-%m")
    return f"{item_prefix}-{ym}"


def _upload_file_to_ia(
    session: requests.Session,
    item_id: str,
    file_path: Path,
    *,
    access_key: str,
    secret_key: str,
    max_attempts: int = 5,
    base_delay: int = 15,
) -> str:
    """Upload one file to Internet Archive S3 API with derive disabled and MD5 check."""
    _sha256, content_md5 = _sha256_and_md5(file_path)
    url = f"https://s3.us.archive.org/{item_id}/{file_path.name}"
    headers = {
        "Authorization": f"LOW {access_key}:{secret_key}",
        "Content-MD5": content_md5,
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
    for attempt in range(max_attempts):
        try:
            with file_path.open("rb") as payload:
                resp = session.put(url, data=payload, headers=headers, timeout=1800)
            if resp.status_code in (200, 201):
                return f"https://archive.org/download/{item_id}/{file_path.name}"
            if resp.status_code in (429, 500, 502, 503, 504):
                last_error = RuntimeError(
                    f"IA temporary HTTP {resp.status_code}: {resp.text[:200]}"
                )
            else:
                raise RuntimeError(f"IA upload rejected HTTP {resp.status_code}: {resp.text[:200]}")
        except requests.RequestException as exc:
            last_error = exc
        if attempt + 1 < max_attempts:
            delay = min(base_delay * (2**attempt), 300)
            logger.warning(
                "IA upload of %s attempt %d/%d failed (%s); retrying in %ds",
                file_path.name,
                attempt + 1,
                max_attempts,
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
) -> Dict:
    """Sequentially upload packed evidence ZIP bundles & manifests to Internet Archive.

    Designed to run asynchronously outside the critical daily release gate.
    """
    base_dir = Path(evidence_dir or config.EVIDENCE_DIR)
    bundles_dir = base_dir / "bundles"
    prefix = item_prefix or config.IA_ITEM_PREFIX
    key = access_key or os.environ.get("IA_ACCESS_KEY", "")
    secret = secret_key or os.environ.get("IA_SECRET_KEY", "")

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
        for bundle_name in pending_bundles:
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
    return summary
