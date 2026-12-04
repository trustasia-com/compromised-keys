"""Stdlib-only 7-day retention pruning for runner release bundles and reports.

This module intentionally uses only the Python standard library so CI workflows can
reclaim expired disk space before installing package dependencies or checking the
15 GiB disk-space gate.

Safety invariant: this module ONLY prunes expired `data-v*` release bundles and
stale `.staging-*` directories under ``compromised-keys-releases/``, and expired
``<run>-<attempt>`` directories under ``compromised-keys-reports/``. It NEVER
modifies or deletes CRL evidence (``compromised-keys-evidence/``), the
operational SQLite database (``compromised-keys-state/``), or CRL HTTP caches
(``compromised-keys-crl-cache/``).
"""

import argparse
import os
import re
import shutil
from collections.abc import Collection
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional

DEFAULT_RETENTION_DAYS = 7
_TAG_TIMESTAMP_RE = re.compile(r"^data-v(\d{4})\.(\d{2})\.(\d{2})\.(\d{4})$")
_REPORT_DIR_RE = re.compile(r"^\d+-\d+$")


def parse_tag_timestamp(tag: str) -> Optional[datetime]:
    """Parse ``data-vYYYY.MM.DD.HHMM`` into a UTC datetime, or None if invalid."""
    match = _TAG_TIMESTAMP_RE.fullmatch(tag)
    if not match:
        return None
    year, month, day, hhmm = match.groups()
    try:
        return datetime(
            int(year),
            int(month),
            int(day),
            int(hhmm[:2]),
            int(hhmm[2:]),
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None


def retention_days_from_env(default: int = DEFAULT_RETENTION_DAYS) -> int:
    """Read and validate ``RELEASE_RETENTION_DAYS`` from environment."""
    raw = os.environ.get("RELEASE_RETENTION_DAYS", str(default))
    try:
        days = int(raw)
    except ValueError as error:
        raise ValueError("RELEASE_RETENTION_DAYS must be a non-negative integer") from error
    if days < 0:
        raise ValueError("RELEASE_RETENTION_DAYS must be a non-negative integer")
    return days


def prune_retained_releases(
    root: Path,
    *,
    retain_days: int = DEFAULT_RETENTION_DAYS,
    keep_tags: Collection[str] = (),
    now: Optional[datetime] = None,
) -> List[str]:
    """Remove expired published/superseded release bundles and stale staging dirs."""
    if retain_days < 0:
        raise ValueError("RELEASE_RETENTION_DAYS must be a non-negative integer")
    if retain_days == 0 or not root.is_dir():
        return []

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    cutoff = current - timedelta(days=retain_days)
    stale_staging_cutoff = (current - timedelta(days=1)).timestamp()

    tag_entries: List[tuple[Path, datetime]] = []
    staging_entries: List[Path] = []
    for entry in root.iterdir():
        if entry.is_symlink() or not entry.is_dir():
            continue
        if entry.name.startswith(".staging-"):
            staging_entries.append(entry)
            continue
        tag_dt = parse_tag_timestamp(entry.name)
        if tag_dt is not None:
            tag_entries.append((entry, tag_dt))

    published_tags = [entry.name for entry, _ in tag_entries if (entry / "published").is_file()]
    latest_published_tag = max(published_tags) if published_tags else None
    keep = set(keep_tags)

    removed: List[str] = []
    for entry, tag_dt in tag_entries:
        if entry.name in keep or entry.name == latest_published_tag or tag_dt >= cutoff:
            continue
        is_published = (entry / "published").is_file()
        is_superseded = latest_published_tag is not None and entry.name < latest_published_tag
        if is_published or is_superseded:
            shutil.rmtree(entry)
            removed.append(entry.name)

    for entry in staging_entries:
        if entry.stat().st_mtime < stale_staging_cutoff:
            shutil.rmtree(entry)
            removed.append(entry.name)

    return sorted(removed)


def prune_old_reports(
    reports_root: Path,
    *,
    retain_days: int = DEFAULT_RETENTION_DAYS,
    keep_names: Collection[str] = (),
    now: Optional[datetime] = None,
) -> List[str]:
    """Remove runner report directories older than ``retain_days``."""
    if retain_days < 0:
        raise ValueError("RELEASE_RETENTION_DAYS must be a non-negative integer")
    if retain_days == 0 or not reports_root.is_dir():
        return []

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    cutoff_ts = (current - timedelta(days=retain_days)).timestamp()
    keep = set(keep_names)

    removed: List[str] = []
    for entry in reports_root.iterdir():
        if entry.is_symlink() or not entry.is_dir():
            continue
        if not _REPORT_DIR_RE.fullmatch(entry.name) or entry.name in keep:
            continue
        latest_mtime = entry.stat().st_mtime
        for child in entry.iterdir():
            if child.is_symlink():
                continue
            latest_mtime = max(latest_mtime, child.stat().st_mtime)
        if latest_mtime < cutoff_ts:
            shutil.rmtree(entry)
            removed.append(entry.name)

    return sorted(removed)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--reports-root", type=Path, default=None)
    parser.add_argument("--retain-days", type=int, default=None)
    parser.add_argument("--keep-tag", action="append", default=[])
    parser.add_argument("--keep-report", action="append", default=[])
    args = parser.parse_args()

    try:
        retain_days = retention_days_from_env() if args.retain_days is None else args.retain_days
        removed_releases = prune_retained_releases(
            args.root,
            retain_days=retain_days,
            keep_tags={tag for tag in args.keep_tag if tag},
        )
        print(
            f"Pruned {len(removed_releases)} retained release(s) "
            f"(retain_days={retain_days}): {', '.join(removed_releases) if removed_releases else 'none'}",
            flush=True,
        )
        if args.reports_root is not None:
            removed_reports = prune_old_reports(
                args.reports_root,
                retain_days=retain_days,
                keep_names={name for name in args.keep_report if name},
            )
            print(
                f"Pruned {len(removed_reports)} report dir(s) "
                f"(retain_days={retain_days}): {', '.join(removed_reports) if removed_reports else 'none'}",
                flush=True,
            )
    except ValueError as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
