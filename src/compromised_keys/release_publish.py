"""Persist verified release bundles and resume GitHub uploads file by file."""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Collection
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional

from compromised_keys.release_assets import (
    CHECKSUMS_FILENAME,
    DATABASE_FILENAME,
    MANIFEST_FILENAME,
    ReleaseAssetError,
    _read_checksums,
    sha256_file,
)

ASSETS = {
    DATABASE_FILENAME,
    MANIFEST_FILENAME,
    "compromised_keys.csv.gz",
    "crl_evidence.csv.gz",
    "compromised_keys.bf",
    "compromised_spki_sha256.bin.zst",
}

LEGACY_ASSETS_V4_0 = {
    DATABASE_FILENAME,
    MANIFEST_FILENAME,
    "compromised_keys.csv.gz",
    "compromised_keys.bf",
    "compromised_key_hashes.bin.zst",
    "compromised_spki_sha256.bin.zst",
    "metadata.json",
    "misses_report.json",
    "db_stats.json",
}

ALLOWED_ASSET_SETS = (ASSETS, LEGACY_ASSETS_V4_0)

LEGACY_DATA_LATEST_OBSOLETE = {
    "compromised_keys.csv",
    "compromised_key_hashes.bin.zst",
    "metadata.json",
    "db_stats.json",
    "misses_report.json",
}

DEFAULT_RETENTION_DAYS = 7
_TAG_TIMESTAMP_RE = re.compile(r"^data-v(\d{4})\.(\d{2})\.(\d{2})\.(\d{4})$")
_REPORT_DIR_RE = re.compile(r"^\d+-\d+$")


def _parse_tag_timestamp(tag: str) -> Optional[datetime]:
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


def _retention_days_from_env(default: int = DEFAULT_RETENTION_DAYS) -> int:
    raw = os.environ.get("RELEASE_RETENTION_DAYS", str(default))
    try:
        days = int(raw)
    except ValueError as error:
        raise ReleaseAssetError("RELEASE_RETENTION_DAYS must be a non-negative integer") from error
    if days < 0:
        raise ReleaseAssetError("RELEASE_RETENTION_DAYS must be a non-negative integer")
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
        raise ReleaseAssetError("RELEASE_RETENTION_DAYS must be a non-negative integer")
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
        tag_dt = _parse_tag_timestamp(entry.name)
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
    """Remove runner report directories older than retain_days."""
    if retain_days < 0:
        raise ReleaseAssetError("RELEASE_RETENTION_DAYS must be a non-negative integer")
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


class PermanentGitHubError(ReleaseAssetError):
    """A request cannot succeed without correcting credentials or parameters."""


def validate_tag(tag: str) -> str:
    if not re.fullmatch(r"data-v\d{4}\.\d{2}\.\d{2}\.\d{4}", tag):
        raise ReleaseAssetError("Invalid data release tag")
    return tag


def verify_assets(directory: Path) -> dict:
    checksums = _read_checksums(directory / CHECKSUMS_FILENAME)
    asset_set = set(checksums)
    if asset_set not in ALLOWED_ASSET_SETS or {p.name for p in directory.iterdir()} != asset_set | {
        CHECKSUMS_FILENAME
    }:
        raise ReleaseAssetError("Unexpected or missing publication assets")
    if (directory / CHECKSUMS_FILENAME).is_symlink():
        raise ReleaseAssetError("Publication checksums must not be a symlink")
    for name, expected in checksums.items():
        path = directory / name
        if path.is_symlink() or not path.is_file() or sha256_file(path) != expected:
            raise ReleaseAssetError(f"Publication checksum mismatch: {name}")
    checksums[CHECKSUMS_FILENAME] = sha256_file(directory / CHECKSUMS_FILENAME)
    return checksums


def _manifest_version(assets: Path) -> str:
    manifest_path = assets / MANIFEST_FILENAME
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        version = manifest.get("version") or manifest.get("sync_status", {}).get("stages", {}).get(
            "export", {}
        ).get("version")
        if version:
            return validate_tag(version)
    meta_path = assets / "metadata.json"
    if meta_path.is_file():
        return validate_tag(json.loads(meta_path.read_text(encoding="utf-8"))["version"])
    raise ReleaseAssetError("Missing release version in manifest")


def stage_release(assets: Path, root: Path, commit: str, repository: str) -> str:
    checksums = verify_assets(assets)
    tag = _manifest_version(assets)
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ReleaseAssetError("Publication requires a full source commit SHA")
    publication = {"tag": tag, "commit": commit, "repository": repository, "checksums": checksums}
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = root / tag
    if destination.exists():
        if json.loads((destination / "publication.json").read_text()) != publication:
            raise ReleaseAssetError("A different bundle already exists for this version")
        verify_assets(destination / "assets")
        return tag
    temporary = Path(tempfile.mkdtemp(prefix=".staging-", dir=root))
    try:
        shutil.copytree(assets, temporary / "assets")
        verify_assets(temporary / "assets")
        (temporary / "publication.json").write_text(json.dumps(publication, indent=2) + "\n")
        temporary.rename(destination)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
    return tag


def release_notes(tag: str, commit: str, assets: Path) -> str:
    """Render only aggregate statistics from the verified, retained release bundle."""
    manifest = json.loads((assets / MANIFEST_FILENAME).read_text(encoding="utf-8"))
    report = manifest.get("sync_status", {})
    stats_path = assets / "db_stats.json"
    if stats_path.is_file():
        stats = json.loads(stats_path.read_text(encoding="utf-8"))
    else:
        stats = report.get("database") or {}
    baseline = report.get("database_before", {})

    def count(value):
        return f"{value:,}" if type(value) is int else "N/A"

    rows = [
        ("Active revoked records / 撤销记录", "total_revoked"),
        ("Records with public keys / 已取得公钥的记录", "total_with_public_key"),
        ("Missing public key or hash / 缺失公钥或指纹", "missing_public_key"),
        ("Unique public keys / 去重公钥", "unique_public_keys"),
        ("CRL signature verified / CRL 验签记录", "crl_verified"),
        ("Leaf cert signature verified / 叶子证书验签记录", "cert_sig_verified"),
        ("Signed CRL evidence archived / 已留存签名 CRL 证据", "crl_evidence_count"),
        ("Cleaned records / 已清理记录", "cleaned"),
        ("Active exclusions / 生效的排除规则", "active_exclusions"),
    ]
    lines = [
        f"Compromised Keys Data {tag}",
        "",
        "## Database status / 数据库状态",
        "",
        "| Metric / 指标 | Current / 当前 | Change this sync / 本次净变化 |",
        "| --- | ---: | ---: |",
    ]
    for label, key in rows:
        current, previous = stats.get(key), baseline.get(key)
        delta = (
            f"{current - previous:+,}" if type(current) is int and type(previous) is int else "N/A"
        )
        lines.append(f"| {label} | {count(current)} | {delta} |")
    lines += [
        "",
        "Changes compare the start and end of this synchronization, not the previous published release.",
        "变化以本次同步开始和结束时的数据库为基准，不是与上一个已发布版本比较。",
        "N/A means the retained bundle did not record this value; it does not mean zero.",
        "N/A 表示该批次未记录此项，不代表零。",
        "",
        "## Supplementation / 本次公钥补全",
        "",
        "| Source / 来源 | Status / 状态 | Updated records / 补全记录数 |",
        "| --- | --- | ---: |",
    ]
    for key, label in (("ct", "CT"), ("crtsh", "crt.sh")):
        stage = report.get("stages", {}).get(key, {})
        status = stage.get("status", "unknown")
        if status not in {"ok", "degraded", "failed", "skipped"}:
            status = "unknown"
        lines.append(f"| {label} | {status} | {count(stage.get('updated'))} |")
    status = report.get("release", {}).get("status")
    if status in {"ready", "degraded"}:
        lines += ["", f"Release gate / 发布状态: `{status}`"]
    lines += ["", f"Source commit: {commit}", "Verify assets with SHA256SUMS."]
    return "\n".join(lines)


class GitHubPublisher:
    def __init__(self, repository: str):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise ReleaseAssetError("Invalid GitHub repository")
        self.repository = repository
        settings = {
            "request_attempts": ("RELEASE_REQUEST_ATTEMPTS", 6),
            "upload_attempts": ("RELEASE_UPLOAD_ATTEMPTS", 6),
            "upload_timeout": ("RELEASE_UPLOAD_TIMEOUT_SECONDS", 3600),
            "retry_delay": ("RELEASE_RETRY_DELAY_SECONDS", 60),
            "retry_max_delay": ("RELEASE_RETRY_MAX_DELAY_SECONDS", 300),
        }
        for attribute, (variable, default) in settings.items():
            try:
                value = int(os.environ.get(variable, str(default)))
            except ValueError as error:
                raise ReleaseAssetError(f"{variable} must be a positive integer") from error
            if value < 1:
                raise ReleaseAssetError(f"{variable} must be a positive integer")
            setattr(self, attribute, value)

    def _wait_before_retry(self, attempt, attempts, context):
        delay = min(self.retry_delay * 2**attempt, self.retry_max_delay)
        print(f"{context}; retry {attempt + 2}/{attempts} in {delay}s", flush=True)
        time.sleep(delay)

    def _gh(self, *args, missing_ok=False, attempts=None, timeout=120):
        if attempts is None:
            attempts = self.request_attempts
        for attempt in range(attempts):
            try:
                result = subprocess.run(
                    ["gh", *args], capture_output=True, text=True, timeout=timeout, check=False
                )
                if result.returncode == 0:
                    return result.stdout
                if missing_ok and "(HTTP 404)" in result.stderr:
                    return None
                error = result.stderr.strip()
                rate_limited = "rate limit" in error.lower()
                if re.search(r"HTTP (400|401|403|404|422)\b", error) and not rate_limited:
                    raise PermanentGitHubError(error)
            except subprocess.TimeoutExpired:
                error = "GitHub command timed out"
            if attempt + 1 < attempts:
                self._wait_before_retry(
                    attempt, attempts, f"GitHub request failed: {error or 'no error output'}"
                )
        raise ReleaseAssetError(error)

    def release(self, tag):
        result = self._gh("api", f"repos/{self.repository}/releases/tags/{tag}", missing_ok=True)
        if result is not None:
            return json.loads(result)
        # The tag endpoint may omit drafts. Authenticated listing includes them.
        pages = json.loads(
            self._gh(
                "api", f"repos/{self.repository}/releases?per_page=100", "--paginate", "--slurp"
            )
        )
        return next(
            (release for page in pages for release in page if release["tag_name"] == tag), None
        )

    def ensure_release(self, tag, commit, notes):
        # Re-read after an uncertain create response instead of creating a second release.
        for attempt in range(self.request_attempts):
            existing = self.release(tag)
            if existing is not None:
                if tag != "data-latest" and existing["target_commitish"] != commit:
                    raise ReleaseAssetError("Existing release has a different source commit")
                return existing
            try:
                self._gh(
                    "release",
                    "create",
                    tag,
                    "--repo",
                    self.repository,
                    "--draft",
                    "--target",
                    commit,
                    "--latest=false",
                    "--title",
                    tag,
                    "--notes",
                    notes,
                    attempts=1,
                )
            except PermanentGitHubError:
                raise
            except ReleaseAssetError as error:
                if attempt + 1 == self.request_attempts:
                    raise
                self._wait_before_retry(
                    attempt, self.request_attempts, f"Release creation failed: {error}"
                )
        existing = self.release(tag)
        if existing is None:
            raise ReleaseAssetError("Release creation could not be confirmed")
        return existing

    def matches(self, tag, asset, path, digest):
        if asset.get("state") != "uploaded" or asset.get("size") != path.stat().st_size:
            return False
        if asset.get("digest"):
            return asset["digest"] == f"sha256:{digest}"
        # Older GitHub assets may lack a digest: compare downloaded bytes, not just size.
        with tempfile.TemporaryDirectory(prefix="verify-github-asset-") as directory:
            self._gh(
                "release",
                "download",
                tag,
                "--repo",
                self.repository,
                "--pattern",
                path.name,
                "--dir",
                directory,
                "--clobber",
                timeout=600,
            )
            return sha256_file(Path(directory) / path.name) == digest

    def publish(self, tag, commit, assets, checksums, notes):
        release = self.ensure_release(tag, commit, notes)
        mutable = tag == "data-latest" or release["draft"]
        upload_attempts = self.upload_attempts
        expected = set(checksums)
        remote_names = {a["name"] for a in release["assets"]}
        obsolete = remote_names - expected
        if obsolete and not (tag == "data-latest" and obsolete <= LEGACY_DATA_LATEST_OBSOLETE):
            raise ReleaseAssetError(f"Unexpected assets in {tag}; manual review required")
        # Publish checksums last so rolling-alias readers can detect mixed versions.
        for name in sorted(expected, key=lambda name: (name == CHECKSUMS_FILENAME, name)):
            path = assets / name
            for attempt in range(upload_attempts + 1):
                release = self.release(tag)
                if release is None:
                    raise ReleaseAssetError("Release disappeared during upload")
                remote = next((a for a in release["assets"] if a["name"] == name), None)
                if remote and self.matches(tag, remote, path, checksums[name]):
                    print(f"Verified {tag}/{name}", flush=True)
                    break
                if not mutable or (tag != "data-latest" and not release["draft"]):
                    raise ReleaseAssetError(f"Published version differs: {tag}/{name}")
                if attempt == upload_attempts:
                    raise ReleaseAssetError(
                        f"Upload failed after {upload_attempts} attempts: {tag}/{name}"
                    )
                if attempt:
                    self._wait_before_retry(
                        attempt - 1, upload_attempts, f"Asset not verified: {tag}/{name}"
                    )
                print(
                    f"Uploading {tag}/{name}, attempt {attempt + 1}/{upload_attempts}",
                    flush=True,
                )
                try:
                    self._gh(
                        "release",
                        "upload",
                        tag,
                        str(path),
                        "--repo",
                        self.repository,
                        "--clobber",
                        attempts=1,
                        timeout=self.upload_timeout,
                    )
                except PermanentGitHubError:
                    raise
                except ReleaseAssetError as error:
                    # An EOF can arrive after GitHub has stored the asset. Verify before retrying.
                    print(f"Upload attempt failed: {error}", flush=True)
        for name in obsolete:
            self._gh("release", "delete-asset", tag, name, "--repo", self.repository, "--yes")
        release = self.release(tag)
        if release is None or {a["name"] for a in release["assets"]} != expected:
            raise ReleaseAssetError("Remote asset set changed during publication")
        for asset in release["assets"]:
            if not self.matches(tag, asset, assets / asset["name"], checksums[asset["name"]]):
                raise ReleaseAssetError("Remote checksum verification failed")
        if release["draft"] or tag == "data-latest" or release.get("body") != notes:
            self._gh(
                "release",
                "edit",
                tag,
                "--repo",
                self.repository,
                "--draft=false",
                "--latest=false",
                "--notes",
                notes,
            )


def publish_bundle(root: Path, tag: str, repository: str):
    bundle = root / validate_tag(tag)
    publication = json.loads((bundle / "publication.json").read_text())
    checksums = verify_assets(bundle / "assets")
    if (
        publication["tag"] != tag
        or publication["repository"] != repository
        or publication["checksums"] != checksums
    ):
        raise ReleaseAssetError("Publication bundle does not match its recorded identity")
    commit = publication["commit"]
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ReleaseAssetError("Invalid publication source commit")
    notes = release_notes(tag, commit, bundle / "assets")
    publisher = GitHubPublisher(repository)
    publisher.publish(tag, commit, bundle / "assets", checksums, notes)
    skip_latest_alias = os.environ.get("RELEASE_SKIP_LATEST_ALIAS", "").lower() in {
        "1",
        "true",
        "yes",
    }
    if not skip_latest_alias:
        latest = publisher.release("data-latest")
        latest_version = re.search(
            r"\bdata-v\d{4}\.\d{2}\.\d{2}\.\d{4}\b", (latest or {}).get("body") or ""
        )
        if latest_version and latest_version[0] > tag:
            print("A newer data-latest is already published; leaving it unchanged.", flush=True)
        else:
            publisher.publish("data-latest", commit, bundle / "assets", checksums, notes)
    (bundle / "published").touch()
    removed = prune_retained_releases(
        root,
        retain_days=_retention_days_from_env(),
        keep_tags={tag},
    )
    if removed:
        print(f"Pruned {len(removed)} retained release(s): {', '.join(removed)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["stage", "publish", "prune"])
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--repo")
    parser.add_argument("--assets", type=Path)
    parser.add_argument("--commit")
    parser.add_argument("--tag")
    parser.add_argument("--retain-days", type=int, default=None)
    parser.add_argument("--reports-root", type=Path, default=None)
    parser.add_argument("--keep-tag", action="append", default=[])
    parser.add_argument("--keep-report", action="append", default=[])
    args = parser.parse_args()
    if args.mode in {"stage", "publish"} and not args.repo:
        parser.error("--repo is required for stage and publish")
    if args.mode == "stage":
        if args.assets is None or args.commit is None:
            parser.error("stage requires --assets and --commit")
        print(stage_release(args.assets, args.root, args.commit, args.repo))
    elif args.mode == "publish":
        if args.tag is None:
            parser.error("publish requires --tag")
        publish_bundle(args.root, args.tag, args.repo)
    else:
        retain_days = _retention_days_from_env() if args.retain_days is None else args.retain_days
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


if __name__ == "__main__":
    main()
