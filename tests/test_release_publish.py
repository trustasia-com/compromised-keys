import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from compromised_keys import release_publish
from compromised_keys.release_assets import ReleaseAssetError, _write_checksums, sha256_file
from compromised_keys.release_publish import GitHubPublisher, publish_bundle, stage_release

TAG = "data-v2026.09.20.1200"
REPO = "example/keys"
COMMIT = "a" * 40


@pytest.fixture
def bundle(tmp_path):
    assets = tmp_path / "exports"
    assets.mkdir()
    for name in release_publish.ASSETS:
        (assets / name).write_text(json.dumps({"version": TAG, "name": name}))
    (assets / "db-manifest.json").write_text(
        json.dumps(
            {
                "version": TAG,
                "sync_status": {
                    "database": {
                        "total_revoked": 1200,
                        "total_with_public_key": 1000,
                        "missing_public_key": 200,
                        "unique_public_keys": 900,
                        "cleaned": 0,
                        "active_exclusions": 2,
                    },
                    "database_before": {
                        "total_revoked": 1100,
                        "total_with_public_key": 850,
                        "missing_public_key": 250,
                        "unique_public_keys": 800,
                        "cleaned": 0,
                        "active_exclusions": 2,
                    },
                    "release": {"status": "degraded"},
                    "stages": {
                        "ct": {"status": "ok", "updated": 130},
                        "crtsh": {"status": "degraded", "updated": 20, "error": "PRIVATE_URL"},
                    },
                },
            }
        )
    )
    _write_checksums(assets.iterdir(), assets / "SHA256SUMS")
    root = tmp_path / "retained"
    assert stage_release(assets, root, COMMIT, REPO) == TAG
    return root


class FakeGitHub(GitHubPublisher):
    def __init__(self, repository):
        super().__init__(repository)
        self.releases = {}
        self.uploads = []
        self.fail_upload = None

    def release(self, tag):
        return self.releases.get(tag)

    def _gh(self, *args, **kwargs):
        command, tag = args[1:3]
        if command == "create":
            self.releases[tag] = {
                "draft": True,
                "target_commitish": COMMIT,
                "assets": [],
                "body": args[args.index("--notes") + 1],
            }
        elif command == "upload":
            path = Path(args[3])
            self.uploads.append((tag, path.name))
            if self.fail_upload == "before":
                raise ReleaseAssetError("unexpected EOF")
            release = self.releases[tag]
            release["assets"] = [a for a in release["assets"] if a["name"] != path.name]
            release["assets"].append(
                {
                    "name": path.name,
                    "size": path.stat().st_size,
                    "state": "uploaded",
                    "digest": "sha256:" + sha256_file(path),
                }
            )
            if self.fail_upload == "after":
                self.fail_upload = None
                raise ReleaseAssetError("unexpected EOF after server stored bytes")
        elif command == "edit":
            self.releases[tag]["draft"] = False
            self.releases[tag]["body"] = args[args.index("--notes") + 1]
        elif command == "delete-asset":
            self.releases[tag]["assets"] = [
                asset for asset in self.releases[tag]["assets"] if asset["name"] != args[3]
            ]
        else:
            pytest.fail(f"Unexpected GitHub command: {args}")
        return ""


def test_resume_upload_after_network_failure(monkeypatch, bundle):
    github = FakeGitHub(REPO)
    monkeypatch.setattr(release_publish, "GitHubPublisher", lambda _repo: github)
    waits = []
    monkeypatch.setattr(release_publish.time, "sleep", waits.append)
    github.fail_upload = "before"
    with pytest.raises(ReleaseAssetError, match="6 attempts"):
        publish_bundle(bundle, TAG, REPO)
    assert len(github.uploads) == 6
    assert waits == [60, 120, 240, 300, 300]
    assert github.releases[TAG]["draft"]
    assert "data-latest" not in github.releases
    assert (bundle / TAG / "assets" / "compromised_keys.db.zst").exists()

    github.fail_upload = "after"
    github.uploads.clear()
    waits.clear()
    publish_bundle(bundle, TAG, REPO)
    assert waits == []
    assert not github.releases[TAG]["draft"]
    assert not github.releases["data-latest"]["draft"]
    notes = github.releases[TAG]["body"]
    assert notes == github.releases["data-latest"]["body"]
    assert "| 1,200 | +100 |" in notes
    assert "| 200 | -50 |" in notes
    assert "| 1,000 | +150 |" in notes
    assert "| CT | ok | 130 |" in notes
    assert "| crt.sh | degraded | 20 |" in notes
    assert "PRIVATE_URL" not in notes
    assert len(github.uploads) == 2 * (len(release_publish.ASSETS) + 1)
    assert github.uploads[-1] == ("data-latest", "SHA256SUMS")
    github.uploads.clear()
    publish_bundle(bundle, TAG, REPO)
    assert github.uploads == []
    assert github.releases[TAG]["body"] == notes


def test_old_bundle_notes_do_not_invent_changes(bundle):
    assets = bundle / TAG / "assets"
    (assets / "db-manifest.json").write_text(
        json.dumps(
            {
                "version": TAG,
                "sync_status": {
                    "database": {
                        "total_revoked": 1200,
                        "total_with_public_key": 1000,
                        "missing_public_key": 200,
                        "unique_public_keys": 900,
                        "cleaned": 0,
                        "active_exclusions": 2,
                    }
                },
            }
        )
    )
    notes = release_publish.release_notes(TAG, COMMIT, assets)
    assert "| 1,200 | N/A |" in notes
    assert "| CT | unknown | N/A |" in notes
    assert "previous published release" in notes


def test_existing_release_description_is_updated_without_uploads(monkeypatch, bundle):
    github = FakeGitHub(REPO)
    monkeypatch.setattr(release_publish, "GitHubPublisher", lambda _: github)
    publish_bundle(bundle, TAG, REPO)
    github.releases[TAG]["body"] = "Old description"
    github.uploads.clear()
    publish_bundle(bundle, TAG, REPO)
    assert github.uploads == []
    assert "| 1,200 | +100 |" in github.releases[TAG]["body"]


def test_refuse_to_overwrite_published_version(monkeypatch, bundle):
    github = FakeGitHub(REPO)
    monkeypatch.setattr(release_publish, "GitHubPublisher", lambda _repo: github)
    publish_bundle(bundle, TAG, REPO)
    github.releases[TAG]["assets"][0]["digest"] = "sha256:" + "0" * 64
    github.uploads.clear()
    with pytest.raises(ReleaseAssetError, match="Published version differs"):
        publish_bundle(bundle, TAG, REPO)
    assert github.uploads == []


def test_retry_old_version_does_not_roll_back_latest(monkeypatch, bundle):
    github = FakeGitHub(REPO)
    monkeypatch.setattr(release_publish, "GitHubPublisher", lambda _repo: github)
    github.releases["data-latest"] = {"body": "Rolling mirror of data-v2026.09.21.1200"}
    publish_bundle(bundle, TAG, REPO)
    assert all(tag == TAG for tag, _ in github.uploads)


def test_rolling_alias_replaces_raw_csv_with_compressed_asset(monkeypatch, bundle):
    github = FakeGitHub(REPO)
    monkeypatch.setattr(release_publish, "GitHubPublisher", lambda _repo: github)
    github.releases["data-latest"] = {
        "draft": False,
        "body": "data-v2026.09.19.1200",
        "target_commitish": COMMIT,
        "assets": [
            {"name": "compromised_keys.csv", "state": "uploaded"},
            {"name": "compromised_key_hashes.bin.zst", "state": "uploaded"},
            {"name": "metadata.json", "state": "uploaded"},
            {"name": "db_stats.json", "state": "uploaded"},
            {"name": "misses_report.json", "state": "uploaded"},
        ],
    }
    publish_bundle(bundle, TAG, REPO)
    names = {asset["name"] for asset in github.releases["data-latest"]["assets"]}
    for retired in (
        "compromised_keys.csv",
        "compromised_key_hashes.bin.zst",
        "metadata.json",
        "db_stats.json",
        "misses_report.json",
    ):
        assert retired not in names
    assert "compromised_keys.csv.gz" in names
    assert "crl_evidence.csv.gz" in names


def test_corrupt_bundle_never_contacts_github(monkeypatch, bundle):
    (bundle / TAG / "assets" / "compromised_keys.db.zst").write_bytes(b"corrupt")
    monkeypatch.setattr(
        release_publish, "GitHubPublisher", lambda _: pytest.fail("Contacted GitHub")
    )
    with pytest.raises(ReleaseAssetError, match="checksum mismatch"):
        publish_bundle(bundle, TAG, REPO)


def test_stage_preserves_existing_version(bundle, tmp_path):
    source = tmp_path / "exports"
    assert stage_release(source, bundle, COMMIT, REPO) == TAG
    with pytest.raises(ReleaseAssetError, match="different bundle"):
        stage_release(source, bundle, "b" * 40, REPO)


def test_release_network_failure_is_not_absence(monkeypatch):
    responses = iter(
        [
            SimpleNamespace(returncode=1, stderr="connection reset", stdout=""),
            SimpleNamespace(returncode=0, stderr="", stdout='{"draft": true}'),
        ]
    )
    monkeypatch.setattr(release_publish.subprocess, "run", lambda *a, **k: next(responses))
    monkeypatch.setattr(release_publish.time, "sleep", lambda _: None)
    assert GitHubPublisher(REPO).release(TAG) == {"draft": True}


@pytest.mark.parametrize(
    "failure", ["TLS handshake timeout", "HTTP 503", "HTTP 403: rate limit exceeded", "timeout"]
)
def test_request_retry_backoff_and_exhaustion(monkeypatch, failure):
    calls = []
    waits = []

    def run(*args, **kwargs):
        calls.append(args)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])
        return SimpleNamespace(returncode=1, stderr=failure, stdout="")

    monkeypatch.setattr(release_publish.subprocess, "run", run)
    monkeypatch.setattr(release_publish.time, "sleep", waits.append)
    with pytest.raises(ReleaseAssetError):
        GitHubPublisher(REPO).release(TAG)
    assert len(calls) == 6
    assert waits == [60, 120, 240, 300, 300]


def test_upload_permission_error_is_not_retried(monkeypatch, bundle):
    github = FakeGitHub(REPO)
    github.ensure_release(TAG, COMMIT, "test")
    monkeypatch.setattr(release_publish, "GitHubPublisher", lambda _: github)
    monkeypatch.setattr(
        release_publish.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=1, stderr="HTTP 403: forbidden", stdout=""),
    )
    monkeypatch.setattr(github, "_gh", GitHubPublisher._gh.__get__(github))
    monkeypatch.setattr(
        release_publish.time, "sleep", lambda _: pytest.fail("Retried permission error")
    )
    with pytest.raises(release_publish.PermanentGitHubError, match="403"):
        publish_bundle(bundle, TAG, REPO)


def test_retry_settings_are_configurable(monkeypatch):
    monkeypatch.setenv("RELEASE_REQUEST_ATTEMPTS", "2")
    monkeypatch.setenv("RELEASE_RETRY_DELAY_SECONDS", "90")
    waits = []
    monkeypatch.setattr(release_publish.time, "sleep", waits.append)
    monkeypatch.setattr(
        release_publish.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=1, stderr="connection reset", stdout=""),
    )
    with pytest.raises(ReleaseAssetError):
        GitHubPublisher(REPO).release(TAG)
    assert waits == [90]
    monkeypatch.setenv("RELEASE_RETRY_DELAY_SECONDS", "0")
    with pytest.raises(ReleaseAssetError, match="positive integer"):
        GitHubPublisher(REPO)


def test_verify_assets_accepts_legacy_v4_0_bundle_and_rejects_mixed_layouts(tmp_path):
    legacy_dir = tmp_path / "legacy"
    legacy_dir.mkdir()
    for name in release_publish.LEGACY_ASSETS_V4_0:
        (legacy_dir / name).write_text(json.dumps({"version": TAG, "name": name}))
    _write_checksums(legacy_dir.iterdir(), legacy_dir / "SHA256SUMS")

    checksums = release_publish.verify_assets(legacy_dir)
    assert set(checksums) == release_publish.LEGACY_ASSETS_V4_0 | {"SHA256SUMS"}

    # Mixing legacy and new layout assets must be rejected.
    (legacy_dir / "crl_evidence.csv.gz").write_text("mixed\n")
    _write_checksums(
        [p for p in legacy_dir.iterdir() if p.name != "SHA256SUMS"],
        legacy_dir / "SHA256SUMS",
    )
    with pytest.raises(ReleaseAssetError, match="Unexpected or missing"):
        release_publish.verify_assets(legacy_dir)


def _make_release_dir(root: Path, name: str, *, published: bool = False) -> Path:
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    if published:
        (d / "published").touch()
    return d


def test_prune_retained_releases_retention_and_safety(tmp_path):
    root = tmp_path / "releases"
    root.mkdir()
    now = datetime(2026, 12, 4, 8, 0, tzinfo=timezone.utc)

    # Expired published + superseded unpublished (< latest published)
    _make_release_dir(root, "data-v2026.11.20.0400", published=True)
    _make_release_dir(root, "data-v2026.11.25.0400", published=False)
    # Expired but explicitly protected via keep_tags
    _make_release_dir(root, "data-v2026.11.22.0400", published=True)
    # Within 7-day retention window
    _make_release_dir(root, "data-v2026.11.27.0900", published=True)
    _make_release_dir(root, "data-v2026.12.03.1728", published=True)
    # Unpublished newer than latest published (even if > 7 days impossible here, test separately)
    _make_release_dir(root, "data-v2026.12.04.0100", published=False)

    # Stale vs fresh .staging-* directories
    stale_staging = _make_release_dir(root, ".staging-stale")
    old_ts = (now - timedelta(hours=30)).timestamp()
    os.utime(stale_staging, (old_ts, old_ts))
    fresh_staging = _make_release_dir(root, ".staging-fresh")
    fresh_ts = (now - timedelta(hours=2)).timestamp()
    os.utime(fresh_staging, (fresh_ts, fresh_ts))

    # Non-matching and symlink entries should never be touched
    unrelated = _make_release_dir(root, "manual-backup")
    symlink_dir = root / "data-v2026.11.01.0000"
    symlink_dir.symlink_to(unrelated)

    removed = release_publish.prune_retained_releases(
        root,
        retain_days=7,
        keep_tags={"data-v2026.11.22.0400"},
        now=now,
    )
    assert removed == [
        ".staging-stale",
        "data-v2026.11.20.0400",
        "data-v2026.11.25.0400",
    ]
    assert not (root / ".staging-stale").exists()
    assert not (root / "data-v2026.11.20.0400").exists()
    assert not (root / "data-v2026.11.25.0400").exists()
    assert (root / "data-v2026.11.22.0400").exists()
    assert (root / "data-v2026.11.27.0900").exists()
    assert (root / "data-v2026.12.03.1728").exists()
    assert (root / "data-v2026.12.04.0100").exists()
    assert fresh_staging.exists()
    assert unrelated.exists()
    assert symlink_dir.is_symlink()


def test_prune_retained_releases_always_keeps_latest_published_and_newer_unpublished(tmp_path):
    root = tmp_path / "releases"
    root.mkdir()
    now = datetime(2026, 12, 4, 8, 0, tzinfo=timezone.utc)

    # Single latest published bundle is > 7 days old -> must STILL be kept!
    _make_release_dir(root, "data-v2026.11.10.0400", published=True)
    # Unpublished bundle newer than latest_published_tag (even if > 7d) -> must NOT be pruned
    _make_release_dir(root, "data-v2026.11.15.0400", published=False)
    # Older published bundle -> can be pruned
    _make_release_dir(root, "data-v2026.11.01.0400", published=True)

    assert release_publish.prune_retained_releases(root, retain_days=0, now=now) == []
    with pytest.raises(ReleaseAssetError, match="non-negative integer"):
        release_publish.prune_retained_releases(root, retain_days=-1, now=now)

    removed = release_publish.prune_retained_releases(root, retain_days=7, now=now)
    assert removed == ["data-v2026.11.01.0400"]
    assert (root / "data-v2026.11.10.0400").exists()
    assert (root / "data-v2026.11.15.0400").exists()


def test_prune_old_reports(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    now = datetime(2026, 12, 4, 8, 0, tzinfo=timezone.utc)
    old_ts = (now - timedelta(days=9)).timestamp()
    recent_ts = (now - timedelta(days=2)).timestamp()

    old_report = reports / "100-1"
    old_report.mkdir()
    old_file = old_report / "sync.log"
    old_file.write_text("old")
    os.utime(old_file, (old_ts, old_ts))
    os.utime(old_report, (old_ts, old_ts))

    kept_old_report = reports / "101-1"
    kept_old_report.mkdir()
    os.utime(kept_old_report, (old_ts, old_ts))

    recent_report = reports / "102-1"
    recent_report.mkdir()
    os.utime(recent_report, (old_ts, old_ts))
    recent_file = recent_report / "sync.log"
    recent_file.write_text("recent")
    os.utime(recent_file, (recent_ts, recent_ts))

    unrelated = reports / "keep-notes"
    unrelated.mkdir()
    os.utime(unrelated, (old_ts, old_ts))

    link_dir = reports / "103-1"
    link_dir.symlink_to(unrelated)

    removed = release_publish.prune_old_reports(
        reports, retain_days=7, keep_names={"101-1"}, now=now
    )
    assert removed == ["100-1"]
    assert not old_report.exists()
    assert kept_old_report.exists()
    assert recent_report.exists()
    assert unrelated.exists()
    assert link_dir.is_symlink()


def test_publish_bundle_auto_prunes_expired_releases(monkeypatch, bundle):
    recent_tag = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("data-v%Y.%m.%d.0000")
    _make_release_dir(bundle, "data-v2026.09.01.0000", published=True)
    _make_release_dir(bundle, recent_tag, published=True)
    github = FakeGitHub(REPO)
    monkeypatch.setattr(release_publish, "GitHubPublisher", lambda _repo: github)

    monkeypatch.setenv("RELEASE_RETENTION_DAYS", "0")
    publish_bundle(bundle, TAG, REPO)
    assert (bundle / "data-v2026.09.01.0000").exists()
    assert (bundle / recent_tag).exists()

    monkeypatch.setenv("RELEASE_RETENTION_DAYS", "7")
    publish_bundle(bundle, TAG, REPO)
    assert not (bundle / "data-v2026.09.01.0000").exists()
    assert (bundle / recent_tag).exists()
    assert (bundle / TAG).exists()


def test_cli_prune_mode(monkeypatch, tmp_path, capsys):
    releases = tmp_path / "releases"
    reports = tmp_path / "reports"
    releases.mkdir()
    reports.mkdir()
    _make_release_dir(releases, "data-v2020.01.01.0000", published=True)
    _make_release_dir(releases, "data-v2020.01.02.0000", published=True)
    old_report = reports / "999-1"
    old_report.mkdir()
    os.utime(old_report, (0, 0))

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "release_publish",
            "prune",
            "--root",
            str(releases),
            "--reports-root",
            str(reports),
            "--retain-days",
            "7",
        ],
    )
    release_publish.main()
    out = capsys.readouterr().out
    assert "Pruned 1 retained release(s)" in out
    assert "Pruned 1 report dir(s)" in out
    assert not (releases / "data-v2020.01.01.0000").exists()
    assert (releases / "data-v2020.01.02.0000").exists()
    assert not old_report.exists()


def test_runner_retention_cli_stdlib_and_preserves_evidence(tmp_path):
    tool_cache = tmp_path / "tool_cache"
    releases = tool_cache / "compromised-keys-releases"
    reports = tool_cache / "compromised-keys-reports"
    evidence_staging = tool_cache / "compromised-keys-evidence" / "staging" / "ab"
    evidence_bundles = tool_cache / "compromised-keys-evidence" / "bundles"
    releases.mkdir(parents=True)
    reports.mkdir(parents=True)
    evidence_staging.mkdir(parents=True)
    evidence_bundles.mkdir(parents=True)

    _make_release_dir(releases, "data-v2020.01.01.0000", published=True)
    _make_release_dir(releases, "data-v2020.01.02.0000", published=True)
    old_report = reports / "888-1"
    old_report.mkdir()
    os.utime(old_report, (0, 0))
    crl_file = evidence_staging / ("ab" * 32 + ".crl")
    crl_file.write_bytes(b"crl-bytes")
    bundle_file = evidence_bundles / "evidence-2026-12-03-part01.zip"
    bundle_file.write_bytes(b"zip-bytes")

    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "compromised_keys.runner_retention",
            "--root",
            str(releases),
            "--reports-root",
            str(reports),
            "--retain-days",
            "7",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert "Pruned 1 retained release(s)" in proc.stdout
    assert "Pruned 1 report dir(s)" in proc.stdout
    assert not (releases / "data-v2020.01.01.0000").exists()
    assert (releases / "data-v2020.01.02.0000").exists()
    assert not old_report.exists()
    assert crl_file.read_bytes() == b"crl-bytes"
    assert bundle_file.read_bytes() == b"zip-bytes"
