"""Tests for Schema v4 migration, cryptographic CRL/leaf verification, backfill, and IA archival."""

import asyncio
import hashlib
import json
import sqlite3
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from compromised_keys import cli
from compromised_keys.ca_store import (
    CATrustStore,
    _cert_aki_hex,
    _cert_can_sign_crl,
    _cert_ski_hex,
    build_ca_certificate_records,
)
from compromised_keys.cert_validator import CertValidator
from compromised_keys.crypto_utils import (
    compute_key_hash_from_public_key,
    compute_spki_sha256_from_public_key,
)
from compromised_keys.data_manager import SCHEMA_VERSION, DataManager
from compromised_keys.downloader import Downloader
from compromised_keys.evidence_archive import (
    IA_USER_AGENT,
    _upload_file_to_ia,
    _wait_for_ia_capacity,
    pack_evidence_bundles,
    record_archived_bundles,
    repack_oversized_pending_bundles,
    stage_pending_bundles_for_upload,
    upload_evidence_to_internet_archive,
    upload_staged_bundles_to_internet_archive,
)
from compromised_keys.exporter import Exporter, binary_hash_contains
from compromised_keys.main import CompromisedKeysManager
from compromised_keys.parser import CCADBScope


def _build_pki():
    """Generate Root CA -> Intermediate CA (with cRLSign) -> Leaf cert + signed CRL."""
    now = datetime.now(timezone.utc)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root CA")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(100)
        .not_valid_before(now - timedelta(days=365))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(root_key, hashes.SHA256())
    )

    inter_key = ec.generate_private_key(ec.SECP256R1())
    inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TLS Intermediate CA")])
    inter_ski = x509.SubjectKeyIdentifier.from_public_key(inter_key.public_key())
    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_name)
        .issuer_name(root_name)
        .public_key(inter_key.public_key())
        .serial_number(200)
        .not_valid_before(now - timedelta(days=180))
        .not_valid_after(now + timedelta(days=1800))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(inter_ski, False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), False
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(root_key, hashes.SHA256())
    )

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_serial = 0x1234ABCD
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf.example.test")]))
        .issuer_name(inter_name)
        .public_key(leaf_key.public_key())
        .serial_number(leaf_serial)
        .not_valid_before(now - timedelta(days=10))
        .not_valid_after(now + timedelta(days=80))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(inter_key.public_key()), False
        )
        .sign(inter_key, hashes.SHA256())
    )

    revoked_entry = (
        x509.RevokedCertificateBuilder()
        .serial_number(leaf_serial)
        .revocation_date(now - timedelta(days=1))
        .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), False)
        .build()
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(inter_name)
        .last_update(now - timedelta(hours=1))
        .next_update(now + timedelta(days=7))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(inter_key.public_key()), False
        )
        .add_extension(x509.CRLNumber(42), False)
        .add_revoked_certificate(revoked_entry)
        .sign(inter_key, hashes.SHA256())
    )

    return {
        "root_key": root_key,
        "root_cert": root_cert,
        "inter_key": inter_key,
        "inter_cert": inter_cert,
        "leaf_key": leaf_key,
        "leaf_cert": leaf_cert,
        "leaf_serial_hex": format(leaf_serial, "x").lower(),
        "crl": crl,
        "crl_der": crl.public_bytes(serialization.Encoding.DER),
    }


def _create_legacy_v3_db(path, leaf_cert):
    """Create a realistic Schema v3 database containing historical rows."""
    spki_der = leaf_cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    key_hash, alg, size = compute_key_hash_from_public_key(leaf_cert.public_key())
    with sqlite3.connect(path) as conn:
        conn.execute("""
            CREATE TABLE revoked_certs (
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
                PRIMARY KEY (serial_number, issuer)
            )
        """)
        conn.execute("""
            CREATE TABLE crl_status (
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
                sha256_fp TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE lookup_state (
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
        conn.execute("""
            CREATE TABLE record_exclusions (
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
        conn.execute("""
            CREATE TABLE sync_runs (
                run_id TEXT NOT NULL PRIMARY KEY,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                release_status TEXT,
                report_json TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE source_runs (
                run_id TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                stats_json TEXT NOT NULL,
                circuit_reason TEXT,
                PRIMARY KEY (run_id, source)
            )
        """)
        serial_hex = format(leaf_cert.serial_number, "x").lower()
        issuer = leaf_cert.issuer.rfc4514_string()
        conn.execute(
            """
            INSERT INTO revoked_certs (
                serial_number, issuer, revocation_date, public_key, key_hash,
                key_algorithm, key_size, public_key_source
            ) VALUES (?, ?, '2025-05-01T00:00:00+00:00', ?, ?, ?, ?, 'legacy')
            """,
            (serial_hex, issuer, spki_der.hex(), key_hash, alg, size),
        )
        conn.execute(
            """
            INSERT INTO lookup_state (serial_number, issuer, source, last_outcome)
            VALUES (?, ?, 'operator_ct', 'found')
            """,
            (serial_hex, issuer),
        )
        conn.execute("PRAGMA user_version = 3")
        conn.commit()


def test_lossless_v3_to_v4_migration_spki_backfill_and_prune(tmp_path):
    pki = _build_pki()
    db_path = tmp_path / "legacy_v3.db"
    _create_legacy_v3_db(db_path, pki["leaf_cert"])

    dm = DataManager(str(db_path))
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION

    serial_hex = pki["leaf_serial_hex"]
    issuer = pki["leaf_cert"].issuer.rfc4514_string()
    rec = dm.get_record_by_serial_and_issuer(serial_hex, issuer)
    assert rec["crl_verification_status"] == "legacy_unverified"
    assert rec["first_revocation_date"] == "2025-05-01T00:00:00+00:00"
    assert rec["first_observed_at"] is None  # Honest: not falsely backdated to migration time!

    backfill = dm.backfill_spki_metadata()
    assert backfill == {"updated": 1, "failed": 0}
    rec = dm.get_record_by_serial_and_issuer(serial_hex, issuer)
    assert rec["spki_sha256"] == compute_spki_sha256_from_public_key(pki["leaf_cert"].public_key())
    assert rec["ec_curve"] == "secp256r1"

    pruned = dm.prune_resolved_lookup_state()
    assert pruned == 1
    assert dm.get_lookup_state(serial_hex, issuer, "operator_ct") is None


def test_ca_store_verifies_crl_chain_and_rejects_forged_crl_and_leaf():
    pki = _build_pki()
    root_fp = pki["root_cert"].fingerprint(hashes.SHA256()).hex()
    inter_fp = pki["inter_cert"].fingerprint(hashes.SHA256()).hex()
    records = build_ca_certificate_records(
        [
            {
                "SHA-256 Fingerprint": root_fp,
                "Certificate Record Type": "Root Certificate",
                "Mozilla Status": "Included",
                "CA Owner": "Test CA",
            },
            {
                "SHA-256 Fingerprint": inter_fp,
                "Parent SHA-256 Fingerprint": root_fp,
                "Certificate Record Type": "Intermediate Certificate",
                "TLS Capable": "True",
                "CA Owner": "Test CA",
            },
        ],
        {
            root_fp: pki["root_cert"].public_bytes(serialization.Encoding.DER),
            inter_fp: pki["inter_cert"].public_bytes(serialization.Encoding.DER),
        },
    )
    store = CATrustStore.from_der_records(records)

    res = store.verify_crl(pki["crl"], expected_ca_sha256=inter_fp)
    assert res.verified is True
    assert res.status == "verified_ccadb_ca"
    assert res.ca_cert_sha256 == inter_fp
    assert res.chain_trusted is True
    assert res.crl_number == "42"

    # Forged CRL signed by attacker key claiming the same issuer & AKI must fail!
    attacker_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    forged_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(pki["inter_cert"].subject)
        .last_update(now)
        .next_update(now + timedelta(days=1))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(pki["inter_key"].public_key()),
            False,
        )
        .sign(attacker_key, hashes.SHA256())
    )
    forged_res = store.verify_crl(forged_crl, expected_ca_sha256=inter_fp)
    assert forged_res.verified is False
    assert forged_res.status == "invalid_signature"

    # Genuine leaf cert verifies; forged self-signed leaf with matching issuer/AKI fails!
    sig_ok, signer_fp = store.verify_leaf_certificate(pki["leaf_cert"])
    assert sig_ok is True
    assert signer_fp == inter_fp

    forged_leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "victim.test")]))
        .issuer_name(pki["inter_cert"].subject)
        .public_key(attacker_key.public_key())
        .serial_number(pki["leaf_cert"].serial_number)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(pki["inter_key"].public_key()),
            False,
        )
        .sign(attacker_key, hashes.SHA256())
    )
    forged_leaf_ok, _ = store.verify_leaf_certificate(forged_leaf)
    assert forged_leaf_ok is False


def test_cert_validator_blocks_forged_leaf_signature(tmp_path):
    pki = _build_pki()
    dm = DataManager(str(tmp_path / "val.db"))
    inter_fp = pki["inter_cert"].fingerprint(hashes.SHA256()).hex()
    dm.upsert_ca_certificates(
        [
            {
                "sha256_fp": inter_fp,
                "record_type": "Intermediate Certificate",
                "subject_dn": pki["inter_cert"].subject.rfc4514_string(),
                "normalized_subject": "",
                "cert_der": pki["inter_cert"].public_bytes(serialization.Encoding.DER),
            }
        ]
    )
    dm.save_revoked_certs(
        [
            {
                "serial_number": pki["leaf_serial_hex"],
                "issuer": pki["inter_cert"].subject.rfc4514_string(),
                "revocation_date": datetime.now(timezone.utc).isoformat(),
            }
        ]
    )

    validator = CertValidator(data_manager=dm)
    attacker_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    forged = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "forged.test")]))
        .issuer_name(pki["inter_cert"].subject)
        .public_key(attacker_key.public_key())
        .serial_number(pki["leaf_cert"].serial_number)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=10))
        .sign(attacker_key, hashes.SHA256())
    )
    bad = validator.validate_submission(forged.public_bytes(serialization.Encoding.DER))
    assert bad.is_valid is False
    assert "signature" in bad.error.lower()

    good = validator.validate_submission(pki["leaf_cert"].public_bytes(serialization.Encoding.DER))
    assert good.is_valid is True
    assert good.cert_sig_verified is True
    assert good.ec_curve == "secp256r1"
    assert good.spki_sha256 == compute_spki_sha256_from_public_key(pki["leaf_cert"].public_key())


async def test_live_crl_backfills_legacy_record_and_archives_evidence(tmp_path, monkeypatch):
    pki = _build_pki()
    db_path = tmp_path / "backfill.db"
    _create_legacy_v3_db(db_path, pki["leaf_cert"])
    dm = DataManager(str(db_path))

    root_fp = pki["root_cert"].fingerprint(hashes.SHA256()).hex()
    inter_fp = pki["inter_cert"].fingerprint(hashes.SHA256()).hex()
    ca_records = build_ca_certificate_records(
        [
            {
                "SHA-256 Fingerprint": root_fp,
                "Certificate Record Type": "Root Certificate",
                "Mozilla Status": "Included",
            },
            {
                "SHA-256 Fingerprint": inter_fp,
                "Parent SHA-256 Fingerprint": root_fp,
                "Certificate Record Type": "Intermediate Certificate",
                "TLS Capable": "True",
            },
        ],
        {
            root_fp: pki["root_cert"].public_bytes(serialization.Encoding.DER),
            inter_fp: pki["inter_cert"].public_bytes(serialization.Encoding.DER),
        },
    )
    dm.upsert_ca_certificates(ca_records)

    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    evidence_dir = tmp_path / "evidence"
    url = "https://ca.example.test/inter.crl"
    url_hash = hashlib.sha256(url.encode()).hexdigest()
    crl_path = cache_dir / f"crl_{url_hash}.crl"
    crl_path.write_bytes(pki["crl_der"])
    crl_sha = hashlib.sha256(pki["crl_der"]).hexdigest()
    dm.record_crl_success(url, crl_sha)

    manager = CompromisedKeysManager.__new__(CompromisedKeysManager)
    manager.data_manager = dm
    manager.downloader = Downloader(cache_dir=str(cache_dir), data_manager=dm)
    manager.evidence_dir = str(evidence_dir)
    monkeypatch.setattr(manager.downloader, "download_ccadb_records", lambda: "ccadb.csv")
    monkeypatch.setattr(manager, "_sync_ca_trust_store", lambda _p: len(ca_records))

    async def fake_download(_groups, force_reparse=False):
        return [(str(crl_path), True)]

    monkeypatch.setattr(manager.downloader, "download_crl_groups", fake_download)
    monkeypatch.setattr("compromised_keys.main.ProcessPoolExecutor", ThreadPoolExecutor)
    monkeypatch.setattr(
        "compromised_keys.main.CCADBParser.load_intermediate_scope",
        lambda _path: CCADBScope(1, 1, [{"url": url, "urls": [url], "sha256_fp": inter_fp}]),
    )

    stats = await manager.crl_sync_only(force_backfill_evidence=True)
    assert stats["crl_verified_count"] == 1
    assert stats["evidence_backfilled"] == 1
    assert stats["crl_evidence_captured"] == 1
    assert stats["crl_signature_rejected"] == 0

    rec = dm.get_record_by_serial_and_issuer(
        pki["leaf_serial_hex"], pki["inter_cert"].subject.rfc4514_string()
    )
    assert rec["crl_verification_status"] == "verified_ccadb_ca"
    assert rec["evidence_crl_sha256"] == crl_sha
    assert rec["evidence_ca_cert_sha256"] == inter_fp
    assert rec["evidence_crl_number"] == "42"
    assert rec["first_revocation_date"] == "2025-05-01T00:00:00+00:00"

    # Pack into ZIP bundle and dry-run + mocked IA upload!
    manifests = pack_evidence_bundles(dm, str(evidence_dir), date_label="2026-12-02")
    assert len(manifests) == 1
    assert manifests[0]["crl_count"] == 1
    bundle_zip = evidence_dir / "bundles" / manifests[0]["bundle"]
    with zipfile.ZipFile(bundle_zip) as zf:
        member = f"{crl_sha[:2]}/{crl_sha}.crl"
        assert zf.read(member) == pki["crl_der"]

    uploaded_calls = []

    class _FakeResp:
        status_code = 200
        text = "ok"

    class _FakeIASession:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return None

        def put(self, put_url, data, headers, timeout):
            uploaded_calls.append((put_url, headers))
            return _FakeResp()

    monkeypatch.setattr(
        "compromised_keys.evidence_archive.requests.Session", lambda: _FakeIASession()
    )
    ia_summary = upload_evidence_to_internet_archive(
        dm,
        str(evidence_dir),
        item_prefix="test-evidence",
        access_key="ak",
        secret_key="sk",
    )
    assert ia_summary["uploaded_bundles"] == 1
    assert ia_summary["updated_records"] == 1
    assert len(uploaded_calls) == 2
    assert uploaded_calls[0][1]["x-archive-queue-derive"] == "0"
    assert uploaded_calls[0][1]["Authorization"] == "LOW ak:sk"
    with sqlite3.connect(db_path) as conn:
        uri = conn.execute(
            "SELECT archive_uri FROM crl_evidence WHERE crl_sha256 = ?", (crl_sha,)
        ).fetchone()[0]
    assert uri == (
        f"https://archive.org/download/test-evidence-2026-12/"
        f"evidence-2026-12-02-part01.zip/{crl_sha[:2]}/{crl_sha}.crl"
    )


def test_ia_upload_headers_and_multipart_cap(tmp_path):
    evidence_dir = tmp_path / "evidence"
    staging_dir = evidence_dir / "staging"
    db_path = tmp_path / "test.db"
    dm = DataManager(str(db_path))

    # Stage 3 tiny CRLs to verify volume-capped multi-part splitting.
    digests = []
    for idx in range(3):
        payload = (f"crl-{idx}-" * 20).encode("ascii")
        digest = hashlib.sha256(payload).hexdigest()
        digests.append(digest)
        crl_file = staging_dir / digest[:2] / f"{digest}.crl"
        crl_file.parent.mkdir(parents=True, exist_ok=True)
        crl_file.write_bytes(payload)
        with dm._connect() as conn:
            conn.execute(
                """
                INSERT INTO crl_evidence (
                    crl_sha256, url, issuer, aki, this_update, next_update, crl_number,
                    ca_cert_sha256, verification_status, chain_trusted, fetched_at, size_bytes,
                    key_compromise_count, new_records_count, backfilled_records_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    f"https://example.test/{idx}.crl",
                    "CN=Test",
                    "aa",
                    "2026-12-20T00:00:00+00:00",
                    "2026-12-27T00:00:00+00:00",
                    str(idx),
                    "bb",
                    "verified_ccadb_ca",
                    1,
                    f"2026-12-20T00:0{idx}:00+00:00",
                    len(payload),
                    1,
                    1,
                    0,
                ),
            )
            conn.execute(
                """
                INSERT INTO revoked_certs (
                    serial_number, issuer, revocation_date, evidence_crl_sha256
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    f"0{idx}",
                    "CN=Test",
                    "2026-12-20T00:00:00+00:00",
                    digest,
                ),
            )
            conn.commit()

    manifests = pack_evidence_bundles(
        dm,
        str(evidence_dir),
        date_label="2026-12-20",
        max_bundle_bytes=150,
    )
    assert len(manifests) == 3
    assert [m["bundle"] for m in manifests] == [
        "evidence-2026-12-20-part01.zip",
        "evidence-2026-12-20-part02.zip",
        "evidence-2026-12-20-part03.zip",
    ]

    bundle_path = evidence_dir / "bundles" / manifests[0]["bundle"]
    captured = []

    class _Resp:
        def __init__(self, status_code, payload=None, text="ok", headers=None):
            self.status_code = status_code
            self._payload = payload
            self.text = text
            self.headers = headers or {}

        def json(self):
            return self._payload

    class _Session:
        def get(self, url, **_kwargs):
            if "check_limit" in (_kwargs.get("params") or {}):
                return _Resp(200, {"over_limit": 0})
            return _Resp(200, {"result": []})

        def put(self, url, data, headers, timeout):
            captured.append((url, headers, timeout))
            return _Resp(200)

    url = _upload_file_to_ia(
        _Session(),
        "test-bucket-2026-12",
        bundle_path,
        access_key="ak-secret",
        secret_key="sk-secret",
    )
    assert url == "https://archive.org/download/test-bucket-2026-12/evidence-2026-12-20-part01.zip"
    assert len(captured) == 1
    _put_url, headers, timeout = captured[0]
    assert headers["User-Agent"] == IA_USER_AGENT
    assert headers["Connection"] == "close"
    assert headers["x-archive-size-hint"] == str(bundle_path.stat().st_size)
    assert headers["x-archive-queue-derive"] == "0"
    assert headers["Content-MD5"]
    assert timeout == (30, 1800)


def test_wait_for_ia_capacity_polls_and_redacts_access_key(monkeypatch, caplog):
    responses = iter(
        [
            {"over_limit": 1, "detail": {"tasks_queued": 120, "tasks_limit": 100}},
            {"over_limit": 0},
        ]
    )
    sleeps = []
    monkeypatch.setattr("compromised_keys.evidence_archive.time.sleep", sleeps.append)

    class _Resp:
        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class _Session:
        def get(self, _url, **_kwargs):
            return _Resp(next(responses))

    with caplog.at_level("WARNING"):
        _wait_for_ia_capacity(
            _Session(),
            "test-bucket",
            "SUPER-SECRET-ACCESS-KEY",
            max_wait_seconds=600,
            base_delay=30,
            max_delay=120,
        )
    assert sleeps == [30]
    assert "over_limit" in caplog.text
    assert "SUPER-SECRET-ACCESS-KEY" not in caplog.text


def test_ia_upload_honors_retry_after_on_503_slowdown(monkeypatch, tmp_path):
    target = tmp_path / "bundle.zip"
    target.write_bytes(b"zip-content")
    sleeps = []
    monkeypatch.setattr("compromised_keys.evidence_archive.time.sleep", sleeps.append)

    class _Resp:
        def __init__(self, status_code, payload=None, text="", headers=None):
            self.status_code = status_code
            self._payload = payload
            self.text = text
            self.headers = headers or {}

        def json(self):
            return self._payload

    puts = iter(
        [
            _Resp(
                503,
                text="<Error><Code>SlowDown</Code></Error>",
                headers={"Retry-After": "95"},
            ),
            _Resp(200, text="ok"),
        ]
    )

    class _Session:
        def get(self, _url, **_kwargs):
            if "check_limit" in (_kwargs.get("params") or {}):
                return _Resp(200, {"over_limit": 0})
            return _Resp(200, {"result": []})

        def put(self, _url, **_kwargs):
            return next(puts)

    result = _upload_file_to_ia(
        _Session(),
        "test-bucket",
        target,
        access_key="ak",
        secret_key="sk",
        max_attempts=3,
        base_delay=30,
        max_delay=300,
        capacity_wait_seconds=60,
    )
    assert result == "https://archive.org/download/test-bucket/bundle.zip"
    assert sleeps == [95]


def test_ia_upload_idempotent_precheck_and_disconnect_recovery(tmp_path):
    import requests as _requests

    target = tmp_path / "bundle.zip"
    data = b"verified-zip-data"
    target.write_bytes(data)
    md5_hex = hashlib.md5(data).hexdigest()

    # 1. Pre-upload metadata check finds exact name + md5 -> skips PUT entirely.
    class _AlreadyPresentSession:
        def get(self, url, **_kwargs):
            assert "/metadata/test-bucket/files" in url

            class _Resp:
                status_code = 200

                def json(self):
                    return {"result": [{"name": "bundle.zip", "md5": md5_hex}]}

            return _Resp()

        def put(self, *_a, **_kw):
            raise AssertionError("PUT must be skipped when matching MD5 already exists")

    assert (
        _upload_file_to_ia(
            _AlreadyPresentSession(),
            "test-bucket",
            target,
            access_key="ak",
            secret_key="sk",
        )
        == "https://archive.org/download/test-bucket/bundle.zip"
    )

    # 2. Mid-stream RemoteDisconnected after IA accepted payload -> metadata confirms without retry.
    meta_calls = 0

    class _DisconnectThenConfirmSession:
        def get(self, url, **_kwargs):
            nonlocal meta_calls
            if "check_limit" in (_kwargs.get("params") or {}):

                class _CapResp:
                    status_code = 200

                    def json(self):
                        return {"over_limit": 0}

                return _CapResp()
            meta_calls += 1
            result = [{"name": "bundle.zip", "md5": md5_hex}] if meta_calls >= 2 else []

            class _MetaResp:
                status_code = 200

                def json(self):
                    return {"result": result}

            return _MetaResp()

        def put(self, *_a, **_kw):
            raise _requests.ConnectionError("RemoteDisconnected")

    assert (
        _upload_file_to_ia(
            _DisconnectThenConfirmSession(),
            "test-bucket",
            target,
            access_key="ak",
            secret_key="sk",
            max_attempts=1,
        )
        == "https://archive.org/download/test-bucket/bundle.zip"
    )
    assert meta_calls == 2


def test_wait_for_ia_capacity_logs_total_global_queue_fields(monkeypatch, caplog):
    responses = iter(
        [
            {"over_limit": 1, "detail": {"total_tasks_queued": 11999, "total_global_limit": 11999}},
            {"over_limit": 0},
        ]
    )
    monkeypatch.setattr("compromised_keys.evidence_archive.time.sleep", lambda _s: None)

    class _Resp:
        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class _Session:
        def get(self, _url, **_kwargs):
            return _Resp(next(responses))

    with caplog.at_level("WARNING"):
        _wait_for_ia_capacity(
            _Session(),
            "test-bucket",
            "AK-HIDDEN",
            max_wait_seconds=600,
            base_delay=15,
            max_delay=60,
        )
    assert "tasks_queued=11999" in caplog.text
    assert "tasks_limit=11999" in caplog.text
    assert "AK-HIDDEN" not in caplog.text


def test_ia_relay_stage_upload_record_and_security_guards(monkeypatch, tmp_path):
    evidence_dir = tmp_path / "evidence"
    staging_dir = evidence_dir / "staging"
    relay_dir = tmp_path / "relay"
    result_file = tmp_path / "archived_results.json"
    db_path = tmp_path / "test.db"
    dm = DataManager(str(db_path))

    digests = []
    for idx in range(2):
        payload = (f"relay-crl-{idx}-" * 20).encode("ascii")
        digest = hashlib.sha256(payload).hexdigest()
        digests.append(digest)
        crl_file = staging_dir / digest[:2] / f"{digest}.crl"
        crl_file.parent.mkdir(parents=True, exist_ok=True)
        crl_file.write_bytes(payload)
        with dm._connect() as conn:
            conn.execute(
                """
                INSERT INTO crl_evidence (
                    crl_sha256, url, issuer, aki, this_update, next_update, crl_number,
                    ca_cert_sha256, verification_status, chain_trusted, fetched_at, size_bytes,
                    key_compromise_count, new_records_count, backfilled_records_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    f"https://example.test/r{idx}.crl",
                    "CN=RelayCA",
                    "cc",
                    "2026-12-20T00:00:00+00:00",
                    "2026-12-27T00:00:00+00:00",
                    str(idx),
                    "dd",
                    "verified_ccadb_ca",
                    1,
                    f"2026-12-20T01:0{idx}:00+00:00",
                    len(payload),
                    1,
                    1,
                    0,
                ),
            )
            conn.execute(
                """
                INSERT INTO revoked_certs (
                    serial_number, issuer, revocation_date, evidence_crl_sha256
                ) VALUES (?, ?, ?, ?)
                """,
                (f"1{idx}", "CN=RelayCA", "2026-12-20T00:00:00+00:00", digest),
            )
            conn.commit()

    manifests = pack_evidence_bundles(
        dm, str(evidence_dir), date_label="2026-12-20", max_bundle_bytes=150
    )
    assert len(manifests) == 2

    # Security guard: reject staging directly into the local bundles directory (even via symlink).
    with pytest.raises(ValueError, match="must be distinct"):
        stage_pending_bundles_for_upload(
            dm, str(evidence_dir), out_dir=str(evidence_dir / "bundles")
        )
    bundles_symlink = tmp_path / "bundles_link"
    bundles_symlink.symlink_to(evidence_dir / "bundles")
    with pytest.raises(ValueError, match="must be distinct"):
        stage_pending_bundles_for_upload(dm, str(evidence_dir), out_dir=str(bundles_symlink))
    assert (evidence_dir / "bundles" / manifests[0]["bundle"]).is_file()

    staged = stage_pending_bundles_for_upload(dm, str(evidence_dir), out_dir=str(relay_dir))
    assert staged["bundle_count"] == 2
    assert (relay_dir / "pending_bundles.json").is_file()
    assert (relay_dir / manifests[0]["bundle"]).is_file()

    # Partial failure on second bundle must still flush first bundle into result_file!
    upload_calls = []

    def _fake_upload_fail_second(_session, item_id, file_path, **_kw):
        upload_calls.append(file_path.name)
        if file_path.name.startswith("evidence-2026-12-20-part02"):
            raise RuntimeError("simulated second bundle failure")
        return f"https://archive.org/download/{item_id}/{file_path.name}"

    monkeypatch.setattr(
        "compromised_keys.evidence_archive._upload_file_to_ia", _fake_upload_fail_second
    )
    with pytest.raises(RuntimeError, match="simulated second bundle failure"):
        upload_staged_bundles_to_internet_archive(
            str(relay_dir),
            item_prefix="test-relay",
            access_key="ak",
            secret_key="sk",
            result_path=str(result_file),
            inter_bundle_delay=0,
        )
    partial = json.loads(result_file.read_text(encoding="utf-8"))
    assert partial["uploaded_bundles"] == 1
    assert partial["bundles"][0]["bundle"] == "evidence-2026-12-20-part01.zip"

    # Full success run updates both bundles.
    monkeypatch.setattr(
        "compromised_keys.evidence_archive._upload_file_to_ia",
        lambda _s, item_id, fp, **_kw: f"https://archive.org/download/{item_id}/{fp.name}",
    )
    uploaded = upload_staged_bundles_to_internet_archive(
        str(relay_dir),
        item_prefix="test-relay",
        access_key="ak",
        secret_key="sk",
        result_path=str(result_file),
        inter_bundle_delay=0,
    )
    assert uploaded["uploaded_bundles"] == 2

    # Security guard: reject invalid URL / fragment / query / traversal / checksum mismatch.
    for bad_url in (
        "https://evil.example/download/evidence-2026-12-20-part01.zip",
        "https://archive.org/download/item#/evidence-2026-12-20-part01.zip",
        "https://archive.org/download/item?x=/evidence-2026-12-20-part01.zip",
        "https://archive.org/download/item/other/evidence-2026-12-20-part01.zip",
    ):
        bad_url_file = tmp_path / "bad_url.json"
        bad_url_file.write_text(
            json.dumps(
                {
                    "dry_run": False,
                    "bundles": [
                        {
                            "bundle": "evidence-2026-12-20-part01.zip",
                            "bundle_sha256": manifests[0]["bundle_sha256"],
                            "url": bad_url,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="Invalid Internet Archive bundle URL"):
            record_archived_bundles(dm, str(bad_url_file), str(evidence_dir))

    bad_sha_file = tmp_path / "bad_sha.json"
    bad_sha_file.write_text(
        json.dumps(
            {
                "dry_run": False,
                "bundles": [
                    {
                        "bundle": "evidence-2026-12-20-part01.zip",
                        "bundle_sha256": "0" * 64,
                        "url": "https://archive.org/download/test-relay-2026-12/evidence-2026-12-20-part01.zip",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="checksum mismatch"):
        record_archived_bundles(dm, str(bad_sha_file), str(evidence_dir))

    # Happy-path recording writes exact archive URIs from local trusted manifests.
    rec = record_archived_bundles(dm, str(result_file), str(evidence_dir))
    assert rec["recorded_bundles"] == 2
    assert rec["updated_records"] == 2
    with sqlite3.connect(db_path) as conn:
        uris = [
            row[0]
            for row in conn.execute("SELECT archive_uri FROM crl_evidence ORDER BY crl_number")
        ]
    assert uris == [
        f"https://archive.org/download/test-relay-2026-12/evidence-2026-12-20-part01.zip/{digests[0][:2]}/{digests[0]}.crl",
        f"https://archive.org/download/test-relay-2026-12/evidence-2026-12-20-part02.zip/{digests[1][:2]}/{digests[1]}.crl",
    ]


def test_repack_oversized_pending_bundles_lossless_and_safe(tmp_path):
    evidence_dir = tmp_path / "evidence"
    staging_dir = evidence_dir / "staging"
    db_path = tmp_path / "test.db"
    dm = DataManager(str(db_path))

    # Build one 3-CRL oversized pending bundle + one already-archived bundle.
    pending_digests = []
    for idx in range(3):
        payload = (f"big-crl-{idx}-" * 20).encode("ascii")
        digest = hashlib.sha256(payload).hexdigest()
        pending_digests.append(digest)
        p = staging_dir / digest[:2] / f"{digest}.crl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(payload)
        with dm._connect() as conn:
            conn.execute(
                """
                INSERT INTO crl_evidence (
                    crl_sha256, url, issuer, aki, this_update, next_update, crl_number,
                    ca_cert_sha256, verification_status, chain_trusted, fetched_at, size_bytes,
                    key_compromise_count, new_records_count, backfilled_records_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    f"https://example.test/b{idx}.crl",
                    "CN=BigCA",
                    "aa",
                    "2026-12-20T00:00:00+00:00",
                    "2026-12-27T00:00:00+00:00",
                    str(idx),
                    "bb",
                    "verified_ccadb_ca",
                    1,
                    f"2026-12-20T00:0{idx}:00+00:00",
                    len(payload),
                    1,
                    1,
                    0,
                ),
            )
            conn.execute(
                """
                INSERT INTO revoked_certs (
                    serial_number, issuer, revocation_date, evidence_crl_sha256
                ) VALUES (?, ?, ?, ?)
                """,
                (f"2{idx}", "CN=BigCA", "2026-12-20T00:00:00+00:00", digest),
            )
            conn.commit()

    # Pack initially with a huge cap so all 3 land in evidence-2026-12-20-part01.zip.
    initial = pack_evidence_bundles(
        dm,
        str(evidence_dir),
        date_label="2026-12-20",
        max_bundle_bytes=10 * 1024 * 1024,
        remove_staged=True,
    )
    assert len(initial) == 1
    old_zip = evidence_dir / "bundles" / "evidence-2026-12-20-part01.zip"
    old_manifest = evidence_dir / "bundles" / "evidence-2026-12-20-part01.manifest.json"
    assert old_zip.is_file()

    # Repack with a tight cap (250 bytes -> 3 separate parts).
    repacked = repack_oversized_pending_bundles(dm, str(evidence_dir), max_bundle_bytes=250)
    assert [m["bundle"] for m in repacked] == [
        "evidence-2026-12-20-part02.zip",
        "evidence-2026-12-20-part03.zip",
        "evidence-2026-12-20-part04.zip",
    ]
    assert not old_zip.exists()
    assert not old_manifest.exists()
    for manifest in repacked:
        zpath = evidence_dir / "bundles" / manifest["bundle"]
        with zipfile.ZipFile(zpath, "r") as zf:
            assert zf.testzip() is None
            assert len(zf.namelist()) == 1

    with sqlite3.connect(db_path) as conn:
        mapping = dict(
            conn.execute("SELECT crl_sha256, archive_bundle FROM crl_evidence").fetchall()
        )
    assert mapping == {
        pending_digests[0]: "evidence-2026-12-20-part02.zip",
        pending_digests[1]: "evidence-2026-12-20-part03.zip",
        pending_digests[2]: "evidence-2026-12-20-part04.zip",
    }

    # Re-running repack is a no-op because each part now fits within max_bundle_bytes.
    assert repack_oversized_pending_bundles(dm, str(evidence_dir), max_bundle_bytes=250) == []

    # Same-date pack after repack gap (part01 deleted, part02..04 exist) must NOT overwrite part02.
    extra_digests = []
    for idx in range(2):
        payload = (f"extra-crl-{idx}-" * 20).encode("ascii")
        digest = hashlib.sha256(payload).hexdigest()
        extra_digests.append(digest)
        p = staging_dir / digest[:2] / f"{digest}.crl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(payload)
        with dm._connect() as conn:
            conn.execute(
                """
                INSERT INTO crl_evidence (
                    crl_sha256, url, issuer, aki, this_update, next_update, crl_number,
                    ca_cert_sha256, verification_status, chain_trusted, fetched_at, size_bytes,
                    key_compromise_count, new_records_count, backfilled_records_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    f"https://example.test/e{idx}.crl",
                    "CN=ExtraCA",
                    "aa",
                    "2026-12-20T00:00:00+00:00",
                    "2026-12-27T00:00:00+00:00",
                    f"1{idx}",
                    "bb",
                    "verified_ccadb_ca",
                    1,
                    f"2026-12-20T02:0{idx}:00+00:00",
                    len(payload),
                    1,
                    1,
                    0,
                ),
            )
            conn.execute(
                """
                INSERT INTO revoked_certs (
                    serial_number, issuer, revocation_date, evidence_crl_sha256
                ) VALUES (?, ?, ?, ?)
                """,
                (f"3{idx}", "CN=ExtraCA", "2026-12-20T00:00:00+00:00", digest),
            )
            conn.commit()
    new_parts = pack_evidence_bundles(
        dm, str(evidence_dir), date_label="2026-12-20", max_bundle_bytes=250, remove_staged=True
    )
    assert [m["bundle"] for m in new_parts] == [
        "evidence-2026-12-20-part01.zip",
        "evidence-2026-12-20-part05.zip",
    ]
    assert (evidence_dir / "bundles" / "evidence-2026-12-20-part02.zip").is_file()

    # Already-archived oversized multi-entry bundle (archive_uri IS NOT NULL) must never be repacked.
    arch_digests = []
    for idx in range(2):
        payload = (f"arch-crl-{idx}-" * 20).encode("ascii")
        digest = hashlib.sha256(payload).hexdigest()
        arch_digests.append(digest)
        p = staging_dir / digest[:2] / f"{digest}.crl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(payload)
        with dm._connect() as conn:
            conn.execute(
                """
                INSERT INTO crl_evidence (
                    crl_sha256, url, issuer, aki, this_update, next_update, crl_number,
                    ca_cert_sha256, verification_status, chain_trusted, fetched_at, size_bytes,
                    key_compromise_count, new_records_count, backfilled_records_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    f"https://example.test/a{idx}.crl",
                    "CN=ArchCA",
                    "aa",
                    "2026-12-19T00:00:00+00:00",
                    "2026-12-26T00:00:00+00:00",
                    f"2{idx}",
                    "bb",
                    "verified_ccadb_ca",
                    1,
                    f"2026-12-19T00:0{idx}:00+00:00",
                    len(payload),
                    1,
                    1,
                    0,
                ),
            )
            conn.execute(
                """
                INSERT INTO revoked_certs (
                    serial_number, issuer, revocation_date, evidence_crl_sha256
                ) VALUES (?, ?, ?, ?)
                """,
                (f"4{idx}", "CN=ArchCA", "2026-12-19T00:00:00+00:00", digest),
            )
            conn.commit()
    arch_bundle = pack_evidence_bundles(
        dm,
        str(evidence_dir),
        date_label="2026-12-19",
        max_bundle_bytes=10 * 1024 * 1024,
        remove_staged=True,
    )
    assert len(arch_bundle) == 1
    assert arch_bundle[0]["crl_count"] == 2
    arch_zip = evidence_dir / "bundles" / arch_bundle[0]["bundle"]
    with dm._connect() as conn:
        conn.execute(
            "UPDATE crl_evidence SET archive_uri = ? WHERE crl_sha256 = ?",
            (f"https://archive.org/download/x/{arch_bundle[0]['bundle']}/m.crl", arch_digests[0]),
        )
        conn.commit()
    assert repack_oversized_pending_bundles(dm, str(evidence_dir), max_bundle_bytes=10) == []
    assert arch_zip.is_file()
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT archive_bundle FROM crl_evidence WHERE crl_sha256 IN (?, ?)",
            (arch_digests[0], arch_digests[1]),
        ).fetchall()
    assert [r[0] for r in rows] == [arch_bundle[0]["bundle"], arch_bundle[0]["bundle"]]


def test_ia_upload_retries_transient_badcontent_and_rejects_other_400(monkeypatch, tmp_path):
    target = tmp_path / "bundle.zip"
    target.write_bytes(b"zip-bytes")
    monkeypatch.setattr("compromised_keys.evidence_archive.time.sleep", lambda _s: None)

    class _Resp:
        def __init__(self, status_code, payload=None, text=""):
            self.status_code = status_code
            self._payload = payload
            self.text = text
            self.headers = {}

        def json(self):
            return self._payload

    # 1. Transient BadContent (error checking archive file) succeeds on 3rd attempt.
    outcomes = iter(
        [
            _Resp(
                400,
                text="<Error><Code>BadContent</Code><Resource>error checking archive file</Resource></Error>",
            ),
            _Resp(
                400,
                text="<Error><Code>BadContent</Code><Resource>error checking archive file</Resource></Error>",
            ),
            _Resp(200, text="ok"),
        ]
    )

    class _Session:
        def __init__(self, seq):
            self._seq = seq

        def get(self, _url, **_kwargs):
            if "check_limit" in (_kwargs.get("params") or {}):
                return _Resp(200, {"over_limit": 0})
            return _Resp(200, {"result": []})

        def put(self, _url, **_kwargs):
            return next(self._seq)

    assert (
        _upload_file_to_ia(
            _Session(outcomes),
            "test-bucket",
            target,
            access_key="ak",
            secret_key="sk",
            max_attempts=5,
            base_delay=1,
            max_delay=5,
        )
        == "https://archive.org/download/test-bucket/bundle.zip"
    )

    # 2. Persistent BadContent stops after 3 failures.
    persistent = iter(
        [
            _Resp(
                400,
                text="<Error><Code>BadContent</Code><Resource>error checking archive file</Resource></Error>",
            )
            for _ in range(5)
        ]
    )
    with pytest.raises(RuntimeError, match=r"BadContent HTTP 400 \(3/3\)"):
        _upload_file_to_ia(
            _Session(persistent),
            "test-bucket",
            target,
            access_key="ak",
            secret_key="sk",
            max_attempts=5,
            base_delay=1,
            max_delay=5,
        )

    # 3. Other HTTP 400 fails immediately without retrying.
    calls = 0

    class _Other400Session:
        def get(self, _url, **_kwargs):
            if "check_limit" in (_kwargs.get("params") or {}):
                return _Resp(200, {"over_limit": 0})
            return _Resp(200, {"result": []})

        def put(self, _url, **_kwargs):
            nonlocal calls
            calls += 1
            return _Resp(400, text="<Error><Code>InvalidRequest</Code></Error>")

    with pytest.raises(RuntimeError, match="rejected HTTP 400"):
        _upload_file_to_ia(
            _Other400Session(),
            "test-bucket",
            target,
            access_key="ak",
            secret_key="sk",
            max_attempts=5,
            base_delay=1,
            max_delay=5,
        )
    assert calls == 1


def test_upload_staged_bundles_continues_past_single_bundle_failure(monkeypatch, tmp_path):
    relay_dir = tmp_path / "relay"
    relay_dir.mkdir()
    result_file = tmp_path / "archived_results.json"

    for part in (1, 2, 3):
        name = f"evidence-2026-12-22-part0{part}.zip"
        mname = name.replace(".zip", ".manifest.json")
        zpath = relay_dir / name
        zpath.write_bytes(f"zip-{part}".encode("ascii"))
        digest = hashlib.sha256(zpath.read_bytes()).hexdigest()
        (relay_dir / mname).write_text(
            json.dumps(
                {
                    "bundle": name,
                    "bundle_sha256": digest,
                    "crl_count": 1,
                    "entries": [
                        {"crl_sha256": digest, "member_path": f"{digest[:2]}/{digest}.crl"}
                    ],
                }
            ),
            encoding="utf-8",
        )

    def _fake_upload(_session, item_id, file_path, **_kw):
        if file_path.name.startswith("evidence-2026-12-22-part01"):
            raise RuntimeError("BadContent on part01")
        return f"https://archive.org/download/{item_id}/{file_path.name}"

    monkeypatch.setattr("compromised_keys.evidence_archive._upload_file_to_ia", _fake_upload)
    with pytest.raises(RuntimeError, match="1 bundle\\(s\\) failed to upload"):
        upload_staged_bundles_to_internet_archive(
            str(relay_dir),
            item_prefix="test-cont",
            access_key="ak",
            secret_key="sk",
            result_path=str(result_file),
            inter_bundle_delay=0,
        )
    saved = json.loads(result_file.read_text(encoding="utf-8"))
    assert saved["uploaded_bundles"] == 2
    assert [b["bundle"] for b in saved["bundles"]] == [
        "evidence-2026-12-22-part02.zip",
        "evidence-2026-12-22-part03.zip",
    ]
    assert [b["bundle"] for b in saved["failed_bundles"]] == ["evidence-2026-12-22-part01.zip"]


def test_ed25519_fingerprint_binary_hash_lookup_and_cli_check(tmp_path, capsys):
    ed_key = ed25519.Ed25519PrivateKey.generate()
    pub = ed_key.public_key()
    key_hash, alg, size = compute_key_hash_from_public_key(pub)
    spki_sha = compute_spki_sha256_from_public_key(pub)
    assert alg == "Ed25519"
    assert size == 256
    assert key_hash == spki_sha

    out_dir = tmp_path / "export"
    exp = Exporter(str(out_dir))
    exp.export_all([{"serial_number": "01", "key_hash": key_hash, "spki_sha256": spki_sha}])
    assert binary_hash_contains(exp.spki_hashes_bin_path, spki_sha) is True
    assert binary_hash_contains(exp.spki_hashes_bin_path, "0" * 64) is False

    pub_pem = tmp_path / "ed25519.pub.pem"
    pub_pem.write_bytes(
        pub.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    with pytest.raises(SystemExit) as err:
        cli.main(["check", "--exact-hashes", str(exp.spki_hashes_bin_path), "--json", str(pub_pem)])
    assert err.value.code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["status"] == "exact_match"
    assert payload[0]["matched_by"] == "spki_sha256"


def test_conditional_http_304_skips_reparse(tmp_path):
    pki = _build_pki()
    dm = DataManager(str(tmp_path / "http304.db"))
    dl = Downloader(
        cache_dir=str(tmp_path / "cache"), max_retries=1, concurrency=1, data_manager=dm
    )
    url = "https://ca.example.test/cond.crl"
    sent_headers = []

    class _Resp:
        def __init__(self, status, body=b"", headers=None):
            self.status = status
            self._body = body
            self.headers = headers or {}
            self.content = self

        async def iter_chunked(self, size):
            if self._body:
                yield self._body

    class _Sess:
        def __init__(self, responses):
            self._it = iter(responses)

        def get(self, _url, **kwargs):
            sent_headers.append(kwargs.get("headers") or {})
            resp = next(self._it)

            @asynccontextmanager
            async def cm():
                yield resp

            return cm()

    sess = _Sess(
        [
            _Resp(
                200,
                pki["crl_der"],
                {"ETag": '"v1"', "Last-Modified": "Mon, 01 Dec 2026 00:00:00 GMT"},
            ),
            _Resp(304, b"", {"ETag": '"v1"'}),
        ]
    )

    async def run():
        first = await dl._download_crl_with_retry(sess, url, asyncio.Semaphore(1))
        assert first is not None and first[1] is True
        crl_hash = hashlib.sha256(pki["crl_der"]).hexdigest()
        dm.save_revoked_certs([], crl_hash=crl_hash)
        cache_state = dm.get_crl_cache_state()
        second = await dl._download_crl_with_retry(
            sess, url, asyncio.Semaphore(1), cache_state=cache_state
        )
        return second

    second = asyncio.run(run())
    assert second is not None and second[1] is False
    assert sent_headers[1]["If-None-Match"] == '"v1"'
    assert sent_headers[1]["If-Modified-Since"] == "Mon, 01 Dec 2026 00:00:00 GMT"


def test_prepare_and_restore_release_succeeds_from_wal_database(tmp_path):
    from compromised_keys.release_assets import prepare_release, restore_release
    from compromised_keys.release_publish import stage_release, verify_assets

    db_path = tmp_path / "wal_source.db"
    dm = DataManager(str(db_path))
    dm.enable_wal()
    dm.save_revoked_certs(
        [{"serial_number": "01", "issuer": "CN=WAL Test", "revocation_date": "2026-12-01"}]
    )

    export_dir = tmp_path / "exports"
    export_dir.mkdir()
    version = Exporter(str(export_dir)).export_all(
        dm.iter_all_compromised_keys(), crl_evidence=dm.iter_crl_evidence()
    )
    stats = dm.get_db_stats()
    report = {
        "run_id": "wal-run-1",
        "release": {"status": "ready"},
        "database": stats,
        "database_before": stats,
        "stages": {"export": {"status": "ok", "version": version}},
    }
    dm.start_sync_run("wal-run-1")
    dm.finish_sync_run("wal-run-1", "ready", report)

    release_dir = tmp_path / "release"
    prepare_release(db_path, export_dir, release_dir, report)
    verify_assets(release_dir)
    staged_tag = stage_release(release_dir, tmp_path / "retained", "a" * 40, "example/keys")
    assert staged_tag == version
    restored = tmp_path / "restored.db"
    restore_release(release_dir, restored)
    with sqlite3.connect(restored) as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        count = conn.execute("SELECT count(*) FROM revoked_certs").fetchone()[0]
    assert mode.lower() == "delete"
    assert count == 1


def test_ca_store_handles_malformed_certificate_extensions():
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Malformed Ext Legacy CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(9001)
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            # Invalid DER inside CertificatePolicies triggers ValueError on lazy cert.extensions load.
            x509.UnrecognizedExtension(ExtensionOID.CERTIFICATE_POLICIES, b"\xff\x00"),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_der = ca_cert.public_bytes(serialization.Encoding.DER)
    ca_fp = ca_cert.fingerprint(hashes.SHA256()).hex()

    with pytest.raises(ValueError):
        _ = ca_cert.extensions

    assert _cert_ski_hex(ca_cert) is None
    assert _cert_aki_hex(ca_cert) is None
    assert _cert_can_sign_crl(ca_cert) is True

    pki = _build_pki()
    root_fp = pki["root_cert"].fingerprint(hashes.SHA256()).hex()
    root_der = pki["root_cert"].public_bytes(serialization.Encoding.DER)
    rows = [
        {
            "SHA-256 Fingerprint": ca_fp,
            "Salesforce Record ID": "malformed-1",
            "CA Owner": "Legacy Owner",
            "Certificate Name": "Malformed Ext Legacy CA",
            "Certificate Record Type": "Root Certificate",
            "Parent SHA-256 Fingerprint": "",
            "TLS Capable": "True",
            "Mozilla Status": "Included",
        },
        {
            "SHA-256 Fingerprint": root_fp,
            "Salesforce Record ID": "root-1",
            "CA Owner": "Test CA",
            "Certificate Name": "Test Root CA",
            "Certificate Record Type": "Root Certificate",
            "Parent SHA-256 Fingerprint": "",
            "TLS Capable": "True",
            "Mozilla Status": "Included",
        },
    ]
    records = build_ca_certificate_records(rows, {ca_fp: ca_der, root_fp: root_der})
    assert len(records) == 2

    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - timedelta(hours=1))
        .next_update(now + timedelta(days=7))
        .sign(ca_key, hashes.SHA256())
    )
    store = CATrustStore.from_der_records(records)
    assert len(store) == 2
    ver = store.verify_crl(crl)
    assert ver.verified is True
    assert ver.ca_cert_sha256 == ca_fp


def test_ccadb_cache_refreshes_when_new_columns_missing(tmp_path, monkeypatch):
    import csv

    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    stale_csv = cache_dir / "ccadb_api_all_certificate_records.csv"
    stale_csv.write_text(
        "Salesforce Record ID,CA Owner,Certificate Name,SHA-256 Fingerprint,TLS Capable,"
        "Certificate Record Type,JSON Array of All Full CRL URLs,JSON Array of Partitioned CRLs\n"
        'id1,Owner,Cert,abcd,True,Intermediate Certificate,["https://ca.example.test/crl"],[]\n',
        encoding="utf-8",
    )

    dl = Downloader(cache_dir=str(cache_dir))

    sample_record = {
        "CertificateInformation": {
            "CCADBUniqueID": "001",
            "CAOwner": "Test CA",
            "CertificateName": "Test Inter",
            "CertificateRecordType": "Intermediate Certificate",
        },
        "CertificateData": {
            "SHA256Fingerprint": "AA" * 32,
            "ParentSHA256Fingerprint": "BB" * 32,
            "TechnicallyConstrained": False,
        },
        "PertainingToCertificatesIssued": {
            "JSONArrayOfAllFullCRLURLs": ["https://ca.example.test/new.crl"],
            "JSONArrayOfPartitionedCRLs": [],
        },
        "Capabilities": {
            "TLSCapable": "True",
            "SMIMECapable": "False",
            "CodeSigningCapable": "False",
        },
        "RootStoreStatus": {"MozillaStatus": "Included"},
        "RevocationInformation": {"RevocationStatus": "Not Revoked"},
    }

    calls = []

    def fake_partition(_session, _url, decade):
        calls.append(decade)
        return [sample_record] if decade == 2020 else []

    monkeypatch.setattr(dl, "_download_ccadb_partition", fake_partition)

    refreshed_path = dl.download_ccadb_records()
    assert refreshed_path == str(stale_csv)
    assert len(calls) > 0
    with open(refreshed_path, newline="", encoding="utf-8-sig") as handle:
        headers = next(csv.reader(handle))
    assert "Parent SHA-256 Fingerprint" in headers
    assert "Mozilla Status" in headers


def test_crl_sync_reports_ca_trust_store_error_on_degradation(tmp_path, monkeypatch):
    import csv

    from compromised_keys.downloader import CCADB_CACHE_FIELDS

    db_path = tmp_path / "sync.db"
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    csv_path = cache_dir / "ccadb_api_all_certificate_records.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CCADB_CACHE_FIELDS)
        writer.writeheader()
        writer.writerow(
            {
                "Salesforce Record ID": "001",
                "CA Owner": "Test CA",
                "Certificate Name": "Test Inter",
                "SHA-256 Fingerprint": "aa" * 32,
                "Parent SHA-256 Fingerprint": "",
                "TLS Capable": "True",
                "SMIME Capable": "False",
                "Code Signing Capable": "False",
                "Technically Constrained": "False",
                "Mozilla Status": "Included",
                "Chrome Status": "",
                "Apple Status": "",
                "Microsoft Status": "",
                "Revocation Status": "",
                "Certificate Record Type": "Intermediate Certificate",
                "JSON Array of All Full CRL URLs": '["https://ca.example.test/test.crl"]',
                "JSON Array of Partitioned CRLs": "[]",
            }
        )

    monkeypatch.setattr("compromised_keys.config.DB_PATH", str(db_path))
    monkeypatch.setattr("compromised_keys.config.CACHE_DIR", str(cache_dir))

    mgr = CompromisedKeysManager(evidence_dir=str(tmp_path / "evidence"))
    monkeypatch.setattr(mgr.downloader, "download_ccadb_records", lambda: str(csv_path))

    def boom():
        raise RuntimeError("ccadb pem fetch unavailable")

    async def fake_download_groups(_groups, force_reparse=False):
        return []

    monkeypatch.setattr(mgr.downloader, "download_ccadb_pems", boom)
    monkeypatch.setattr(mgr.downloader, "download_crl_groups", fake_download_groups)

    stats = asyncio.run(mgr.crl_sync_only(verify_signatures=True))
    assert stats["ca_certificates_loaded"] == 0
    assert "RuntimeError: ccadb pem fetch unavailable" in stats["ca_trust_store_error"]


def test_within_week_crl_coalescing_preserves_expired_cert_evidence(tmp_path):
    db_path = tmp_path / "coalesce.db"
    evidence_dir = tmp_path / "evidence"
    staging_dir = evidence_dir / "staging"
    dm = DataManager(str(db_path))

    crl1_sha = "11" * 32
    crl2_sha = "22" * 32
    crl3_sha = "33" * 32
    for sha in (crl1_sha, crl2_sha, crl3_sha):
        p = staging_dir / sha[:2] / f"{sha}.crl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(sha.encode("ascii"))
    # Adjust crl_sha256 to match actual sha256 of bytes for pack_evidence_bundles checksum verify
    real_shas = []
    for tag in (b"crl-bytes-1", b"crl-bytes-2", b"crl-bytes-3"):
        digest = hashlib.sha256(tag).hexdigest()
        p = staging_dir / digest[:2] / f"{digest}.crl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(tag)
        real_shas.append(digest)
    crl1_sha, crl2_sha, crl3_sha = real_shas

    def _ev(digest, num):
        return {
            "crl_sha256": digest,
            "url": "https://ca.example.test/crl",
            "issuer": "CN=Coalesce Test CA",
            "aki": "aa" * 20,
            "this_update": f"2026-12-0{num}T00:00:00+00:00",
            "crl_number": str(num),
            "ca_cert_sha256": "cc" * 32,
            "verification_status": "verified_ccadb_ca",
            "chain_trusted": True,
            "fetched_at": f"2026-12-0{num}T01:00:00+00:00",
            "size_bytes": 11,
        }

    # Day 1: CRL 1 observes serials 01 and 02 (serial 01 will expire before Day 2).
    dm.save_revoked_certs(
        [
            {
                "serial_number": "01",
                "issuer": "CN=Coalesce Test CA",
                "revocation_date": "2026-12-01",
            },
            {
                "serial_number": "02",
                "issuer": "CN=Coalesce Test CA",
                "revocation_date": "2026-12-01",
            },
        ],
        crl_evidence=_ev(crl1_sha, 1),
    )

    # Day 2: CRL 2 still contains serial 02 (now plus serial 03), while serial 01 expired & left CRL 2.
    dm.save_revoked_certs(
        [
            {
                "serial_number": "02",
                "issuer": "CN=Coalesce Test CA",
                "revocation_date": "2026-12-01",
            },
            {
                "serial_number": "03",
                "issuer": "CN=Coalesce Test CA",
                "revocation_date": "2026-12-02",
            },
        ],
        crl_evidence=_ev(crl2_sha, 2),
    )

    with sqlite3.connect(db_path) as conn:
        s1_ev = conn.execute(
            "SELECT evidence_crl_sha256 FROM revoked_certs WHERE serial_number='01'"
        ).fetchone()[0]
        s2_ev = conn.execute(
            "SELECT evidence_crl_sha256 FROM revoked_certs WHERE serial_number='02'"
        ).fetchone()[0]
    assert s1_ev == crl1_sha  # Preserved for expired cert!
    assert s2_ev == crl2_sha  # Coalesced to newer same-week CRL!

    # Day 3: CRL 3 contains serials 01 (hypothetically), 02, 03, plus new serial 04 -> supersedes CRL 2.
    dm.save_revoked_certs(
        [
            {
                "serial_number": "01",
                "issuer": "CN=Coalesce Test CA",
                "revocation_date": "2026-12-01",
            },
            {
                "serial_number": "02",
                "issuer": "CN=Coalesce Test CA",
                "revocation_date": "2026-12-01",
            },
            {
                "serial_number": "03",
                "issuer": "CN=Coalesce Test CA",
                "revocation_date": "2026-12-02",
            },
            {
                "serial_number": "04",
                "issuer": "CN=Coalesce Test CA",
                "revocation_date": "2026-12-03",
            },
        ],
        crl_evidence=_ev(crl3_sha, 3),
    )

    manifests = pack_evidence_bundles(
        dm, evidence_dir=str(evidence_dir), date_label="2026-12-03", remove_staged=True
    )
    assert len(manifests) == 1
    # Both CRL 1 and CRL 2 were completely superseded by CRL 3 before weekly pack!
    packed_shas = {e["crl_sha256"] for e in manifests[0]["entries"]}
    assert packed_shas == {crl3_sha}
    assert not (staging_dir / crl1_sha[:2] / f"{crl1_sha}.crl").exists()
    assert not (staging_dir / crl2_sha[:2] / f"{crl2_sha}.crl").exists()

    # Now CRL 4 does NOT include serial 01 (say serial 01 expired after pack); serial 04 coalesces to
    # CRL 4 only if CRL 4 is unpacked, whereas packed CRL 3 stays referenced if anything still points to it.
    crl4_bytes = b"crl-bytes-4"
    crl4_sha = hashlib.sha256(crl4_bytes).hexdigest()
    p4 = staging_dir / crl4_sha[:2] / f"{crl4_sha}.crl"
    p4.parent.mkdir(parents=True, exist_ok=True)
    p4.write_bytes(crl4_bytes)
    dm.save_revoked_certs(
        [
            {
                "serial_number": "02",
                "issuer": "CN=Coalesce Test CA",
                "revocation_date": "2026-12-01",
            },
            {
                "serial_number": "05",
                "issuer": "CN=Coalesce Test CA",
                "revocation_date": "2026-12-04",
            },
        ],
        crl_evidence=_ev(crl4_sha, 4),
    )
    with sqlite3.connect(db_path) as conn:
        s2_after = conn.execute(
            "SELECT evidence_crl_sha256 FROM revoked_certs WHERE serial_number='02'"
        ).fetchone()[0]
    assert s2_after == crl3_sha  # Never overwrites already-packed evidence!


def test_two_stage_checker_bloom_fast_reject_confirm_and_false_positive_clear(
    tmp_path, monkeypatch, capsys
):
    from pybloom_live import BloomFilter

    from compromised_keys.checker import CompromisedKeyChecker

    compromised_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fp_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    clean_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    kh_comp, _, _ = compute_key_hash_from_public_key(compromised_key.public_key())
    spki_comp = compute_spki_sha256_from_public_key(compromised_key.public_key())
    kh_fp, _, _ = compute_key_hash_from_public_key(fp_key.public_key())

    db_path = tmp_path / "compromised_keys.db"
    dm = DataManager(str(db_path))
    crl_sha = "ab" * 32
    dm.save_revoked_certs(
        [
            {
                "serial_number": "0a",
                "issuer": "CN=Checker CA",
                "revocation_date": "2026-12-01",
            }
        ],
        crl_evidence={
            "crl_sha256": crl_sha,
            "url": "https://ca.example.test/crl",
            "issuer": "CN=Checker CA",
            "verification_status": "verified_ccadb_ca",
            "fetched_at": "2026-12-01T00:00:00Z",
            "size_bytes": 123,
        },
    )
    dm.mark_evidence_archived(
        [(crl_sha, f"https://archive.org/download/test/b.zip/{crl_sha[:2]}/{crl_sha}.crl")]
    )
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            UPDATE revoked_certs
            SET public_key = ?, key_hash = ?, spki_sha256 = ?,
                key_algorithm = 'RSA', key_size = 2048
            WHERE serial_number = '0a'
            """,
            (
                compromised_key.public_key()
                .public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                )
                .hex(),
                kh_comp,
                spki_comp,
            ),
        )

    export_dir = tmp_path / "dist"
    export_dir.mkdir()
    exp = Exporter(str(export_dir))
    exp.export_all(dm.iter_all_compromised_keys(), crl_evidence=dm.iter_crl_evidence())

    # Build a properly sized Bloom filter containing kh_comp and injected false-positive kh_fp
    # without overfilling capacity=1 (which would raise false-positive rate for clean_key).
    bf = BloomFilter(capacity=1000, error_rate=0.001)
    bf.add(kh_comp)
    bf.add(kh_fp)
    with open(exp.bf_path, "wb") as stream:
        bf.tofile(stream)

    # Move/copy SQLite alongside BF in export_dir? Or test explicit two-stage & sibling discovery:
    # Auto-discovery from exp.bf_path picks compromised_spki_sha256.bin in export_dir.
    with CompromisedKeyChecker(bf_path=exp.bf_path) as checker:
        assert checker.exact_hashes == exp.spki_hashes_bin_path
        r_clean = checker.check_public_key(clean_key.public_key())
        assert r_clean.status == "not_listed"
        assert r_clean.bloom_hit is False
        assert r_clean.false_positive_cleared is False

        r_fp = checker.check_public_key(fp_key.public_key())
        assert r_fp.status == "not_listed"
        assert r_fp.bloom_hit is True
        assert r_fp.false_positive_cleared is True
        assert r_fp.confirmed is False

        r_hit = checker.check_public_key(compromised_key.public_key())
        assert r_hit.status == "exact_match"
        assert r_hit.bloom_hit is True
        assert r_hit.confirmed is True
        assert r_hit.matched_by == "spki_sha256"

    # Also test BF + exact_db confirmation includes archive_uri + verification metadata.
    with CompromisedKeyChecker(bf_path=exp.bf_path, exact_db=db_path) as db_checker:
        r_db = db_checker.check_public_key(compromised_key.public_key())
        assert r_db.status == "exact_match"
        assert r_db.confirmation_source == "exact_db"
        assert r_db.matches[0]["crl_verification_status"] == "verified_ccadb_ca"
        assert r_db.matches[0]["archive_uri"].startswith("https://archive.org/download/")

        r_db_fp = db_checker.check_public_key(fp_key.public_key())
        assert r_db_fp.status == "not_listed"
        assert r_db_fp.bloom_hit is True
        assert r_db_fp.false_positive_cleared is True

    # Test BF + exact_csv confirmation.
    with CompromisedKeyChecker(bf_path=exp.bf_path, exact_csv=exp.csv_path) as csv_checker:
        r_csv = csv_checker.check_public_key(compromised_key.public_key())
        assert r_csv.status == "exact_match"
        assert r_csv.confirmation_source == "exact_csv"
        assert csv_checker.check_public_key(fp_key.public_key()).false_positive_cleared is True

    # CLI check exits 0 when BF false positive is cleared by auto-discovered exact store.
    fp_pem = tmp_path / "fp.pub.pem"
    fp_pem.write_bytes(
        fp_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    cli.main(["check", "--bf", exp.bf_path, "--json", str(fp_pem)])
    out = json.loads(capsys.readouterr().out)
    assert out[0]["status"] == "not_listed"
    assert out[0]["bloom_hit"] is True
    assert out[0]["false_positive_cleared"] is True


def test_malformed_unrelated_extension_still_enforces_key_usage_and_ct_poison():
    from compromised_keys.crypto_utils import is_precertificate

    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "KU + Poison Fallback CA")])

    def _build_cert(*, crl_sign: bool, with_poison: bool = False):
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(42)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=crl_sign,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.UnrecognizedExtension(ExtensionOID.CERTIFICATE_POLICIES, b"\xff\x00"),
                critical=False,
            )
        )
        if with_poison:
            builder = builder.add_extension(
                x509.UnrecognizedExtension(ExtensionOID.PRECERT_POISON, b"\x05\x00"),
                critical=True,
            )
        return builder.sign(key, hashes.SHA256())

    no_crl_sign_cert = _build_cert(crl_sign=False)
    yes_crl_sign_cert = _build_cert(crl_sign=True)
    poison_cert = _build_cert(crl_sign=False, with_poison=True)

    for c in (no_crl_sign_cert, yes_crl_sign_cert, poison_cert):
        with pytest.raises(ValueError):
            _ = c.extensions

    assert _cert_can_sign_crl(no_crl_sign_cert) is False
    assert _cert_can_sign_crl(yes_crl_sign_cert) is True
    assert is_precertificate(poison_cert) is True
    assert is_precertificate(no_crl_sign_cert) is False

    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(name)
        .last_update(now - timedelta(hours=1))
        .next_update(now + timedelta(days=7))
        .sign(key, hashes.SHA256())
    )
    no_ku_der = no_crl_sign_cert.public_bytes(serialization.Encoding.DER)
    store = CATrustStore.from_der_records(
        [{"sha256_fp": hashlib.sha256(no_ku_der).hexdigest(), "cert_der": no_ku_der}]
    )
    ver = store.verify_crl(crl)
    assert ver.verified is False
    assert ver.status == "missing_crl_sign_ku"


def test_checker_rejects_empty_configuration():
    from compromised_keys.checker import CompromisedKeyChecker

    with pytest.raises(ValueError, match="at least one data source"):
        CompromisedKeyChecker()


def test_checker_reused_rsa_modulus_falls_back_to_csv_when_spki_bin_misses(tmp_path):
    from compromised_keys.checker import CompromisedKeyChecker

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_65537 = priv.public_key()
    n = pub_65537.public_numbers().n
    pub_reused_e17 = rsa.RSAPublicNumbers(e=17, n=n).public_key()

    kh_65537, _, _ = compute_key_hash_from_public_key(pub_65537)
    kh_e17, _, _ = compute_key_hash_from_public_key(pub_reused_e17)
    assert kh_65537 == kh_e17
    spki_65537 = compute_spki_sha256_from_public_key(pub_65537)
    spki_e17 = compute_spki_sha256_from_public_key(pub_reused_e17)
    assert spki_65537 != spki_e17

    out_dir = tmp_path / "dist"
    out_dir.mkdir()
    exp = Exporter(str(out_dir))
    exp.export_all(
        [
            {
                "serial_number": "0b",
                "issuer": "CN=Modulus Reuse Test",
                "key_hash": kh_65537,
                "spki_sha256": spki_65537,
            }
        ]
    )

    with CompromisedKeyChecker(bf_path=exp.bf_path) as checker:
        assert checker.exact_hashes == exp.spki_hashes_bin_path
        assert checker.exact_csv == exp.csv_path
        res = checker.check_public_key(pub_reused_e17)
        assert res.status == "exact_match"
        assert res.bloom_hit is True
        assert res.confirmed is True
        assert res.false_positive_cleared is False
        assert res.matched_by == "key_hash"
        assert res.confirmation_source == "exact_csv"


def test_cmd_export_backfills_spki_metadata_for_migrated_v3_db(tmp_path, monkeypatch):
    pki = _build_pki()
    db_path = tmp_path / "v3_migrated.db"
    _create_legacy_v3_db(db_path, pki["leaf_cert"])
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3

    out_dir = tmp_path / "out"
    monkeypatch.setattr("compromised_keys.config.DB_PATH", str(db_path))
    monkeypatch.setattr("compromised_keys.config.DATA_DIR", str(out_dir))

    cli.main(["export"])

    expected_spki = compute_spki_sha256_from_public_key(pki["leaf_cert"].public_key())
    assert binary_hash_contains(out_dir / "compromised_spki_sha256.bin", expected_spki) is True
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
        assert conn.execute("SELECT spki_sha256 FROM revoked_certs").fetchone()[0] == expected_spki


def test_failed_staging_prevents_coalescing_and_aki_only_update_is_retained(tmp_path):
    db_path = tmp_path / "safe_coalesce.db"
    evidence_dir = tmp_path / "evidence"
    staging_dir = evidence_dir / "staging"
    dm = DataManager(str(db_path))

    crl1_bytes = b"crl-predecessor-1"
    crl1_sha = hashlib.sha256(crl1_bytes).hexdigest()
    p1 = staging_dir / crl1_sha[:2] / f"{crl1_sha}.crl"
    p1.parent.mkdir(parents=True, exist_ok=True)
    p1.write_bytes(crl1_bytes)

    def _ev(digest, num):
        return {
            "crl_sha256": digest,
            "url": "https://ca.example.test/crl",
            "issuer": "CN=Safe Coalesce CA",
            "aki": "aa" * 20,
            "this_update": f"2026-12-0{num}T00:00:00+00:00",
            "crl_number": str(num),
            "ca_cert_sha256": "cc" * 32,
            "verification_status": "verified_ccadb_ca",
            "chain_trusted": True,
            "fetched_at": f"2026-12-0{num}T01:00:00+00:00",
            "size_bytes": 17,
        }

    # Initial capture with missing AKI on serial 01.
    dm.save_revoked_certs(
        [{"serial_number": "01", "issuer": "CN=Safe Coalesce CA", "revocation_date": "2026-12-01"}],
        crl_evidence=_ev(crl1_sha, 1),
    )

    # Replacement CRL 2 adds serial 02 (coalesce target for serial 01), but staging fails.
    crl2_sha = hashlib.sha256(b"crl-replacement-2").hexdigest()
    dm.save_revoked_certs(
        [
            {
                "serial_number": "01",
                "issuer": "CN=Safe Coalesce CA",
                "revocation_date": "2026-12-01",
            },
            {
                "serial_number": "02",
                "issuer": "CN=Safe Coalesce CA",
                "revocation_date": "2026-12-02",
            },
        ],
        crl_evidence=_ev(crl2_sha, 2),
        on_new_evidence=lambda: False,
    )

    with sqlite3.connect(db_path) as conn:
        s1_ev = conn.execute(
            "SELECT evidence_crl_sha256 FROM revoked_certs WHERE serial_number='01'"
        ).fetchone()[0]
        ev_rows = conn.execute("SELECT crl_sha256 FROM crl_evidence").fetchall()
    assert s1_ev == crl1_sha
    assert [r[0] for r in ev_rows] == [crl1_sha]

    # Predecessor stays intact across pruning and packs safely.
    manifests = pack_evidence_bundles(
        dm, evidence_dir=str(evidence_dir), date_label="2026-12-03", remove_staged=False
    )
    assert [e["crl_sha256"] for e in manifests[0]["entries"]] == [crl1_sha]

    # Re-create an unpacked CRL to verify AKI-only updates are never dropped when has_new_evidence=False.
    crl3_sha = hashlib.sha256(b"crl-unpacked-3").hexdigest()
    crl4_sha = hashlib.sha256(b"crl-aki-only-4").hexdigest()
    dm.save_revoked_certs(
        [{"serial_number": "03", "issuer": "CN=Safe Coalesce CA", "revocation_date": "2026-12-03"}],
        crl_evidence=_ev(crl3_sha, 3),
    )
    dm.save_revoked_certs(
        [
            {
                "serial_number": "03",
                "issuer": "CN=Safe Coalesce CA",
                "revocation_date": "2026-12-03",
                "authority_key_identifier": "bb" * 20,
            }
        ],
        crl_evidence=_ev(crl4_sha, 4),
    )
    with sqlite3.connect(db_path) as conn:
        aki, ev_sha = conn.execute(
            "SELECT authority_key_identifier, evidence_crl_sha256 FROM revoked_certs WHERE serial_number='03'"
        ).fetchone()
    assert aki == "bb" * 20
    assert ev_sha == crl3_sha
