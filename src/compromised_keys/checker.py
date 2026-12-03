"""Two-stage compromised-key screener: O(1) Bloom Filter fast-reject + exact confirmation."""

from __future__ import annotations

import csv
import gzip
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pybloom_live import BloomFilter

from compromised_keys.crypto_utils import (
    compute_key_hash_from_public_key,
    compute_spki_sha256_from_public_key,
)
from compromised_keys.exporter import binary_hash_contains


def extract_public_key_from_bytes(raw_bytes: bytes):
    """Load public key from a PEM/DER CSR, X.509 certificate, or SubjectPublicKeyInfo."""
    if (
        b"-----BEGIN CERTIFICATE REQUEST-----" in raw_bytes
        or b"-----BEGIN NEW CERTIFICATE REQUEST-----" in raw_bytes
    ):
        csr = x509.load_pem_x509_csr(raw_bytes)
        if not csr.is_signature_valid:
            raise ValueError("CSR signature is invalid")
        return csr.public_key()
    if b"-----BEGIN CERTIFICATE-----" in raw_bytes:
        return x509.load_pem_x509_certificate(raw_bytes).public_key()
    if b"-----BEGIN PUBLIC KEY-----" in raw_bytes or b"-----BEGIN RSA PUBLIC KEY-----" in raw_bytes:
        return serialization.load_pem_public_key(raw_bytes)
    try:
        return x509.load_der_x509_certificate(raw_bytes).public_key()
    except ValueError:
        pass
    try:
        csr = x509.load_der_x509_csr(raw_bytes)
        if not csr.is_signature_valid:
            raise ValueError("CSR signature is invalid")
        return csr.public_key()
    except ValueError:
        return serialization.load_der_public_key(raw_bytes)


@dataclass(frozen=True)
class CheckResult:
    """Result of checking a public key against the Bloom filter and/or exact stores."""

    status: str  # "not_listed" | "exact_match" | "possible_match"
    bloom_hit: bool
    confirmed: bool
    false_positive_cleared: bool
    key_hash: str
    spki_sha256: str
    algorithm: str
    key_size: int
    matched_by: Optional[str] = None
    confirmation_source: Optional[str] = None
    matches: List[Dict] = field(default_factory=list)

    def to_dict(self, file_path: Optional[str] = None) -> Dict:
        payload: Dict = {}
        if file_path is not None:
            payload["file"] = file_path
        payload.update(
            {
                "status": self.status,
                "bloom_hit": self.bloom_hit,
                "confirmed": self.confirmed,
                "false_positive_cleared": self.false_positive_cleared,
                "matched_by": self.matched_by,
                "confirmation_source": self.confirmation_source,
                "key_hash": self.key_hash,
                "spki_sha256": self.spki_sha256,
                "algorithm": self.algorithm,
                "key_size": self.key_size,
            }
        )
        if self.matches:
            payload["matches"] = self.matches
        return payload


class CompromisedKeyChecker:
    """Two-stage screener: dwk_blocklists Bloom Filter fast-reject + exact confirmation.

    Stage 1 tests `key_hash` (dwk_blocklists SHA-256 of RSA modulus or EC X-coordinate,
    or SPKI SHA-256 for Ed25519/Ed448) against `compromised_keys.bf`. In normal traffic
    the vast majority of keys miss in O(1) with zero database or disk I/O.
    When Stage 1 hits (or when no Bloom filter is configured), Stage 2 queries the
    exact store (`exact_db`, `exact_hashes`, or `exact_csv`) to confirm the hit and
    automatically clear Bloom filter false positives.
    """

    def __init__(
        self,
        *,
        bf_path: str | Path = "",
        exact_db: str | Path = "",
        exact_hashes: str | Path = "",
        exact_csv: str | Path = "",
        auto_discover: bool = True,
    ):
        self.bf_path = str(bf_path) if bf_path else ""
        self.exact_db = str(exact_db) if exact_db else ""
        self.exact_hashes = str(exact_hashes) if exact_hashes else ""
        self.exact_csv = str(exact_csv) if exact_csv else ""
        self.bf: Optional[BloomFilter] = None
        self._db_conn: Optional[sqlite3.Connection] = None

        if self.bf_path:
            bf_file = Path(self.bf_path)
            if not bf_file.is_file():
                raise FileNotFoundError(f"Bloom filter not found: {bf_file}")
            with bf_file.open("rb") as stream:
                self.bf = BloomFilter.fromfile(stream)

            if auto_discover and not self.exact_db and not self.exact_hashes and not self.exact_csv:
                parent = bf_file.parent
                if (parent / "compromised_keys.db").is_file():
                    self.exact_db = str(parent / "compromised_keys.db")
                if (parent / "compromised_spki_sha256.bin").is_file():
                    self.exact_hashes = str(parent / "compromised_spki_sha256.bin")
                if (parent / "compromised_keys.csv").is_file():
                    self.exact_csv = str(parent / "compromised_keys.csv")
                elif (parent / "compromised_keys.csv.gz").is_file():
                    self.exact_csv = str(parent / "compromised_keys.csv.gz")

        if self.exact_db and not Path(self.exact_db).is_file():
            raise FileNotFoundError(f"Exact SQLite database not found: {self.exact_db}")
        if self.exact_hashes and not Path(self.exact_hashes).is_file():
            raise FileNotFoundError(f"Exact binary hash file not found: {self.exact_hashes}")
        if self.exact_csv and not Path(self.exact_csv).is_file():
            raise FileNotFoundError(f"Exact CSV file not found: {self.exact_csv}")
        if self.bf is None and not self.has_exact_source:
            raise ValueError(
                "CompromisedKeyChecker requires at least one data source "
                "(bf_path, exact_db, exact_hashes, or exact_csv)"
            )

    def __enter__(self) -> CompromisedKeyChecker:
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def close(self) -> None:
        if self._db_conn is not None:
            self._db_conn.close()
            self._db_conn = None

    @property
    def has_exact_source(self) -> bool:
        return bool(self.exact_db or self.exact_hashes or self.exact_csv)

    def _get_db_conn(self) -> sqlite3.Connection:
        if self._db_conn is None:
            uri = Path(self.exact_db).resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True)
            conn.row_factory = sqlite3.Row
            self._db_conn = conn
        return self._db_conn

    def _confirm_db(
        self, key_hash: str, spki_sha256: str
    ) -> tuple[bool, Optional[str], List[Dict]]:
        conn = self._get_db_conn()
        rows = [
            dict(row)
            for row in conn.execute(
                """
                SELECT r.serial_number, r.issuer, r.revocation_date,
                       r.key_hash, r.spki_sha256, r.crl_verification_status,
                       r.cert_sig_verified, r.evidence_crl_sha256,
                       e.archive_uri
                FROM revoked_certs r
                LEFT JOIN crl_evidence e ON r.evidence_crl_sha256 = e.crl_sha256
                WHERE r.cleaned_at IS NULL
                  AND (r.spki_sha256 = ? OR r.key_hash = ?)
                LIMIT 10
                """,
                (spki_sha256, key_hash),
            ).fetchall()
        ]
        if not rows:
            return False, None, []
        matched_by = (
            "spki_sha256" if any(r.get("spki_sha256") == spki_sha256 for r in rows) else "key_hash"
        )
        return True, matched_by, rows

    def _confirm_hashes(
        self, key_hash: str, spki_sha256: str
    ) -> tuple[bool, Optional[str], List[Dict]]:
        if spki_sha256 and binary_hash_contains(self.exact_hashes, spki_sha256):
            return True, "spki_sha256", []
        if key_hash and binary_hash_contains(self.exact_hashes, key_hash):
            return True, "key_hash", []
        return False, None, []

    def _confirm_csv(
        self, key_hash: str, spki_sha256: str
    ) -> tuple[bool, Optional[str], List[Dict]]:
        csv_path = Path(self.exact_csv)
        matches: List[Dict] = []
        matched_by: Optional[str] = None
        with (
            gzip.open(csv_path, "rt", newline="", encoding="utf-8")
            if csv_path.suffix == ".gz"
            else csv_path.open("r", newline="", encoding="utf-8")
        ) as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                hit_spki = bool(spki_sha256 and row.get("spki_sha256") == spki_sha256)
                hit_key = bool(key_hash and row.get("key_hash") == key_hash)
                if hit_spki or hit_key:
                    if matched_by is None or hit_spki:
                        matched_by = "spki_sha256" if hit_spki else "key_hash"
                    matches.append(
                        {
                            "serial_number": row.get("serial_number"),
                            "issuer": row.get("issuer"),
                            "revocation_date": row.get("revocation_date"),
                            "key_hash": row.get("key_hash"),
                            "spki_sha256": row.get("spki_sha256"),
                            "crl_verification_status": row.get("crl_verification_status"),
                            "cert_sig_verified": row.get("cert_sig_verified"),
                            "evidence_crl_sha256": row.get("evidence_crl_sha256"),
                        }
                    )
                    if len(matches) >= 10:
                        break
        return bool(matches), matched_by, matches

    def check_public_key(self, pub) -> CheckResult:
        """Screen a cryptography public key using Bloom fast-reject + exact confirmation."""
        key_hash, algorithm, key_size = compute_key_hash_from_public_key(pub)
        spki_sha256 = compute_spki_sha256_from_public_key(pub)
        if not key_hash:
            raise ValueError("Unsupported public key type")

        bloom_hit = False
        if self.bf is not None:
            if key_hash not in self.bf:
                return CheckResult(
                    status="not_listed",
                    bloom_hit=False,
                    confirmed=False,
                    false_positive_cleared=False,
                    key_hash=key_hash,
                    spki_sha256=spki_sha256,
                    algorithm=algorithm,
                    key_size=key_size,
                )
            bloom_hit = True

        if not self.has_exact_source:
            return CheckResult(
                status="possible_match" if bloom_hit else "not_listed",
                bloom_hit=bloom_hit,
                confirmed=False,
                false_positive_cleared=False,
                key_hash=key_hash,
                spki_sha256=spki_sha256,
                algorithm=algorithm,
                key_size=key_size,
            )

        if self.exact_db:
            source = "exact_db"
            hit, matched_by, rows = self._confirm_db(key_hash, spki_sha256)
        elif self.exact_hashes:
            source = "exact_hashes"
            hit, matched_by, rows = self._confirm_hashes(key_hash, spki_sha256)
            # SPKI binary omits modulus-only reuse (different RSA exponent / EC curve);
            # fall back to sibling CSV when available before clearing a Bloom hit.
            if not hit and self.exact_csv:
                source = "exact_csv"
                hit, matched_by, rows = self._confirm_csv(key_hash, spki_sha256)
        else:
            source = "exact_csv"
            hit, matched_by, rows = self._confirm_csv(key_hash, spki_sha256)

        if hit:
            return CheckResult(
                status="exact_match",
                bloom_hit=bloom_hit,
                confirmed=True,
                false_positive_cleared=False,
                key_hash=key_hash,
                spki_sha256=spki_sha256,
                algorithm=algorithm,
                key_size=key_size,
                matched_by=matched_by,
                confirmation_source=source,
                matches=rows,
            )

        return CheckResult(
            status="not_listed",
            bloom_hit=bloom_hit,
            confirmed=False,
            false_positive_cleared=bloom_hit,
            key_hash=key_hash,
            spki_sha256=spki_sha256,
            algorithm=algorithm,
            key_size=key_size,
            confirmation_source=source,
        )

    def check_bytes(self, raw_bytes: bytes) -> CheckResult:
        """Check PEM or DER CSR, certificate, or public key bytes."""
        return self.check_public_key(extract_public_key_from_bytes(raw_bytes))

    def check_file(self, path: str | Path) -> CheckResult:
        """Check a CSR, certificate, or public key file."""
        return self.check_bytes(Path(path).read_bytes())


__all__ = [
    "CheckResult",
    "CompromisedKeyChecker",
    "extract_public_key_from_bytes",
]
