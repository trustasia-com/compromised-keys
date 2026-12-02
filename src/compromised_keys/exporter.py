import csv
import json
import logging
import mmap
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, Set

from pybloom_live import BloomFilter

from compromised_keys import config
from compromised_keys.atomic_io import atomic_write, sha256_file, utcnow_iso_z
from compromised_keys.data_manager import SCHEMA_VERSION

logger = logging.getLogger(__name__)

CSV_FIELD_ORDER = [
    "serial_number",
    "issuer",
    "revocation_date",
    "first_observed_at",
    "crt_sh_url",
    "key_hash",
    "spki_sha256",
    "cert_sha256",
    "key_algorithm",
    "key_size",
    "ec_curve",
    "is_precert",
    "validated_type",
    "notbefore",
    "notafter",
    "public_key_source",
    "public_key_obtained_at",
    "crl_verification_status",
    "cert_sig_verified",
    "evidence_crl_sha256",
    "public_key",
]

KEY_HASHES_BIN_FILENAME = "compromised_key_hashes.bin"
SPKI_HASHES_BIN_FILENAME = "compromised_spki_sha256.bin"


def _hex_to_digest32(value: str) -> bytes | None:
    if not isinstance(value, str) or len(value) != 64:
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def write_sorted_binary_hashes(digests: Iterable[bytes], destination: str | Path) -> int:
    """Write sorted unique 32-byte SHA-256 digests for O(log N) cross-language mmap lookup."""
    ordered = sorted(set(digests))
    with atomic_write(destination, "wb") as handle:
        for digest in ordered:
            handle.write(digest)
    return len(ordered)


def binary_hash_contains(bin_path: str | Path, digest_hex: str) -> bool:
    """Zero-false-positive O(log N) lookup in a sorted 32-byte binary hash file."""
    target = _hex_to_digest32(digest_hex.strip().lower())
    if target is None:
        return False
    path = Path(bin_path)
    size = path.stat().st_size
    if size == 0:
        return False
    if size % 32 != 0:
        raise ValueError(f"Invalid binary hash file size ({size} bytes): {path}")
    count = size // 32
    with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        lo, hi = 0, count - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            offset = mid * 32
            current = mm[offset : offset + 32]
            if current == target:
                return True
            if current < target:
                lo = mid + 1
            else:
                hi = mid - 1
    return False


class Exporter:
    def __init__(self, csv_dir: str = "", bf_dir: str = ""):
        self.csv_dir = csv_dir or config.DATA_DIR
        self.bf_dir = bf_dir or self.csv_dir
        self.csv_path = os.path.join(self.csv_dir, "compromised_keys.csv")
        self.bf_path = os.path.join(self.bf_dir, "compromised_keys.bf")
        self.key_hashes_bin_path = os.path.join(self.csv_dir, KEY_HASHES_BIN_FILENAME)
        self.spki_hashes_bin_path = os.path.join(self.csv_dir, SPKI_HASHES_BIN_FILENAME)
        self.metadata_path = os.path.join(self.csv_dir, "metadata.json")

        os.makedirs(self.csv_dir, exist_ok=True)
        os.makedirs(self.bf_dir, exist_ok=True)

    @staticmethod
    def _format_csv_row(item: Dict) -> Dict:
        row = {key: item.get(key) for key in CSV_FIELD_ORDER}
        row["crt_sh_url"] = f"https://crt.sh/?serial={item.get('serial_number', '')}"
        return row

    def _calculate_sha256(self, file_path):
        return sha256_file(file_path)

    def generate_metadata(self, version: str, total_keys: int):
        meta = {
            "version": version,
            "updated_at": utcnow_iso_z(),
            "total_keys": total_keys,
            "files": {
                "csv": {
                    "filename": "compromised_keys.csv",
                    "sha256": self._calculate_sha256(self.csv_path),
                },
                "bloom_filter": {
                    "filename": "compromised_keys.bf",
                    "sha256": self._calculate_sha256(self.bf_path),
                },
                "key_hashes_bin": {
                    "filename": KEY_HASHES_BIN_FILENAME,
                    "sha256": self._calculate_sha256(self.key_hashes_bin_path),
                },
                "spki_hashes_bin": {
                    "filename": SPKI_HASHES_BIN_FILENAME,
                    "sha256": self._calculate_sha256(self.spki_hashes_bin_path),
                },
            },
            "schema_version": f"{SCHEMA_VERSION}.0",
        }

        with atomic_write(self.metadata_path, "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=4, ensure_ascii=False)
        logger.info(f"Metadata manifest generated at {self.metadata_path}")

    def export_to_csv(self, compromised_keys: Iterable[Dict]) -> int:
        count = 0
        with atomic_write(self.csv_path, "w", newline="", encoding="utf-8") as f:
            dict_writer = csv.DictWriter(f, fieldnames=CSV_FIELD_ORDER)
            dict_writer.writeheader()
            for item in compromised_keys:
                dict_writer.writerow(self._format_csv_row(item))
                count += 1
        logger.info("Exported %d keys to %s", count, self.csv_path)
        return count

    def _build_bloom_from_hashes(self, valid_hashes: Set[str], error_rate: float = 0.001) -> None:
        capacity = max(1, len(valid_hashes))
        bf = BloomFilter(capacity=capacity, error_rate=error_rate)
        for h in sorted(valid_hashes):
            bf.add(h)
        with atomic_write(self.bf_path, "wb") as f:
            bf.tofile(f)
        logger.info(
            "Generated Bloom filter with %d unique keys at %s", len(valid_hashes), self.bf_path
        )

    def generate_bloom_filter(self, compromised_keys: Iterable[Dict], error_rate: float = 0.001):
        valid_hashes = {k["key_hash"] for k in compromised_keys if k.get("key_hash")}
        self._build_bloom_from_hashes(valid_hashes, error_rate=error_rate)

    def export_stream_artifacts(
        self, compromised_keys: Iterable[Dict], error_rate: float = 0.001
    ) -> int:
        """Stream records once to generate CSV, Bloom filter, and sorted binary hash files."""
        count = 0
        bf_hashes: Set[str] = set()
        key_hash_bytes: Set[bytes] = set()
        spki_hash_bytes: Set[bytes] = set()

        with atomic_write(self.csv_path, "w", newline="", encoding="utf-8") as f:
            dict_writer = csv.DictWriter(f, fieldnames=CSV_FIELD_ORDER)
            dict_writer.writeheader()
            for item in compromised_keys:
                dict_writer.writerow(self._format_csv_row(item))
                count += 1
                kh = item.get("key_hash")
                if kh:
                    bf_hashes.add(kh)
                    digest = _hex_to_digest32(kh)
                    if digest is not None:
                        key_hash_bytes.add(digest)
                spki_sha = item.get("spki_sha256")
                if spki_sha:
                    digest = _hex_to_digest32(spki_sha)
                    if digest is not None:
                        spki_hash_bytes.add(digest)

        logger.info("Exported %d keys to %s", count, self.csv_path)
        self._build_bloom_from_hashes(bf_hashes, error_rate=error_rate)
        kh_count = write_sorted_binary_hashes(key_hash_bytes, self.key_hashes_bin_path)
        spki_count = write_sorted_binary_hashes(spki_hash_bytes, self.spki_hashes_bin_path)
        logger.info(
            "Exported binary exact-hash sets: %d key_hashes, %d spki_sha256",
            kh_count,
            spki_count,
        )
        return count

    def export_all(self, compromised_keys: Iterable[Dict]) -> str:
        """Stream data once, write binary/Bloom artifacts, and write manifest last."""
        total = self.export_stream_artifacts(compromised_keys)
        version = datetime.now(timezone.utc).strftime("data-v%Y.%m.%d.%H%M")
        self.generate_metadata(version, total)
        return version
