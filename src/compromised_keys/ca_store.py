"""CCADB CA certificate trust store and cryptographic CRL/certificate verification."""

import csv
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from compromised_keys.crypto_utils import (
    EXTENSION_PARSE_ERRORS,
    normalize_issuer,
    parse_certificate,
    raw_cert_key_usage_crl_sign,
    verify_certificate_issued_by,
)

logger = logging.getLogger(__name__)

TRUSTED_ROOT_STATUSES = {"included"}


@dataclass(frozen=True)
class CachedCACert:
    sha256_fp: str
    cert: x509.Certificate
    subject_dn: str
    normalized_subject: str
    ski: Optional[str]
    aki: Optional[str]
    ca_owner: str = ""
    record_type: str = ""
    chain_trusted: Optional[bool] = None
    can_sign_crl: bool = True


@dataclass(frozen=True)
class CRLVerificationResult:
    verified: bool
    status: str
    ca_cert_sha256: Optional[str] = None
    chain_trusted: Optional[bool] = None
    this_update: Optional[str] = None
    next_update: Optional[str] = None
    crl_number: Optional[str] = None


def _cert_can_sign_crl(cert: x509.Certificate) -> bool:
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        return bool(ku.crl_sign)
    except x509.ExtensionNotFound:
        # Legacy root/CA certificates without KeyUsage are allowed to sign CRLs.
        return True
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        # Decode KeyUsage independently so an unrelated malformed extension cannot bypass
        # an explicit KeyUsage denying cRLSign.
        try:
            raw_crl_sign = raw_cert_key_usage_crl_sign(cert)
        except ValueError:
            return False
        return True if raw_crl_sign is None else raw_crl_sign


def _cert_ski_hex(cert: x509.Certificate) -> Optional[str]:
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest.hex()
    except EXTENSION_PARSE_ERRORS:
        return None


def _cert_aki_hex(cert: x509.Certificate) -> Optional[str]:
    try:
        kid = cert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.key_identifier
        return kid.hex() if kid else None
    except EXTENSION_PARSE_ERRORS:
        return None


def extract_crl_metadata(crl: x509.CertificateRevocationList) -> Dict[str, Optional[str]]:
    """Extract signed header metadata from an X.509 CRL."""
    this_update = crl.last_update_utc.isoformat() if crl.last_update_utc else None
    next_update = crl.next_update_utc.isoformat() if crl.next_update_utc else None
    try:
        aki_val = crl.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.key_identifier
        aki_hex = aki_val.hex() if aki_val else None
    except EXTENSION_PARSE_ERRORS:
        aki_hex = None
    try:
        crl_num = str(crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number)
    except EXTENSION_PARSE_ERRORS:
        crl_num = None
    return {
        "issuer": crl.issuer.rfc4514_string(),
        "aki": aki_hex,
        "this_update": this_update,
        "next_update": next_update,
        "crl_number": crl_num,
    }


def _is_included_root(meta: Dict) -> bool:
    for key in ("mozilla_status", "chrome_status", "apple_status", "microsoft_status"):
        val = str(meta.get(key) or "").strip().casefold()
        if val in TRUSTED_ROOT_STATUSES:
            return True
    return False


def parse_ccadb_pem_csv(csv_path: str) -> Dict[str, bytes]:
    """Parse a CCADB AllCertificatePEMsCSVFormat file and verify SHA-256 bindings."""
    certs_der: Dict[str, bytes] = {}
    with open(csv_path, newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        for row in reader:
            fp = (row.get("SHA-256 Fingerprint") or "").strip().lower()
            pem = (row.get("X.509 Certificate (PEM)") or "").strip()
            if not fp or not pem:
                continue
            cert = parse_certificate(pem.encode("ascii", errors="ignore"))
            if cert is None:
                continue
            actual_fp = cert.fingerprint(hashes.SHA256()).hex()
            if actual_fp != fp:
                logger.warning(
                    "Skipping CCADB PEM with SHA-256 mismatch: declared=%s actual=%s",
                    fp,
                    actual_fp,
                )
                continue
            certs_der[actual_fp] = cert.public_bytes(serialization.Encoding.DER)
    return certs_der


def build_ca_certificate_records(
    ccadb_rows: Iterable[Dict],
    pems_by_fp: Dict[str, bytes],
) -> List[Dict]:
    """Combine CCADB metadata rows with verified DER certificates and compute chain trust."""
    meta_by_fp: Dict[str, Dict] = {}
    certs_by_fp: Dict[str, x509.Certificate] = {}
    by_subject_ski: Dict[Tuple[str, Optional[str]], List[str]] = defaultdict(list)
    by_subject: Dict[str, List[str]] = defaultdict(list)

    def _bool_flag(val) -> Optional[int]:
        if val is None or val == "":
            return None
        text = str(val).strip().casefold()
        if text == "true":
            return 1
        if text == "false":
            return 0
        return None

    for row in ccadb_rows:
        fp = (row.get("SHA-256 Fingerprint") or "").strip().lower()
        if not fp:
            continue
        der = pems_by_fp.get(fp)
        cert = None
        if der:
            try:
                cert = x509.load_der_x509_certificate(der)
            except ValueError:
                logger.warning("Skipping invalid DER for CCADB CA %s", fp[:12])
                der = None
        subject_dn = cert.subject.rfc4514_string() if cert else ""
        norm_subject = normalize_issuer(subject_dn) if subject_dn else ""
        ski = _cert_ski_hex(cert) if cert else None
        aki = _cert_aki_hex(cert) if cert else None
        record = {
            "sha256_fp": fp,
            "ccadb_record_id": (row.get("Salesforce Record ID") or "").strip(),
            "ca_owner": (row.get("CA Owner") or "").strip(),
            "certificate_name": (row.get("Certificate Name") or "").strip(),
            "record_type": (row.get("Certificate Record Type") or "").strip(),
            "subject_dn": subject_dn,
            "normalized_subject": norm_subject,
            "ski": ski,
            "aki": aki,
            "parent_sha256_fp": (row.get("Parent SHA-256 Fingerprint") or "").strip().lower()
            or None,
            "tls_capable": _bool_flag(row.get("TLS Capable")),
            "smime_capable": _bool_flag(row.get("SMIME Capable")),
            "code_signing_capable": _bool_flag(row.get("Code Signing Capable")),
            "technically_constrained": _bool_flag(row.get("Technically Constrained")),
            "mozilla_status": (row.get("Mozilla Status") or "").strip(),
            "chrome_status": (row.get("Chrome Status") or "").strip(),
            "apple_status": (row.get("Apple Status") or "").strip(),
            "microsoft_status": (row.get("Microsoft Status") or "").strip(),
            "revocation_status": (row.get("Revocation Status") or "").strip(),
            "not_before": cert.not_valid_before_utc.isoformat() if cert else "",
            "not_after": cert.not_valid_after_utc.isoformat() if cert else "",
            "chain_trusted": None,
            "cert_der": der,
        }
        meta_by_fp[fp] = record
        if cert is not None:
            certs_by_fp[fp] = cert
            by_subject_ski[(norm_subject, ski)].append(fp)
            by_subject[norm_subject].append(fp)

    # Evaluate cryptographic chain to an included root certificate.
    trust_cache: Dict[str, Optional[bool]] = {}

    def _check_chain(fp: str, depth: int = 0) -> Optional[bool]:
        if fp in trust_cache:
            return trust_cache[fp]
        if depth > 8:
            return False
        meta = meta_by_fp.get(fp)
        if not meta:
            return None
        if meta["record_type"] == "Root Certificate":
            trusted = _is_included_root(meta)
            trust_cache[fp] = trusted
            return trusted

        cert = certs_by_fp.get(fp)
        if cert is None:
            trust_cache[fp] = None
            return None

        # Mark visited tentatively to prevent cycles on cross-signed CA graphs.
        trust_cache[fp] = False
        candidate_parents: List[str] = []
        parent_fp = meta.get("parent_sha256_fp")
        if parent_fp and parent_fp in certs_by_fp:
            candidate_parents.append(parent_fp)
        issuer_norm = normalize_issuer(cert.issuer.rfc4514_string())
        cert_aki = meta.get("aki")
        if cert_aki:
            for cand in by_subject_ski.get((issuer_norm, cert_aki), ()):
                if cand != fp and cand not in candidate_parents:
                    candidate_parents.append(cand)
        for cand in by_subject.get(issuer_norm, ()):
            if cand != fp and cand not in candidate_parents:
                candidate_parents.append(cand)

        for cand_fp in candidate_parents:
            parent_cert = certs_by_fp.get(cand_fp)
            if parent_cert is None:
                continue
            if verify_certificate_issued_by(cert, parent_cert) and _check_chain(cand_fp, depth + 1):
                trust_cache[fp] = True
                return True
        return False

    for fp, record in meta_by_fp.items():
        if fp in certs_by_fp:
            trusted = _check_chain(fp)
            record["chain_trusted"] = 1 if trusted else (0 if trusted is False else None)

    # Only store records that have DER or are TLS-capable/roots to keep SQLite compact.
    return [
        rec
        for rec in meta_by_fp.values()
        if rec["cert_der"] is not None
        or rec["tls_capable"] == 1
        or rec["record_type"] == "Root Certificate"
    ]


class CATrustStore:
    """In-memory index of CCADB CA certificates for fast CRL and leaf verification."""

    def __init__(self, entries: Iterable[CachedCACert] = ()):
        self.by_sha256: Dict[str, CachedCACert] = {}
        self.by_subject: Dict[str, List[CachedCACert]] = defaultdict(list)
        self.by_ski: Dict[str, List[CachedCACert]] = defaultdict(list)
        for entry in entries:
            self.add(entry)

    def __len__(self) -> int:
        return len(self.by_sha256)

    def add(self, entry: CachedCACert) -> None:
        if entry.sha256_fp in self.by_sha256:
            return
        self.by_sha256[entry.sha256_fp] = entry
        if entry.normalized_subject:
            self.by_subject[entry.normalized_subject].append(entry)
        if entry.ski:
            self.by_ski[entry.ski].append(entry)

    @classmethod
    def from_der_records(cls, records: Iterable[Dict]) -> "CATrustStore":
        entries = []
        for row in records:
            der = row.get("cert_der")
            if not der:
                continue
            try:
                cert = x509.load_der_x509_certificate(der)
            except ValueError:
                continue
            fp = (row.get("sha256_fp") or cert.fingerprint(hashes.SHA256()).hex()).lower()
            subject_dn = row.get("subject_dn") or cert.subject.rfc4514_string()
            norm_subject = row.get("normalized_subject") or normalize_issuer(subject_dn)
            ski = (row.get("ski") or _cert_ski_hex(cert) or "").lower() or None
            aki = (row.get("aki") or _cert_aki_hex(cert) or "").lower() or None
            raw_trusted = row.get("chain_trusted")
            chain_trusted = None if raw_trusted is None else bool(raw_trusted)
            entries.append(
                CachedCACert(
                    sha256_fp=fp,
                    cert=cert,
                    subject_dn=subject_dn,
                    normalized_subject=norm_subject,
                    ski=ski,
                    aki=aki,
                    ca_owner=row.get("ca_owner") or "",
                    record_type=row.get("record_type") or "",
                    chain_trusted=chain_trusted,
                    can_sign_crl=_cert_can_sign_crl(cert),
                )
            )
        return cls(entries)

    @classmethod
    def from_database(cls, data_manager) -> "CATrustStore":
        return cls.from_der_records(data_manager.get_ca_certificates(with_der_only=True))

    def _crl_candidates(
        self, issuer_norm: str, aki: Optional[str], expected_ca_sha256: str = ""
    ) -> List[CachedCACert]:
        ordered: List[CachedCACert] = []
        seen = set()

        def _push(item: Optional[CachedCACert]) -> None:
            if item is not None and item.sha256_fp not in seen:
                seen.add(item.sha256_fp)
                ordered.append(item)

        if expected_ca_sha256:
            _push(self.by_sha256.get(expected_ca_sha256.lower()))
        if aki:
            for cand in self.by_ski.get(aki.lower(), ()):
                if cand.normalized_subject == issuer_norm:
                    _push(cand)
        for cand in self.by_subject.get(issuer_norm, ()):
            _push(cand)
        if aki:
            for cand in self.by_ski.get(aki.lower(), ()):
                _push(cand)
        return ordered

    def verify_crl(
        self,
        crl: x509.CertificateRevocationList,
        *,
        expected_ca_sha256: str = "",
    ) -> CRLVerificationResult:
        """Cryptographically verify a CRL signature against CCADB CA certificates."""
        meta = extract_crl_metadata(crl)
        issuer_norm = normalize_issuer(meta["issuer"] or "")
        aki = meta["aki"]
        candidates = self._crl_candidates(issuer_norm, aki, expected_ca_sha256=expected_ca_sha256)
        if not candidates:
            return CRLVerificationResult(
                verified=False,
                status="unverified_no_issuer_cert",
                this_update=meta["this_update"],
                next_update=meta["next_update"],
                crl_number=meta["crl_number"],
            )

        saw_eligible_ku = False
        saw_missing_ku_valid_sig = False
        for cand in candidates:
            if not cand.can_sign_crl:
                try:
                    if crl.is_signature_valid(cand.cert.public_key()):
                        saw_missing_ku_valid_sig = True
                except Exception:
                    pass
                continue
            saw_eligible_ku = True
            try:
                if crl.is_signature_valid(cand.cert.public_key()):
                    status = (
                        "verified_ccadb_ca"
                        if cand.normalized_subject == issuer_norm
                        or cand.sha256_fp == expected_ca_sha256.lower()
                        else "verified_delegated_signer"
                    )
                    return CRLVerificationResult(
                        verified=True,
                        status=status,
                        ca_cert_sha256=cand.sha256_fp,
                        chain_trusted=cand.chain_trusted,
                        this_update=meta["this_update"],
                        next_update=meta["next_update"],
                        crl_number=meta["crl_number"],
                    )
            except Exception:
                continue

        if saw_missing_ku_valid_sig and not saw_eligible_ku:
            status = "missing_crl_sign_ku"
        else:
            status = "invalid_signature"
        return CRLVerificationResult(
            verified=False,
            status=status,
            this_update=meta["this_update"],
            next_update=meta["next_update"],
            crl_number=meta["crl_number"],
        )

    def verify_leaf_certificate(
        self,
        cert: x509.Certificate,
        *,
        expected_ca_sha256: str = "",
    ) -> Tuple[Optional[bool], Optional[str]]:
        """Verify that a leaf certificate was directly signed by a known CCADB CA.

        Returns:
          (True, ca_sha256)  if cryptographically verified;
          (False, None)      if matching issuer CA cert(s) exist in store and none verified;
          (None, None)       if no matching CA certificate is present in the store.
        """
        if not self.by_sha256:
            return None, None
        issuer_norm = normalize_issuer(cert.issuer.rfc4514_string())
        aki = _cert_aki_hex(cert)
        candidates = self._crl_candidates(issuer_norm, aki, expected_ca_sha256=expected_ca_sha256)
        # Only treat candidates whose subject matches the certificate issuer as authoritative
        # for rejecting forged leaf signatures.
        issuer_candidates = [c for c in candidates if c.normalized_subject == issuer_norm]
        if not issuer_candidates:
            return None, None
        for cand in issuer_candidates:
            if verify_certificate_issued_by(cert, cand.cert):
                return True, cand.sha256_fp
        return False, None
