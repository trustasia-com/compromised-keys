"""
Shared cryptographic utilities for key hash computation and signature checks.

Dual fingerprint model:
1. Legacy / dwk_blocklists `key_hash` (github.com/CVE-2008-0166/dwk_blocklists):
   - RSA: SHA-256 of modulus bytes (big-endian, no leading zeros)
   - EC:  SHA-256 of X-coordinate bytes (big-endian, no leading zeros)
   - Ed25519 / Ed448: SHA-256 of DER SubjectPublicKeyInfo (standard SPKI hash)
   - Output: lowercase hex, 64 characters
2. Standard `spki_sha256` (RFC 7469 / Boulder BlockedKeys compatible):
   - All algorithms: SHA-256 of raw DER-encoded SubjectPublicKeyInfo bytes
   - Domain-separated by ASN.1 AlgorithmIdentifier (algorithm + curve + parameters)
"""

import hashlib
import json
import logging
import re
from functools import lru_cache
from typing import List, Optional, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

logger = logging.getLogger(__name__)

VALIDATED_TYPE_BY_POLICY_OID = {
    "2.23.140.1.2.1": "DV",
    "2.23.140.1.2.2": "OV",
    "2.23.140.1.2.3": "IV",
    "2.23.140.1.1": "EV",
}

EXTENSION_PARSE_ERRORS = (
    x509.ExtensionNotFound,
    ValueError,
    x509.DuplicateExtension,
    x509.UnsupportedGeneralNameType,
)


@lru_cache(maxsize=4096)
def normalize_issuer(issuer_str: str) -> str:
    """Canonicalize DN attributes without discarding escaped delimiters or word boundaries."""
    if not issuer_str:
        return ""
    value = issuer_str.strip()
    if value.startswith("/"):
        value = re.sub(r"(?<!\\)/(?=[A-Za-z0-9.]+\s*=)", ",", value[1:])
    value = re.sub(r"(?<!\\);(?=\s*[A-Za-z0-9.]+\s*=)", ",", value)
    value = re.sub(r"(?i)(^|(?<!\\)[,+])\s*OID\(([0-9.]+)\)\s*=", r"\1\2=", value)
    value = re.sub(
        r"(^|(?<!\\)[,+])\s*([A-Za-z0-9.]+)\s*=\s*",
        lambda match: match[1] + match[2].upper() + "=",
        value,
    )
    value = re.sub(r"(?<!\\)\s+(?=[,+])", "", value)
    aliases = {
        "EMAILADDRESS": NameOID.EMAIL_ADDRESS,
        "EMAIL": NameOID.EMAIL_ADDRESS,
        "E": NameOID.EMAIL_ADDRESS,
        "SERIALNUMBER": NameOID.SERIAL_NUMBER,
        "GIVENNAME": NameOID.GIVEN_NAME,
        "SURNAME": NameOID.SURNAME,
    }
    try:
        name = x509.Name.from_rfc4514_string(value, aliases)
    except ValueError:
        # Some historical exports omit escaping for commas inside organization names.
        escaped = re.sub(r"(?<!\\),(?!\s*[A-Za-z0-9.]+\s*=)", r"\\,", value)
        try:
            name = x509.Name.from_rfc4514_string(escaped, aliases)
        except ValueError:
            # Unparseable text must never collide with a parsed DN.
            return "unparsed:" + issuer_str.strip()
    rdns = sorted(
        sorted((attr.oid.dotted_string, " ".join(attr.value.split()).casefold()) for attr in rdn)
        for rdn in name.rdns
    )
    return json.dumps(rdns, ensure_ascii=True, separators=(",", ":"))


def _int_to_bytes_unsigned(n: int) -> bytes:
    """Convert a positive integer to big-endian bytes with no leading zeros.

    Matches Go's big.Int.Bytes() behavior used by dwk_blocklists.
    """
    if n == 0:
        return b"\x00"
    byte_len = (n.bit_length() + 7) // 8
    return n.to_bytes(byte_len, byteorder="big").lstrip(b"\x00") or b"\x00"


def certificate_matches_record(cert: x509.Certificate, record: dict) -> bool:
    """Check certificate identity independently of search-service response labels."""
    try:
        if cert.serial_number != int(record["serial_number"], 16):
            return False
        if normalize_issuer(cert.issuer.rfc4514_string()) != normalize_issuer(record["issuer"]):
            return False
        aki = record.get("authority_key_identifier")
        if aki:
            actual = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
            if actual.key_identifier != bytes.fromhex(aki):
                return False
        return True
    except (TypeError, KeyError, *EXTENSION_PARSE_ERRORS):
        return False


def compute_spki_sha256(spki_der: bytes) -> str:
    """Compute standard RFC 7469 / Boulder-compatible SHA-256 of DER SPKI."""
    return hashlib.sha256(spki_der).hexdigest()


def extract_ec_curve(pub) -> Optional[str]:
    """Return canonical curve name for EC public keys, otherwise None."""
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return pub.curve.name
    return None


def compute_key_hash_from_public_key(pub) -> Tuple[str, str, int]:
    """Compute project key_hash from a public key object.

    Returns (key_hash, algorithm, key_size).
    """
    if isinstance(pub, rsa.RSAPublicKey):
        mod_bytes = _int_to_bytes_unsigned(pub.public_numbers().n)
        key_hash = hashlib.sha256(mod_bytes).hexdigest()
        return key_hash, "RSA", pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        x_bytes = _int_to_bytes_unsigned(pub.public_numbers().x)
        key_hash = hashlib.sha256(x_bytes).hexdigest()
        return key_hash, "EC", pub.key_size
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        spki = pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return compute_spki_sha256(spki), "Ed25519", 256
    elif isinstance(pub, ed448.Ed448PublicKey):
        spki = pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return compute_spki_sha256(spki), "Ed448", 456
    return "", "", 0


def compute_spki_sha256_from_public_key(pub) -> str:
    """Serialize public key as DER SPKI and return lowercase SHA-256 hex."""
    spki = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return compute_spki_sha256(spki)


def extract_spki_metadata_from_hex(spki_hex: str) -> Tuple[Optional[str], Optional[str]]:
    """Derive (spki_sha256, ec_curve) offline from a stored DER SPKI hex string."""
    if not spki_hex:
        return None, None
    try:
        spki_der = bytes.fromhex(spki_hex)
    except ValueError:
        return None, None
    spki_sha256 = compute_spki_sha256(spki_der)
    ec_curve = None
    try:
        pub = serialization.load_der_public_key(spki_der)
        ec_curve = extract_ec_curve(pub)
    except (ValueError, TypeError):
        pass
    return spki_sha256, ec_curve


def extract_cert_key_details(
    cert: x509.Certificate,
) -> Tuple[str, str, str, str, int, Optional[str]]:
    """Extract SPKI hex, key_hash, spki_sha256, algorithm, key_size, and ec_curve."""
    pub = cert.public_key()
    spki = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_hex = spki.hex()
    spki_sha256 = compute_spki_sha256(spki)
    key_hash, alg, size = compute_key_hash_from_public_key(pub)
    ec_curve = extract_ec_curve(pub)
    return spki_hex, key_hash, spki_sha256, alg, size, ec_curve


def extract_cert_key_info(cert: x509.Certificate) -> Tuple[str, str, str, int]:
    """Extract SPKI hex, key hash, algorithm, and key size from a certificate.

    Returns (spki_hex, key_hash, algorithm, key_size).
    """
    spki_hex, key_hash, _spki_sha256, alg, size, _ec_curve = extract_cert_key_details(cert)
    return spki_hex, key_hash, alg, size


def verify_certificate_issued_by(cert: x509.Certificate, ca_cert: x509.Certificate) -> bool:
    """Cryptographically verify that `cert` was directly signed by `ca_cert`."""
    try:
        cert.verify_directly_issued_by(ca_cert)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def classify_validated_type(cert: x509.Certificate) -> Optional[str]:
    """Classify a certificate using CA/B Forum validation policy OIDs."""
    try:
        policies = cert.extensions.get_extension_for_class(x509.CertificatePolicies).value
    except EXTENSION_PARSE_ERRORS:
        return None

    matches = {
        policy.policy_identifier.dotted_string: VALIDATED_TYPE_BY_POLICY_OID[
            policy.policy_identifier.dotted_string
        ]
        for policy in policies
        if policy.policy_identifier.dotted_string in VALIDATED_TYPE_BY_POLICY_OID
    }
    validated_types = set(matches.values())
    if len(validated_types) == 1:
        return next(iter(validated_types))
    if len(validated_types) > 1:
        logger.warning(
            "Certificate serial %x has conflicting CA/B validation policy OIDs: %s",
            cert.serial_number,
            ", ".join(sorted(matches)),
        )
    return None


_KEY_USAGE_OID_DER = b"\x55\x1d\x0f"
_CT_POISON_OID_DER = b"\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x03"


def _read_der_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    """Read one DER TLV element returning (tag, content_bytes, next_offset)."""
    if offset >= len(data):
        raise ValueError("Unexpected end of DER data")
    tag = data[offset]
    pos = offset + 1
    if (tag & 0x1F) == 0x1F:
        raise ValueError("High-tag-number DER form not supported in certificate wrapper")
    if pos >= len(data):
        raise ValueError("Truncated DER length")
    first_len = data[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
    elif first_len == 0x80:
        raise ValueError("Indefinite-length BER encoding not supported")
    else:
        num_octets = first_len & 0x7F
        if pos + num_octets > len(data):
            raise ValueError("Truncated long-form DER length")
        length = int.from_bytes(data[pos : pos + num_octets], "big")
        pos += num_octets
    end = pos + length
    if end > len(data):
        raise ValueError("DER element length exceeds buffer")
    return tag, data[pos:end], end


def iter_raw_cert_extensions(cert: x509.Certificate) -> List[Tuple[bytes, bool, bytes]]:
    """Decode (oid_der_bytes, critical, extn_value_bytes) independently of cryptography's extension parser."""
    der = cert.public_bytes(serialization.Encoding.DER)
    tag, cert_seq, _ = _read_der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("Certificate is not a DER SEQUENCE")
    tag, tbs_bytes, _ = _read_der_tlv(cert_seq, 0)
    if tag != 0x30:
        raise ValueError("TBSCertificate is not a DER SEQUENCE")

    pos = 0
    if pos < len(tbs_bytes) and tbs_bytes[pos] == 0xA0:
        _, _, pos = _read_der_tlv(tbs_bytes, pos)
    # Skip 6 mandatory fields: serialNumber, signature, issuer, validity, subject, spki.
    for _ in range(6):
        _, _, pos = _read_der_tlv(tbs_bytes, pos)

    while pos < len(tbs_bytes):
        tag, content, pos = _read_der_tlv(tbs_bytes, pos)
        if tag != 0xA3:
            continue
        ext_seq_tag, ext_seq_bytes, _ = _read_der_tlv(content, 0)
        if ext_seq_tag != 0x30:
            raise ValueError("Extensions wrapper does not contain a SEQUENCE")
        extensions: List[Tuple[bytes, bool, bytes]] = []
        ext_pos = 0
        while ext_pos < len(ext_seq_bytes):
            item_tag, item_bytes, ext_pos = _read_der_tlv(ext_seq_bytes, ext_pos)
            if item_tag != 0x30:
                raise ValueError("Extension entry is not a SEQUENCE")
            elem_pos = 0
            oid_tag, oid_bytes, elem_pos = _read_der_tlv(item_bytes, elem_pos)
            if oid_tag != 0x06:
                raise ValueError("Extension entry missing OID")
            critical = False
            next_tag, next_bytes, elem_pos = _read_der_tlv(item_bytes, elem_pos)
            if next_tag == 0x01:
                critical = next_bytes != b"\x00"
                next_tag, next_bytes, elem_pos = _read_der_tlv(item_bytes, elem_pos)
            if next_tag != 0x04:
                raise ValueError("Extension entry missing extnValue OCTET STRING")
            extensions.append((oid_bytes, critical, next_bytes))
        return extensions
    return []


def raw_cert_key_usage_crl_sign(cert: x509.Certificate) -> Optional[bool]:
    """Decode KeyUsage.crl_sign directly from DER without triggering full extension parsing.

    Returns None when KeyUsage is genuinely absent; returns False on explicit denial
    or malformed KeyUsage encoding (fail-closed).
    """
    for oid_bytes, _critical, value_bytes in iter_raw_cert_extensions(cert):
        if oid_bytes != _KEY_USAGE_OID_DER:
            continue
        try:
            tag, bit_string, end = _read_der_tlv(value_bytes, 0)
            if tag != 0x03 or end != len(value_bytes) or len(bit_string) < 2:
                return False
            unused_bits = bit_string[0]
            payload = bit_string[1:]
            total_bits = len(payload) * 8 - unused_bits
            if unused_bits > 7 or total_bits <= 6:
                return False
            return bool(payload[0] & 0x02)
        except ValueError:
            return False
    return None


def is_precertificate(cert: x509.Certificate) -> bool:
    """Return whether a certificate has the critical CT poison extension."""
    try:
        extension = cert.extensions.get_extension_for_oid(ExtensionOID.PRECERT_POISON)
        return extension.critical
    except x509.ExtensionNotFound:
        return False
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        try:
            for oid_bytes, critical, _value_bytes in iter_raw_cert_extensions(cert):
                if oid_bytes == _CT_POISON_OID_DER:
                    return critical
        except ValueError:
            return False
        return False


def parse_certificate(data: bytes) -> Optional[x509.Certificate]:
    """Parse a certificate from PEM or DER format."""
    try:
        if b"-----BEGIN CERTIFICATE-----" in data:
            return x509.load_pem_x509_certificate(data)
        else:
            return x509.load_der_x509_certificate(data)
    except Exception as e:
        logger.error(f"Error parsing certificate: {e}")
        return None


def get_cert_validity(cert: x509.Certificate) -> Tuple[str, str]:
    """Get certificate validity period as ISO strings."""
    return cert.not_valid_before_utc.isoformat(), cert.not_valid_after_utc.isoformat()
