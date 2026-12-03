# Published Data Schema

## CSV

`compromised_keys.csv` contains one row per accepted certificate record with a public
key. Releases distribute it as `compromised_keys.csv.gz`; local exports remain uncompressed.
Important fields are:

| Field | Encoding and meaning |
|:--|:--|
| `serial_number` | Certificate serial as lowercase hexadecimal. |
| `issuer` | Issuer distinguished name retained from the revocation record. |
| `revocation_date` | Upstream CRL revocation timestamp. |
| `first_observed_at` | UTC timestamp when this project first observed the revocation in real time (`empty` for pre-v4 legacy rows). |
| `key_hash` | `dwk_blocklists`-compatible fingerprint used by `compromised_keys.bf` for O(1) screening. |
| `spki_sha256` | Standard SHA-256 of raw DER SubjectPublicKeyInfo (RFC 7469 / Boulder `BlockedKeys` compatible, domain-separated by algorithm and curve). |
| `public_key` | DER SubjectPublicKeyInfo encoded as hexadecimal. |
| `cert_sha256` | SHA-256 of the accepted DER certificate when available. |
| `key_algorithm`, `key_size`, `ec_curve` | Parsed public-key algorithm, bit size, and canonical EC curve name (e.g. `secp256r1`, `secp384r1`). |
| `validated_type` | `DV`, `OV`, `IV`, `EV`, or empty, derived from policy OIDs. |
| `is_precert` | `1` only for a critical CT Precertificate Poison extension. |
| `notbefore`, `notafter` | Parsed certificate validity timestamps. |
| `public_key_source` | Source that supplied the accepted key. |
| `public_key_obtained_at` | UTC acceptance timestamp. |
| `crl_verification_status` | Cryptographic CRL verification tier: `verified_ccadb_ca`, `verified_delegated_signer`, `legacy_unverified`, or `unverified`. |
| `cert_sig_verified` | `1` when leaf certificate DER was cryptographically verified against its CCADB issuing CA. |
| `evidence_crl_sha256` | SHA-256 of the archived signed DER CRL evidencing this revocation (foreign key to `crl_evidence.csv` / `crl_evidence`). |
| `crt_sh_url` | Convenience serial search URL; not a unique record identifier. |

## CRL Evidence CSV

Releases also include `crl_evidence.csv.gz` (uncompressed `crl_evidence.csv` in local exports),
providing a lightweight lookup table from `evidence_crl_sha256` to archived Internet Archive
evidence URLs:

| Field | Meaning |
|:--|:--|
| `crl_sha256` | Primary key; SHA-256 of canonical DER CRL bytes. |
| `url` | Disclosed CRL distribution URL from CCADB. |
| `issuer`, `aki` | Signed CRL issuer DN and Authority Key Identifier hex. |
| `this_update`, `next_update`, `crl_number` | Signed CRL header timestamps and monotonic number. |
| `ca_cert_sha256` | SHA-256 of verifying CCADB CA certificate (`ca_certificates.sha256_fp`). |
| `verification_status`, `chain_trusted` | CRL verification tier and whether the issuer chains to an included root. |
| `fetched_at`, `size_bytes` | UTC retrieval timestamp and DER CRL byte size. |
| `key_compromise_count`, `new_records_count`, `backfilled_records_count` | Key-compromise entry counts observed in the CRL. |
| `archive_bundle` | Weekly ZIP bundle filename containing this CRL (`evidence-YYYY-MM-DD-partNN.zip`). |
| `archive_uri` | Direct Internet Archive URL serving this exact signed CRL member via HTTP GET / Range. |
| `archived_at` | UTC timestamp when the bundle was archived to Internet Archive. |

## Fingerprints And Exact Lookup Semantics

The dataset exports two complementary public-key fingerprints:

1. **`spki_sha256` (recommended for new integrations)**: `SHA-256` of the complete DER-encoded
   `SubjectPublicKeyInfo`. Because SPKI embeds the ASN.1 `AlgorithmIdentifier` (algorithm OID,
   RSA exponent, and EC named curve), an exact match on `spki_sha256` establishes identical
   algorithm, curve/parameters, and public key material across RSA, EC, Ed25519, Ed448, and
   future algorithms.
2. **`key_hash` (`dwk_blocklists` compatibility)**:
   - RSA: `SHA-256` of unsigned big-endian modulus `n` bytes with leading zero bytes removed
     (intentionally independent of public exponent `e` so re-encoding the same compromised
     modulus cannot bypass screening).
   - EC: `SHA-256` of unsigned big-endian public-point `X` coordinate bytes with leading zero
     bytes removed (independent of `Y` sign and compressed/uncompressed encoding; does not
     include curve OID — confirm algorithm/curve via `spki_sha256` or `public_key`).
   - Ed25519 / Ed448: `SHA-256` of DER SubjectPublicKeyInfo (identical to `spki_sha256`).

## Lightweight Fast-Reject & Exact Hash Sets

- **`compromised_keys.bf`**: `dwk_blocklists`-compatible Bloom Filter (0.1% target false-positive
  rate) keyed by `key_hash` for O(1) in-memory fast rejection. Hits should always be
  confirmed against an exact store from the same release (`CompromisedKeyChecker` does this
  automatically).
- **`compromised_spki_sha256.bin.zst`**: Zstandard-compressed concatenation of sorted unique
  32-byte `spki_sha256` digests that any language can query via O(log N) binary search over
  `mmap` with zero false positives.

## Release Metadata

`db-manifest.json` is the unified release manifest declaring `version`, `schema_version`
(`4.0`), `generated_at`, `total_keys`, `files` (compressed & uncompressed SHA-256 digests
and sizes), `database` (compressed/uncompressed digests, schema columns, table counts,
SQLite integrity result), `sync_status`, and `misses_report`. `SHA256SUMS` covers all 7
distributed release assets.
