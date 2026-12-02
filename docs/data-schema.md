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
| `key_hash` | Legacy `dwk_blocklists`-compatible fingerprint used by the Bloom Filter and `compromised_key_hashes.bin`. |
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
| `evidence_crl_sha256` | SHA-256 of the archived signed DER CRL evidencing this revocation. |
| `crt_sh_url` | Convenience serial search URL; not a unique record identifier. |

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

## Lightweight Exact Binary Hash Sets

In addition to the Bloom Filter (`compromised_keys.bf`, 0.1% target false-positive rate),
releases include two sorted 32-byte raw SHA-256 binary files compressed with Zstandard:

- `compromised_spki_sha256.bin.zst` (standard SPKI SHA-256 digests)
- `compromised_key_hashes.bin.zst` (`key_hash` digests)

After decompression, each file is a concatenation of sorted unique 32-byte digests that
any language can query via O(log N) binary search over `mmap` with zero false positives.

## Release Metadata

`metadata.json` declares schema version `4.0`, release version, timestamp, key count,
filenames, and SHA-256 digests. `db-manifest.json` adds uncompressed/compressed database
digests, sizes, schema columns, table counts, SQLite integrity result, and sync report.
`SHA256SUMS` covers every distributed release asset.
For published CSV and binary hash sets, `files.<kind>` describes the compressed asset and
`files.<kind>.uncompressed` describes the original file, including its filename, digest,
and size.
