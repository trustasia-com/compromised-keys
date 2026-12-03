# Data Model

The SQLite database uses schema version 4 (with automatic lossless migration from
schema version 3) and separates certificate facts, cryptographic trust/evidence, and
provider-specific query state.

| Table | Purpose |
|:--|:--|
| `revoked_certs` | Serial and issuer identity, revocation & observation dates, AKI provenance, dual public-key fingerprints (`key_hash`, `spki_sha256`), EC curve, certificate metadata, and cryptographic CRL/leaf verification provenance. |
| `ca_certificates` | CCADB root and intermediate CA certificates (`cert_der`), trust-store inclusion status, capabilities (`tls_capable`, `smime_capable`, `code_signing_capable`), and evaluated chain trust. |
| `crl_evidence` | Content-addressed inventory of archived signed DER CRLs that introduced new or backfilled `keyCompromise` evidence (coalesced losslessly within unarchived weekly windows before weekly Internet Archive upload), with bundle and Internet Archive URIs. |
| `lookup_state` | Outcome, miss/error counters and next retry for each `(serial_number, issuer, source)`; resolved rows are pruned once a public key is accepted. |
| `record_exclusions` | Exact operator exclusions with reason, actor, timestamps and optional expiry. |
| `crl_status` | CCADB source attribution, HTTP validators (`etag`, `last_modified`), verification status, download health and parsing checkpoint. |
| `sync_runs`, `source_runs` | Complete-run and per-source statistics and status. |

Serial and AKI are lowercase hexadecimal. CT requests convert these values to bytes
and then Base64; the stored values remain hexadecimal.
Certificate identities cannot be null or empty. Validation type and precertificate
flags are constrained to their documented values; unknown values remain null.

`crl_status.last_hash` identifies downloaded content. `parsed_hash` commits in the
same transaction as the corresponding revocation rows.
The pending-record index contains only active records with a missing public key or
key hash; it does not duplicate public-key material.

## Record Metadata

- `validated_type`: `DV`, `OV`, `IV`, `EV`, or null, derived from certificate policy OIDs.
- `is_precert=1`: the certificate contains the critical CT Precertificate Poison extension.
- `public_key_source` and `public_key_obtained_at`: accepted-key provenance and timestamp.
- `cleaned_at`: records with a value are inactive and excluded from lookup and export.
- `cleanup_reason`: the reason associated with an inactive record.

Runtime state and exclusions are not interchangeable with certificate facts.
Normal synchronization does not delete historical records.
See [published fields](data-schema.md) and [retry rules](sources-and-retries.md).
