"""Centralized configuration via environment variables."""

import os

# Optional compatible CT search provider
CT_SERVER_HOST = os.environ.get("CT_SERVER_HOST", "")

# crt.sh PostgreSQL direct connection (public read-only)
CRTSH_PG_DSN = os.environ.get("CRTSH_PG_DSN", "postgresql://guest@crt.sh:5432/certwatch")

# crt.sh supplementation mode: "postgres" or "http"
CRTSH_MODE = os.environ.get("CRTSH_MODE", "postgres")

# Database
DB_PATH = os.environ.get("COMPROMISED_KEYS_DB", "compromised_keys.db")

# Output directories
DATA_DIR = os.environ.get("COMPROMISED_KEYS_DATA_DIR", "data/latest")
CACHE_DIR = os.environ.get("COMPROMISED_KEYS_CACHE_DIR", "cache")
EVIDENCE_DIR = os.environ.get("COMPROMISED_KEYS_EVIDENCE_DIR", "evidence")

# CCADB AllCertificateRecords REST API
CCADB_API_URL = os.environ.get(
    "CCADB_API_URL",
    "https://ccadb.my.site.com/services/apexrest/v1/allcertificaterecords",
)
CCADB_PEM_URL_TEMPLATE = os.environ.get(
    "CCADB_PEM_URL_TEMPLATE",
    "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade={decade}",
)
CCADB_API_START_DECADE = int(os.environ.get("CCADB_API_START_DECADE", "1990"))
CCADB_API_END_DECADE = int(os.environ.get("CCADB_API_END_DECADE", "2100"))
CCADB_CACHE_TTL_HOURS = int(os.environ.get("CCADB_CACHE_TTL_HOURS", "24"))
CCADB_PEM_CACHE_TTL_HOURS = int(os.environ.get("CCADB_PEM_CACHE_TTL_HOURS", "168"))
CCADB_MAX_ATTEMPTS = int(os.environ.get("CCADB_MAX_ATTEMPTS", "6"))
CCADB_RETRY_DELAY_SECONDS = int(os.environ.get("CCADB_RETRY_DELAY_SECONDS", "60"))
CCADB_RETRY_MAX_DELAY_SECONDS = int(os.environ.get("CCADB_RETRY_MAX_DELAY_SECONDS", "300"))

# Download & verification settings
CRL_DOWNLOAD_CONCURRENCY = int(os.environ.get("CRL_DOWNLOAD_CONCURRENCY", "50"))
CRL_MAX_RETRIES = int(os.environ.get("CRL_MAX_RETRIES", "3"))
CRL_MAX_BYTES = int(os.environ.get("CRL_MAX_BYTES", str(128 * 1024 * 1024)))
CRL_PARSE_WORKERS = int(os.environ.get("CRL_PARSE_WORKERS", str(min(4, os.cpu_count() or 1))))
CRL_VERIFY_SIGNATURES = os.environ.get("COMPROMISED_KEYS_VERIFY_CRL", "true").lower() not in {
    "0",
    "false",
    "no",
}

# Evidence archival settings
EVIDENCE_ARCHIVE_MAX_BYTES = int(
    os.environ.get("EVIDENCE_ARCHIVE_MAX_BYTES", str(100 * 1024 * 1024))
)
IA_ITEM_PREFIX = os.environ.get("IA_ITEM_PREFIX", "trustasia-compromised-keys-evidence")
IA_UPLOAD_MAX_ATTEMPTS = int(os.environ.get("IA_UPLOAD_MAX_ATTEMPTS", "12"))
IA_UPLOAD_BASE_DELAY_SECONDS = int(os.environ.get("IA_UPLOAD_BASE_DELAY_SECONDS", "30"))
IA_UPLOAD_MAX_DELAY_SECONDS = int(os.environ.get("IA_UPLOAD_MAX_DELAY_SECONDS", "300"))
IA_CAPACITY_WAIT_SECONDS = int(os.environ.get("IA_CAPACITY_WAIT_SECONDS", "3600"))
IA_INTER_BUNDLE_DELAY_SECONDS = int(os.environ.get("IA_INTER_BUNDLE_DELAY_SECONDS", "5"))

# CT query settings
CT_BATCH_SIZE = int(os.environ.get("CT_BATCH_SIZE", "1000"))
CT_CONCURRENCY = int(os.environ.get("CT_CONCURRENCY", "5"))
CT_MAX_RETRIES = int(os.environ.get("CT_MAX_RETRIES", "3"))
CT_TIMEOUT_SECONDS = int(os.environ.get("CT_TIMEOUT_SECONDS", "600"))

# crt.sh PostgreSQL batch size (serials per SQL query)
CRTSH_PG_BATCH_SIZE = int(os.environ.get("CRTSH_PG_BATCH_SIZE", "20"))
CRTSH_MAX_SECONDS = int(os.environ.get("CRTSH_MAX_SECONDS", "3600"))

# crt.sh HTTP crawler settings
CRTSH_HTTP_CONCURRENCY = int(os.environ.get("CRTSH_HTTP_CONCURRENCY", "5"))

# Sync interval (hours)
SYNC_INTERVAL_HOURS = int(os.environ.get("SYNC_INTERVAL_HOURS", "6"))
