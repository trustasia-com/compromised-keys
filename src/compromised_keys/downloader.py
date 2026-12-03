import asyncio
import base64
import binascii
import csv
import hashlib
import json
import logging
import os
import re
import time
from typing import Dict, List, Optional, Tuple

import aiohttp
import requests

from compromised_keys import config
from compromised_keys.atomic_io import atomic_write
from compromised_keys.ca_store import parse_ccadb_pem_csv
from compromised_keys.parser import is_tls_capable_intermediate
from compromised_keys.public_http import PublicResolver, public_url_middleware, validate_public_url

logger = logging.getLogger(__name__)

CCADB_FIELD_SETS = ("PertainingToCertificatesIssued", "Capabilities")
CCADB_CACHE_FIELDS = (
    "Salesforce Record ID",
    "CA Owner",
    "Certificate Name",
    "SHA-256 Fingerprint",
    "Parent SHA-256 Fingerprint",
    "TLS Capable",
    "SMIME Capable",
    "Code Signing Capable",
    "Technically Constrained",
    "Mozilla Status",
    "Chrome Status",
    "Apple Status",
    "Microsoft Status",
    "Revocation Status",
    "Certificate Record Type",
    "JSON Array of All Full CRL URLs",
    "JSON Array of Partitioned CRLs",
)

_PEM_CRL_RE = re.compile(
    rb"-----BEGIN X509 CRL-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END X509 CRL-----"
)


def _normalize_crl_envelope(content: bytes) -> bytes:
    """Fast O(1) PEM/DER CRL envelope check without full ASN.1 entry parsing.

    Rejects HTTP 200 HTML/text error pages and truncated responses in microseconds
    so the asyncio download loop is never blocked by parsing massive CRLs. Full
    ASN.1 and signature verification happens once inside the parser worker pool.
    """
    if not content:
        raise ValueError("Empty CRL response")

    data = content
    if b"-----BEGIN X509 CRL-----" in content[:1024]:
        match = _PEM_CRL_RE.search(content)
        if not match:
            raise ValueError("Malformed PEM CRL")
        try:
            data = base64.b64decode(b"".join(match.group(1).split()), validate=True)
        except (ValueError, binascii.Error) as error:
            raise ValueError("Invalid base64 in PEM CRL") from error

    if len(data) < 8 or data[0] != 0x30:
        raise ValueError("CRL response is not a DER SEQUENCE")

    # Parse DER outer SEQUENCE length.
    first_len = data[1]
    if first_len < 0x80:
        header_len = 2
        body_len = first_len
    elif first_len == 0x80:
        raise ValueError("Indefinite-length BER CRL is not supported")
    else:
        num_len_bytes = first_len & 0x7F
        if num_len_bytes > 4 or len(data) < 2 + num_len_bytes:
            raise ValueError("Invalid DER length header in CRL")
        header_len = 2 + num_len_bytes
        body_len = int.from_bytes(data[2:header_len], "big")

    if header_len + body_len != len(data):
        raise ValueError(
            f"Truncated or trailing data in DER CRL (expected {header_len + body_len}, got {len(data)})"
        )
    # First element of CertificateList MUST be TBSCertList (SEQUENCE = 0x30).
    if header_len >= len(data) or data[header_len] != 0x30:
        raise ValueError("CRL outer SEQUENCE does not start with TBSCertList")
    return data


class CCADBRequestError(RuntimeError):
    def __init__(self, message, diagnostic):
        super().__init__(message)
        self.diagnostic = diagnostic


class Downloader:
    def __init__(
        self,
        cache_dir: str = "",
        max_retries: int = 0,
        concurrency: int = 0,
        data_manager=None,
    ):
        self.cache_dir = cache_dir or config.CACHE_DIR
        self.max_retries = max_retries or config.CRL_MAX_RETRIES
        self.concurrency = concurrency or config.CRL_DOWNLOAD_CONCURRENCY
        self.data_manager = data_manager
        self.ccadb_failure = None
        if (
            min(
                config.CCADB_MAX_ATTEMPTS,
                config.CCADB_RETRY_DELAY_SECONDS,
                config.CCADB_RETRY_MAX_DELAY_SECONDS,
            )
            < 1
        ):
            raise ValueError("CCADB attempts and retry delays must be positive")
        if (
            min(self.concurrency, self.max_retries, config.CRL_MAX_BYTES, config.CRL_PARSE_WORKERS)
            < 1
        ):
            raise ValueError(
                "CRL concurrency, retries, parser workers, and size limit must be positive"
            )
        os.makedirs(self.cache_dir, exist_ok=True)

    @staticmethod
    def _ccadb_section(record: Dict, name: str) -> Dict:
        section = record.get(name, {})
        return section if isinstance(section, dict) else {}

    @staticmethod
    def _ccadb_json_array(value) -> str:
        if value is None or value == "":
            return "[]"
        if isinstance(value, str):
            if not value.strip():
                return "[]"
            value = json.loads(value)
        if value is None or value == "":
            return "[]"
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise ValueError("CCADB CRL URLs must be an array of strings")
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    @classmethod
    def _flatten_ccadb_record(cls, record: Dict) -> Dict[str, str]:
        certificate = cls._ccadb_section(record, "CertificateInformation")
        data = cls._ccadb_section(record, "CertificateData")
        endpoints = cls._ccadb_section(record, "PertainingToCertificatesIssued")
        capabilities = cls._ccadb_section(record, "Capabilities")
        root_store = cls._ccadb_section(record, "RootStoreStatus")
        revocation = cls._ccadb_section(record, "RevocationInformation")
        row = {
            "Salesforce Record ID": certificate.get("CCADBUniqueID", ""),
            "CA Owner": certificate.get("CAOwner", ""),
            "Certificate Name": certificate.get("CertificateName", ""),
            "SHA-256 Fingerprint": data.get("SHA256Fingerprint", ""),
            "Parent SHA-256 Fingerprint": data.get("ParentSHA256Fingerprint", ""),
            "TLS Capable": capabilities.get("TLSCapable", ""),
            "SMIME Capable": capabilities.get("SMIMECapable", ""),
            "Code Signing Capable": capabilities.get("CodeSigningCapable", ""),
            "Technically Constrained": data.get("TechnicallyConstrained", ""),
            "Mozilla Status": root_store.get("MozillaStatus", ""),
            "Chrome Status": root_store.get("ChromeStatus", ""),
            "Apple Status": root_store.get("AppleStatus", ""),
            "Microsoft Status": root_store.get("MicrosoftStatus", ""),
            "Revocation Status": revocation.get("RevocationStatus", ""),
            "Certificate Record Type": certificate.get("CertificateRecordType", ""),
        }
        # Only eligible intermediates supply CRLs; unrelated malformed fields must
        # not block their snapshot. Retain every record for scope statistics.
        eligible = is_tls_capable_intermediate(row)
        for column, field in (
            ("JSON Array of All Full CRL URLs", "JSONArrayOfAllFullCRLURLs"),
            ("JSON Array of Partitioned CRLs", "JSONArrayOfPartitionedCRLs"),
        ):
            try:
                row[column] = cls._ccadb_json_array(endpoints.get(field)) if eligible else "[]"
            except (TypeError, ValueError) as error:
                raise ValueError(
                    f"Invalid CCADB record {row['Salesforce Record ID']!r} field {field}: {error}"
                ) from error
        return row

    def _request_ccadb_page(
        self,
        session: requests.Session,
        url: str,
        decade: int,
        page_number: int,
    ) -> Dict:
        payload = {
            "filters": {
                "notBeforeDecade": decade,
                "PageNumber": page_number,
            },
            "fieldSets": list(CCADB_FIELD_SETS),
        }
        for attempt in range(config.CCADB_MAX_ATTEMPTS):
            try:
                response = session.post(url, json=payload, timeout=60)
                response.raise_for_status()
                body = response.json()
                if not isinstance(body, dict):
                    raise ValueError("response body is not a JSON object")
                if str(body.get("Status", "")).casefold() == "error":
                    raise ValueError(body.get("Message") or "CCADB API returned an error")
                if not isinstance(body.get("Data"), list):
                    raise ValueError("response Data is not a list")
                meta = body.get("Meta")
                pagination = meta.get("Pagination") if isinstance(meta, dict) else None
                if not isinstance(pagination, dict):
                    raise ValueError("response is missing Meta.Pagination")
                return body
            except (requests.RequestException, TypeError, ValueError) as error:
                status = (
                    error.response.status_code
                    if isinstance(error, requests.HTTPError) and error.response is not None
                    else None
                )
                retryable = (
                    status in {408, 429}
                    or (status is not None and 500 <= status <= 599)
                    or isinstance(error, (requests.ConnectionError, requests.Timeout))
                ) and not isinstance(error, requests.exceptions.SSLError)
                code = (
                    "ccadb_http_error"
                    if status is not None
                    else (
                        "ccadb_invalid_response"
                        if isinstance(error, (TypeError, ValueError))
                        else "ccadb_network_error"
                    )
                )
                diagnostic = {
                    "error_code": code,
                    "http_status": status,
                    "attempts": attempt + 1,
                    "retryable": retryable,
                    "decade": decade,
                    "page": page_number,
                }
                logger.warning(
                    "CCADB API decade %d page %d attempt %d/%d failed: %s",
                    decade,
                    page_number,
                    attempt + 1,
                    config.CCADB_MAX_ATTEMPTS,
                    error,
                )
                if not retryable or attempt + 1 == config.CCADB_MAX_ATTEMPTS:
                    raise CCADBRequestError(
                        f"CCADB API decade {decade} page {page_number} failed: {error}",
                        diagnostic,
                    ) from error
                delay = min(
                    config.CCADB_RETRY_DELAY_SECONDS * 2**attempt,
                    config.CCADB_RETRY_MAX_DELAY_SECONDS,
                )
                logger.warning(
                    "Retrying CCADB decade %d page %d in %d seconds", decade, page_number, delay
                )
                time.sleep(delay)

    def _download_ccadb_partition(
        self,
        session: requests.Session,
        url: str,
        decade: int,
    ) -> List[Dict]:
        records = []
        page_number = 1
        expected_total = None

        while page_number:
            body = self._request_ccadb_page(session, url, decade, page_number)
            pagination = body["Meta"]["Pagination"]
            current_page = int(pagination.get("CurrentPageNumber", 0))
            next_page = int(pagination.get("NextPageNumber", 0))
            total_records = int(pagination.get("TotalRecords", 0))

            if current_page != page_number:
                raise ValueError(f"CCADB API returned page {current_page}, expected {page_number}")
            if next_page and next_page <= page_number:
                raise ValueError(
                    f"CCADB API returned invalid next page {next_page} after {page_number}"
                )
            if expected_total is None:
                expected_total = total_records
            elif expected_total != total_records:
                raise ValueError(
                    f"CCADB API total changed from {expected_total} to {total_records}"
                )

            records.extend(body["Data"])
            page_number = next_page

        if len(records) != expected_total:
            raise ValueError(
                f"CCADB API decade {decade} returned {len(records)} of {expected_total} records"
            )
        return records

    @staticmethod
    def _has_required_ccadb_columns(filepath: str) -> bool:
        try:
            with open(filepath, newline="", encoding="utf-8-sig") as handle:
                reader = csv.reader(handle)
                header = next(reader, None)
        except (OSError, csv.Error, UnicodeError):
            return False
        if not header:
            return False
        return set(CCADB_CACHE_FIELDS).issubset(header)

    def download_ccadb_records(self, url: str = "") -> Optional[str]:
        """Fetch the paginated CCADB API and return a normalized local snapshot."""
        url = url or config.CCADB_API_URL
        self.ccadb_failure = None
        filename = "ccadb_api_all_certificate_records.csv"
        filepath = os.path.join(self.cache_dir, filename)
        cache_ttl = max(config.CCADB_CACHE_TTL_HOURS, 0) * 3600

        if (
            cache_ttl
            and os.path.isfile(filepath)
            and os.path.getsize(filepath) > 0
            and time.time() - os.path.getmtime(filepath) < cache_ttl
        ):
            if self._has_required_ccadb_columns(filepath):
                logger.info("Using cached CCADB API snapshot at %s", filepath)
                return filepath
            logger.info(
                "Cached CCADB API snapshot at %s is missing required schema columns; refreshing",
                filepath,
            )

        start_decade = config.CCADB_API_START_DECADE
        end_decade = config.CCADB_API_END_DECADE
        if (
            start_decade < 1990
            or end_decade > 2100
            or start_decade % 10
            or end_decade % 10
            or start_decade > end_decade
        ):
            logger.error("Invalid CCADB API decade range: %d-%d", start_decade, end_decade)
            self.ccadb_failure = {"error_code": "ccadb_invalid_configuration", "retryable": False}
            return None

        temp_path = f"{filepath}.tmp"
        try:
            all_records = []
            with requests.Session() as session:
                for decade in range(start_decade, end_decade + 1, 10):
                    partition = self._download_ccadb_partition(session, url, decade)
                    all_records.extend(partition)
                    logger.info("CCADB API decade %d: %d records", decade, len(partition))

            with open(temp_path, "w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=CCADB_CACHE_FIELDS)
                writer.writeheader()
                writer.writerows(self._flatten_ccadb_record(record) for record in all_records)
            os.replace(temp_path, filepath)
            logger.info("CCADB API snapshot saved to %s (%d records)", filepath, len(all_records))
            return filepath
        except Exception as error:
            self.ccadb_failure = (
                error.diagnostic
                if isinstance(error, CCADBRequestError)
                else {
                    "error_code": "ccadb_local_io_error"
                    if isinstance(error, OSError)
                    else "ccadb_invalid_data",
                    "retryable": False,
                }
            )
            logger.error("Failed to synchronize CCADB API: %s", error)
            if os.path.exists(temp_path):
                os.remove(temp_path)
            return None

    def download_ccadb_pems(self, url_template: str = "") -> Dict[str, bytes]:
        """Download and cache CCADB CA PEM CSVs by decade, returning {sha256_fp: der_bytes}."""
        url_template = url_template or config.CCADB_PEM_URL_TEMPLATE
        pem_dir = os.path.join(self.cache_dir, "ccadb_pems")
        os.makedirs(pem_dir, exist_ok=True)
        cache_ttl = max(config.CCADB_PEM_CACHE_TTL_HOURS, 0) * 3600
        start_decade = config.CCADB_API_START_DECADE
        end_decade = min(config.CCADB_API_END_DECADE, 2030)

        pems_by_fp: Dict[str, bytes] = {}
        with requests.Session() as session:
            for decade in range(start_decade, end_decade + 1, 10):
                filepath = os.path.join(pem_dir, f"ccadb_pems_{decade}.csv")
                use_cache = (
                    cache_ttl
                    and os.path.isfile(filepath)
                    and os.path.getsize(filepath) > 0
                    and time.time() - os.path.getmtime(filepath) < cache_ttl
                )
                if not use_cache:
                    url = url_template.format(decade=decade)
                    downloaded = False
                    for attempt in range(min(3, config.CCADB_MAX_ATTEMPTS)):
                        try:
                            resp = session.get(url, timeout=120)
                            if resp.status_code == 200 and resp.content:
                                with atomic_write(filepath, "wb") as handle:
                                    handle.write(resp.content)
                                downloaded = True
                                break
                            if resp.status_code in {404}:
                                downloaded = True
                                break
                            logger.warning(
                                "CCADB PEM decade %d returned HTTP %d (attempt %d)",
                                decade,
                                resp.status_code,
                                attempt + 1,
                            )
                        except requests.RequestException as error:
                            logger.warning(
                                "CCADB PEM decade %d failed (attempt %d): %s",
                                decade,
                                attempt + 1,
                                error,
                            )
                        if attempt + 1 < min(3, config.CCADB_MAX_ATTEMPTS):
                            time.sleep(min(5 * (attempt + 1), 30))
                    if not downloaded and not os.path.isfile(filepath):
                        continue
                if os.path.isfile(filepath) and os.path.getsize(filepath) > 0:
                    try:
                        parsed = parse_ccadb_pem_csv(filepath)
                        pems_by_fp.update(parsed)
                        logger.info(
                            "Loaded %d verified CCADB CA certificates for decade %d",
                            len(parsed),
                            decade,
                        )
                    except Exception as error:
                        logger.warning("Failed to parse CCADB PEM decade %d: %s", decade, error)
        return pems_by_fp

    def _record_success(
        self,
        url: str,
        content_hash: str,
        *,
        etag: Optional[str] = None,
        last_modified: Optional[str] = None,
        batch_successes: Optional[List] = None,
    ):
        if batch_successes is not None:
            batch_successes.append((url, content_hash, etag, last_modified))
            return
        if not self.data_manager:
            return
        try:
            self.data_manager.record_crl_success(
                url, content_hash, etag=etag, last_modified=last_modified
            )
        except Exception as e:
            logger.debug(f"Failed to record CRL success for {url}: {e}")

    def _record_failure(
        self,
        url: str,
        status: int,
        error: str,
        *,
        batch_failures: Optional[List] = None,
    ):
        if batch_failures is not None:
            batch_failures.append((url, status, error))
            return
        if not self.data_manager:
            return
        try:
            self.data_manager.record_crl_failure(url, status, error)
        except Exception as e:
            logger.debug(f"Failed to record CRL failure for {url}: {e}")

    def _crl_filepath(self, url: str) -> str:
        url_hash = hashlib.sha256(url.encode()).hexdigest()
        return os.path.join(self.cache_dir, f"crl_{url_hash}.crl")

    async def _download_crl_with_retry(
        self,
        session: aiohttp.ClientSession,
        url: str,
        semaphore: asyncio.Semaphore,
        *,
        cache_state: Optional[Dict[str, Dict[str, Optional[str]]]] = None,
        batch_successes: Optional[List] = None,
        batch_failures: Optional[List] = None,
        force_reparse: bool = False,
    ) -> Optional[Tuple[str, bool]]:
        filepath = self._crl_filepath(url)
        cached = (cache_state or {}).get(url)
        file_exists = os.path.isfile(filepath)

        request_headers: Dict[str, str] = {}
        if cached and file_exists:
            if cached.get("etag"):
                request_headers["If-None-Match"] = cached["etag"]
            if cached.get("last_modified"):
                request_headers["If-Modified-Since"] = cached["last_modified"]

        last_status: int = -1
        last_error: str = ""

        async with semaphore:
            for attempt in range(self.max_retries):
                try:
                    validate_public_url(url)
                    timeout = aiohttp.ClientTimeout(total=30, connect=10)
                    get_kwargs = {"timeout": timeout, "allow_redirects": True}
                    if request_headers:
                        get_kwargs["headers"] = request_headers
                    async with session.get(url, **get_kwargs) as response:
                        last_status = response.status
                        headers = getattr(response, "headers", None) or {}
                        etag = headers.get("ETag") or headers.get("etag")
                        last_modified = headers.get("Last-Modified") or headers.get("last-modified")

                        if (
                            response.status == 304
                            and file_exists
                            and cached
                            and cached.get("last_hash")
                        ):
                            content_hash = cached["last_hash"]
                            self._record_success(
                                url,
                                content_hash,
                                etag=etag or cached.get("etag"),
                                last_modified=last_modified or cached.get("last_modified"),
                                batch_successes=batch_successes,
                            )
                            needs_parsing = force_reparse or (
                                cached.get("parsed_hash") != content_hash
                            )
                            return filepath, needs_parsing

                        if response.status == 200:
                            chunks = bytearray()
                            async for chunk in response.content.iter_chunked(64 * 1024):
                                if len(chunks) + len(chunk) > config.CRL_MAX_BYTES:
                                    raise ValueError("CRL response exceeds CRL_MAX_BYTES")
                                chunks.extend(chunk)
                            content = _normalize_crl_envelope(bytes(chunks))
                            content_hash = hashlib.sha256(content).hexdigest()

                            unchanged = False
                            if file_exists:
                                if cached and cached.get("last_hash") == content_hash:
                                    unchanged = True
                                else:
                                    with open(filepath, "rb") as f:
                                        unchanged = (
                                            hashlib.sha256(f.read()).hexdigest() == content_hash
                                        )

                            if unchanged:
                                self._record_success(
                                    url,
                                    content_hash,
                                    etag=etag,
                                    last_modified=last_modified,
                                    batch_successes=batch_successes,
                                )
                                if force_reparse:
                                    needs_parsing = True
                                elif cached is not None:
                                    needs_parsing = cached.get("parsed_hash") != content_hash
                                else:
                                    needs_parsing = (
                                        self.data_manager is not None
                                        and self.data_manager.crl_needs_parsing(url, content_hash)
                                    )
                                return filepath, needs_parsing

                            with atomic_write(filepath, "wb") as f:
                                f.write(content)
                            self._record_success(
                                url,
                                content_hash,
                                etag=etag,
                                last_modified=last_modified,
                                batch_successes=batch_successes,
                            )
                            logger.debug(f"Downloaded updated CRL from {url}")
                            return filepath, True
                        elif response.status in (403, 404, 410):
                            logger.debug(f"CRL {url} returned {response.status}, skipping.")
                            self._record_failure(
                                url,
                                response.status,
                                f"HTTP {response.status}",
                                batch_failures=batch_failures,
                            )
                            return None
                        else:
                            last_error = f"HTTP {response.status}"
                            log = (
                                logger.warning if attempt == self.max_retries - 1 else logger.debug
                            )
                            log(f"CRL {url} returned {response.status} (attempt {attempt + 1})")
                except asyncio.TimeoutError:
                    last_status = -1
                    last_error = "timeout"
                    log = logger.warning if attempt == self.max_retries - 1 else logger.debug
                    log(f"CRL {url} timeout (attempt {attempt + 1})")
                except aiohttp.ClientError as e:
                    last_status = -1
                    last_error = f"client error: {e}"
                    log = logger.warning if attempt == self.max_retries - 1 else logger.debug
                    log(f"CRL {url} client error: {e} (attempt {attempt + 1})")
                except Exception as e:
                    last_status = -2
                    last_error = f"unexpected: {e}"
                    logger.error(f"CRL {url} unexpected error: {e}")
                    self._record_failure(
                        url, last_status, last_error, batch_failures=batch_failures
                    )
                    return None

                if attempt < self.max_retries - 1:
                    await asyncio.sleep(1 * (attempt + 1))

            self._record_failure(
                url, last_status, last_error or "unknown", batch_failures=batch_failures
            )
            return None

    async def _download_crl_group(
        self,
        session: aiohttp.ClientSession,
        urls: List[str],
        semaphore: asyncio.Semaphore,
        downloads: Optional[Dict] = None,
        *,
        cache_state: Optional[Dict[str, Dict[str, Optional[str]]]] = None,
        batch_successes: Optional[List] = None,
        batch_failures: Optional[List] = None,
        force_reparse: bool = False,
    ) -> Optional[Tuple[str, bool]]:
        """Try equivalent CRL URLs in order and stop after the first success."""
        for url in urls:
            if downloads is None:
                result = await self._download_crl_with_retry(
                    session,
                    url,
                    semaphore,
                    cache_state=cache_state,
                    batch_successes=batch_successes,
                    batch_failures=batch_failures,
                    force_reparse=force_reparse,
                )
            else:
                if url not in downloads:
                    downloads[url] = asyncio.create_task(
                        self._download_crl_with_retry(
                            session,
                            url,
                            semaphore,
                            cache_state=cache_state,
                            batch_successes=batch_successes,
                            batch_failures=batch_failures,
                            force_reparse=force_reparse,
                        )
                    )
                result = await downloads[url]
            if result is not None:
                return result
        return None

    async def download_crl_groups(
        self,
        url_groups: List[List[str]],
        *,
        force_reparse: bool = False,
    ) -> List[Tuple[str, bool]]:
        """Download logical CRLs, using each inner URL list as ordered mirrors."""
        results = []
        semaphore = asyncio.Semaphore(self.concurrency)
        candidate_count = sum(len(urls) for urls in url_groups)
        logger.info(
            "Downloading %d logical CRLs from %d candidate URLs with concurrency %d...",
            len(url_groups),
            candidate_count,
            self.concurrency,
        )

        cache_state = self.data_manager.get_crl_cache_state() if self.data_manager else None
        batch_successes: List = []
        batch_failures: List = []

        def _flush_batches() -> None:
            if not self.data_manager or (not batch_successes and not batch_failures):
                return
            succ = list(batch_successes)
            fail = list(batch_failures)
            batch_successes.clear()
            batch_failures.clear()
            try:
                self.data_manager.record_crl_batch(succ, fail)
            except Exception as exc:
                logger.warning("Failed to flush CRL status batch: %s", exc)

        resolver = PublicResolver()
        connector = aiohttp.TCPConnector(
            limit=self.concurrency, limit_per_host=10, resolver=resolver
        )
        try:
            async with aiohttp.ClientSession(
                connector=connector,
                middlewares=(public_url_middleware,),
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as session:
                groups = iter(url_groups)
                downloads = {}
                completed = 0

                async def worker():
                    nonlocal completed
                    for urls in groups:
                        result = await self._download_crl_group(
                            session,
                            urls,
                            semaphore,
                            downloads,
                            cache_state=cache_state,
                            batch_successes=batch_successes,
                            batch_failures=batch_failures,
                            force_reparse=force_reparse,
                        )
                        if result is not None:
                            results.append(result)
                        completed += 1
                        if len(batch_successes) + len(batch_failures) >= 500:
                            _flush_batches()
                        if completed % 1000 == 0 or completed == len(url_groups):
                            logger.info(
                                "Logical CRL download progress: %d/%d", completed, len(url_groups)
                            )

                await asyncio.gather(
                    *(worker() for _ in range(min(self.concurrency, len(url_groups))))
                )
        finally:
            _flush_batches()
            await resolver.close()

        success_count = len(results)
        fail_count = len(url_groups) - success_count
        logger.info(
            f"CRL Download Summary: {success_count} logical CRLs successful, "
            f"{fail_count} failed out of {len(url_groups)} total"
        )
        return results
