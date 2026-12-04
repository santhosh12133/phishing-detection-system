"""Time-limited, cached WHOIS lookups for the domain-age features.

Uses the ``python-whois`` package (imported as ``whois``). The previously pinned ``whois`` package
exposes a different API, so it is detected and treated as "unavailable" instead of failing silently.
Set ``URL_CHECK_WHOIS=0`` to disable lookups (for example where port 43 is blocked).
"""

from __future__ import annotations

import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

_TIMEOUT_SECONDS = float(os.environ.get("URL_CHECK_WHOIS_TIMEOUT", "6"))
_CACHE_SECONDS = 6 * 60 * 60
_CACHE_LIMIT = 512
_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="whois")
_cache: Dict[str, Tuple[float, Optional["WhoisResult"]]] = {}
_cache_lock = threading.Lock()
_warned = False


@dataclass
class WhoisResult:
    found: bool
    creation_date: Optional[datetime] = None
    expiration_date: Optional[datetime] = None
    domain_names: List[str] = field(default_factory=list)


def enabled() -> bool:
    return os.environ.get("URL_CHECK_WHOIS", "1").strip().lower() not in ("0", "false", "no", "off")


def _first_date(value) -> Optional[datetime]:
    if isinstance(value, (list, tuple)):
        dates = [item for item in value if isinstance(item, datetime)]
        return min(dates) if dates else None
    return value if isinstance(value, datetime) else None


def _query(domain: str) -> Optional[WhoisResult]:
    global _warned
    try:
        import whois  # python-whois
    except ImportError:
        if not _warned:
            logger.warning("python-whois is not installed; WHOIS-based URL features are disabled.")
            _warned = True
        return None
    if not hasattr(whois, "whois"):
        if not _warned:
            logger.warning("The installed 'whois' package is not python-whois; WHOIS features are disabled.")
            _warned = True
        return None

    try:
        record = whois.whois(domain)
    except Exception as error:  # python-whois raises PywhoisError for "no match".
        if "no match" in str(error).lower() or "not found" in str(error).lower():
            return WhoisResult(found=False)
        logger.info("WHOIS lookup failed for %s: %s", domain, error.__class__.__name__)
        return None

    names = record.get("domain_name") if hasattr(record, "get") else None
    if isinstance(names, str):
        names = [names]
    names = [str(name).lower() for name in (names or []) if name]
    creation = _first_date(record.get("creation_date") if hasattr(record, "get") else None)
    expiration = _first_date(record.get("expiration_date") if hasattr(record, "get") else None)
    if not names and creation is None and expiration is None:
        return WhoisResult(found=False)
    return WhoisResult(found=True, creation_date=creation, expiration_date=expiration, domain_names=names)


def lookup(domain: str) -> Optional[WhoisResult]:
    """Return a WhoisResult, or None when WHOIS is disabled, unavailable or too slow."""
    if not enabled() or not domain:
        return None
    now = time.monotonic()
    with _cache_lock:
        cached = _cache.get(domain)
        if cached and now - cached[0] < _CACHE_SECONDS:
            return cached[1]

    future = _executor.submit(_query, domain)
    try:
        result = future.result(timeout=_TIMEOUT_SECONDS)
    except FutureTimeout:
        logger.info("WHOIS lookup timed out for %s", domain)
        return None
    except Exception:
        return None

    if result is None:
        return None  # Do not cache transient failures.
    with _cache_lock:
        if len(_cache) >= _CACHE_LIMIT:
            _cache.pop(next(iter(_cache)))
        _cache[domain] = (now, result)
    return result
