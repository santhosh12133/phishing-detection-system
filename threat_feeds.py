"""Public lists of known phishing and malware links, refreshed in the background.

Sources (free, no API key):
  Phishing.Database  active phishing domains   github.com/mitchellkrogza/Phishing.Database
  OpenPhish          community phishing feed   openphish.com
  URLhaus            online malware links      urlhaus.abuse.ch  (needs URLHAUS_AUTH_KEY, free)

A link whose exact address, or whose host, is on a list is reported with the list's name. Hosts
are stored as 8-byte hashes in a sorted array (about 4 MB for 500,000 hosts), so the lists fit on
a 512 MB server.

Settings: THREAT_FEEDS=0 switches the lists off; THREAT_FEEDS_REFRESH_HOURS (default 6).
The download starts on first use in each worker process, never blocks a check, and a failed
download keeps the previous copy.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

import numpy as np

logger = logging.getLogger(__name__)

FEEDS: Tuple[Tuple[str, str, str], ...] = (
    # (name, url, kind) - kind "hosts": one host per line; "urls": one link per line
    ("Phishing.Database", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/"
                          "phishing-domains-ACTIVE.txt", "hosts"),
    ("OpenPhish", "https://openphish.com/feed.txt", "urls"),
    # abuse.ch retired the open download in November 2026; the v2 export needs a free Auth-Key
    # (auth.abuse.ch). Set URLHAUS_AUTH_KEY to use it; without a key URLhaus is skipped.
    ("URLhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{urlhaus_key}/urls_online.txt", "urls"),
)
_MAX_DOWNLOAD_BYTES = 40_000_000
_TIMEOUT_SECONDS = 60


def enabled() -> bool:
    return os.environ.get("THREAT_FEEDS", "1").strip().lower() not in ("0", "false", "no", "off")


def _refresh_seconds() -> float:
    try:
        return max(0.5, float(os.environ.get("THREAT_FEEDS_REFRESH_HOURS", "6"))) * 3600
    except ValueError:
        return 6 * 3600


def _hash(value: str) -> int:
    # 8-byte BLAKE2b: the same in every process, so a saved snapshot can be loaded by another
    # process (the accuracy test). Loading 392,000 hosts takes about 0.4 s of CPU.
    return int.from_bytes(hashlib.blake2b(value.encode("utf-8", "ignore"), digest_size=8).digest(), "big")


def normalise_host(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def normalise_url(url: str) -> str:
    """Scheme-less, lower-case host, no trailing slash or fragment: how links are compared."""
    url = re.sub(r"^[a-z][a-z0-9+.-]*://", "", (url or "").strip(), flags=re.I).split("#", 1)[0]
    host, _, rest = url.partition("/")
    return (normalise_host(host) + ("/" + rest if rest else "")).rstrip("/")


@dataclass
class _Lists:
    hosts: Dict[str, np.ndarray] = field(default_factory=dict)   # feed name -> sorted uint64 host hashes
    urls: Dict[str, np.ndarray] = field(default_factory=dict)    # feed name -> sorted uint64 link hashes
    counts: Dict[str, int] = field(default_factory=dict)
    updated_at: Optional[float] = None


_lists = _Lists()
_lock = threading.Lock()
_started_pid: Optional[int] = None


def _sorted_hashes(values: Iterable[str]) -> np.ndarray:
    hashes = []
    for index, value in enumerate(values):
        if value:
            hashes.append(_hash(value))
        if index % 20000 == 19999:
            time.sleep(0.01)  # let web requests run between chunks on a small server
    return np.unique(np.array(hashes, dtype=np.uint64))


def _contains(array: Optional[np.ndarray], value: str) -> bool:
    if array is None or not len(array) or not value:
        return False
    key = np.uint64(_hash(value))
    index = int(np.searchsorted(array, key))
    return index < len(array) and array[index] == key


def parse(kind: str, text: str) -> Tuple[List[str], List[str]]:
    """(hosts, urls) from a feed's text. Comment lines and blanks are skipped."""
    hosts, urls = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")):
            continue
        if kind == "hosts":
            hosts.append(normalise_host(line.split()[0]))
        else:
            urls.append(normalise_url(line))
            try:
                hosts.append(normalise_host(urlsplit(line if "://" in line else "http://" + line).hostname or ""))
            except ValueError:
                continue
    return hosts, urls


def load(name: str, kind: str, text: str) -> int:
    """Replace one feed's entries. Returns the number of entries kept."""
    hosts, urls = parse(kind, text)
    host_array, url_array = _sorted_hashes(hosts), _sorted_hashes(urls)
    with _lock:
        if kind == "hosts":
            _lists.hosts[name] = host_array
        else:
            # A link list says that *this link* is bad; its host may be a shared or hacked site,
            # so hosts from link lists are only used for hosts that are not established sites.
            _lists.urls[name] = url_array
            _lists.hosts[name] = host_array
        _lists.counts[name] = len(hosts if kind == "hosts" else urls)
        _lists.updated_at = time.time()
    return _lists.counts[name]


def _download(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "PhishingDetection/1.0 (+threat-feed refresh)"})
    with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:  # noqa: S310 (fixed https URLs)
        body = response.read(_MAX_DOWNLOAD_BYTES + 1)
    if len(body) > _MAX_DOWNLOAD_BYTES:
        raise ValueError("feed larger than the download limit")
    return body.decode("utf-8", "replace")


def _snapshot_path():
    import history
    return history.db_path().with_name("threat_feeds.npz")


def save_snapshot() -> None:
    """Write the loaded lists to disk so another process can use them without downloading."""
    with _lock:
        arrays = {"hosts__" + name: array for name, array in _lists.hosts.items()}
        arrays.update({"urls__" + name: array for name, array in _lists.urls.items()})
        counts = dict(_lists.counts)
    if not arrays:
        return
    try:
        path = _snapshot_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name("threat_feeds.tmp.npz")
        np.savez(temporary, counts=np.array([json_counts(counts)]), **arrays)
        temporary.replace(path)
    except OSError as error:
        logger.warning("Could not save the threat-feed snapshot: %s", error)


def json_counts(counts: Dict[str, int]) -> str:
    import json
    return json.dumps(counts)


def load_snapshot() -> bool:
    """Load lists saved by save_snapshot(). Returns False when there is no snapshot."""
    import json
    try:
        with np.load(_snapshot_path()) as data:
            hosts = {key[7:]: data[key] for key in data.files if key.startswith("hosts__")}
            urls = {key[6:]: data[key] for key in data.files if key.startswith("urls__")}
            counts = json.loads(str(data["counts"][0]))
    except (OSError, ValueError, KeyError):
        return False
    with _lock:
        _lists.hosts.update(hosts)
        _lists.urls.update(urls)
        _lists.counts.update(counts)
        _lists.updated_at = time.time()
    return True


def refresh_once() -> None:
    for name, url, kind in FEEDS:
        if "{urlhaus_key}" in url:
            key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
            if not key or not key.isalnum():
                continue
            url = url.format(urlhaus_key=key)
        time.sleep(1)
        try:
            count = load(name, kind, _download(url))
            logger.info("Threat feed %s loaded: %d entries", name, count)
        except Exception as error:  # keep the previous copy
            logger.warning("Threat feed %s could not be refreshed: %s", name, str(error).replace(
                os.environ.get("URLHAUS_AUTH_KEY", "") or "\0", "***"))


def _loop() -> None:
    while True:
        refresh_once()
        save_snapshot()
        time.sleep(_refresh_seconds())


def start() -> None:
    """Start the refresh thread once per worker process (threads do not survive a fork)."""
    global _started_pid
    if not enabled() or _started_pid == os.getpid() or os.environ.get("THREAT_FEEDS_NO_REFRESH") == "1":
        return
    with _lock:
        if _started_pid == os.getpid():
            return
        _started_pid = os.getpid()
    threading.Thread(target=_loop, name="threat-feeds", daemon=True).start()


def lookup(url: str, host: str, host_is_established: bool) -> Optional[Dict[str, str]]:
    """The first list that reports this link, as {'feed', 'match'}; None when no list does.

    host_is_established: an official brand domain or popular site. For those only an exact link
    match counts, because one bad page on a big site must not condemn the whole site.
    """
    if not enabled():
        return None
    start()
    link = normalise_url(url)
    plain_host = normalise_host(host)
    with _lock:
        url_lists = dict(_lists.urls)
        host_lists = dict(_lists.hosts)
    for name, array in url_lists.items():
        if _contains(array, link):
            return {"feed": name, "match": "link"}
    if host_is_established:
        return None
    for name, array in host_lists.items():
        if _contains(array, plain_host):
            return {"feed": name, "match": "site"}
    return None


def status() -> Dict[str, object]:
    with _lock:
        return {"enabled": enabled(), "counts": dict(_lists.counts), "updated_at": _lists.updated_at}
