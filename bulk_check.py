"""Bulk check: many links at once, for security teams and moderators.

Quick mode judges each address (address model, rules, brand look-alikes, known-bad lists):
about a millisecond per link, up to 1,000 links. Full mode also opens every page (brand and logo
comparison, WHOIS), four at a time, up to 100 links.
"""

from __future__ import annotations

import csv
import io
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List

import link_check

MAX_QUICK = 1000
MAX_FULL = 100
_URL = re.compile(r"(?:https?://|www\.)[^\s<>\"',;]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>\"',;]*)?", re.I)


def parse_links(text: str = "", csv_bytes: bytes = b"") -> List[str]:
    """Links from pasted text (one per line, or anywhere in the text) and/or a CSV file."""
    candidates: List[str] = []
    if csv_bytes:
        decoded = csv_bytes.decode("utf-8-sig", "replace")
        rows = list(csv.reader(io.StringIO(decoded)))
        if rows:
            header = [cell.strip().lower() for cell in rows[0]]
            column = next((header.index(name) for name in ("url", "link", "domain", "website") if name in header), None)
            for row in rows[1:] if column is not None else rows:
                cells = [row[column]] if column is not None and column < len(row) else row
                for cell in cells:
                    candidates.extend(_URL.findall(cell))
    candidates.extend(_URL.findall(text or ""))
    links, seen = [], set()
    for link in candidates:
        link = link.rstrip(".,);]>'\"")
        if link and link.lower() not in seen:
            seen.add(link.lower())
            links.append(link)
    return links


def run(links: List[str], open_pages: bool, progress: Callable[[int], None]) -> Dict[str, object]:
    def one(link: str) -> Dict[str, object]:
        try:
            result = link_check.check_link(link, open_page=open_pages)
        except link_check.LinkCheckError as error:
            return {"url": link, "level": None, "label": "Not a link", "score": None, "reason": str(error), "domain": ""}
        except Exception:
            return {"url": link, "level": None, "label": "Error", "score": None, "reason": "The check failed.", "domain": ""}
        return {"url": link, "level": result["level"], "label": result["label"], "score": result["score"],
                "domain": result["domain"], "reason": result["signals"][0]["text"] if result["signals"] else "No warning signs."}

    rows: List[Dict[str, object]] = []
    if open_pages:
        with ThreadPoolExecutor(max_workers=4) as pool:
            for row in pool.map(one, links):
                rows.append(row)
                progress(len(rows))
    else:
        for link in links:
            rows.append(one(link))
            if len(rows) % 25 == 0:
                progress(len(rows))
    order = {"high": 0, "elevated": 1, "low": 2, None: 3}
    rows.sort(key=lambda row: (order[row["level"]], -(row["score"] or 0)))
    counts = {level: sum(1 for row in rows if row["level"] == level) for level in ("high", "elevated", "low")}
    counts["invalid"] = sum(1 for row in rows if row["level"] is None)
    return {"rows": rows, "counts": counts, "open_pages": open_pages}


def to_csv(result: Dict[str, object]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["link", "verdict", "risk_score", "domain", "main_reason"])
    for row in result["rows"]:
        link = str(row["url"])
        if link[:1] in ("=", "+", "-", "@"):
            link = "'" + link
        writer.writerow([link, row["label"], "" if row["score"] is None else row["score"], row["domain"], row["reason"]])
    return buffer.getvalue()
