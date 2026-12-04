"""Live accuracy test: run the full link check (page opened, brand, logo, WHOIS) on held-out links.

Runs in a background thread on the server, which can reach the internet, over a balanced sample
of test_data/link_check_10k_b.csv (no site in it was used to train the address model). The
known-bad lists are left out of the verdict, because the test's phishing links come from one of
those lists; how many test links the lists would have caught is reported separately.
"""

from __future__ import annotations

import csv
import json
import logging
import os
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import history

logger = logging.getLogger(__name__)

TEST_FILE = Path(__file__).resolve().parent / "test_data" / "link_check_10k_b.csv"
SIZES = (100, 300, 600)

_lock = threading.Lock()


def _results_path() -> Path:
    return history.db_path().with_name("live_eval.json")


def _sample(size: int, seed: int) -> List[Dict[str, object]]:
    with TEST_FILE.open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    rng = random.Random(seed)
    phishing = [row for row in rows if row["label"] == "phishing"]
    genuine = [row for row in rows if row["label"] != "phishing"]
    picked = rng.sample(phishing, size // 2) + rng.sample(genuine, size - size // 2)
    rng.shuffle(picked)
    return [{"url": row["url"], "phishing": row["label"] == "phishing"} for row in picked]


def _check(item: Dict[str, object]) -> Dict[str, object]:
    import link_check
    import threat_feeds

    record = dict(item)
    time.sleep(0.2)  # leave CPU for web requests on a small server
    try:
        result = link_check.check_link(str(item["url"]), use_feeds=False)
    except link_check.LinkCheckError as error:
        record.update(level="invalid", error=str(error))
        return record
    except Exception as error:  # count it, keep going
        logger.exception("Live evaluation check failed")
        record.update(level="error", error=repr(error)[:200])
        return record
    listed = None
    try:
        listed = threat_feeds.lookup(result["final_url"], result["host"], bool(result["brand"] and result["brand"]["official"]))
    except Exception:
        pass
    record.update(
        level=result["level"], score=result["score"], fetched=result["fetched"],
        signals=[signal["key"] for signal in result["signals"]],
        address_model=result.get("address_model"),
        page_model=(result.get("model") or {}).get("probability"),
        page_model_profile=(result.get("model") or {}).get("profile"),
        listed=bool(listed),
    )
    return record


def _rates(records: List[Dict], predicate) -> Dict[str, object]:
    phishing = [r for r in records if r["phishing"]]
    genuine = [r for r in records if not r["phishing"]]

    def share(group, test):
        return round(sum(1 for r in group if test(r)) / len(group), 4) if group else None

    return {
        "phishing": len(phishing), "genuine": len(genuine),
        "phishing_caught": share(phishing, predicate),
        "phishing_caught_incl_suspicious": share(phishing, lambda r: r["level"] in ("high", "elevated") or predicate(r)),
        "genuine_called_phishing": share(genuine, predicate),
        "genuine_called_suspicious": share(genuine, lambda r: r["level"] == "elevated"),
    }


def _auc(records: List[Dict], key: str) -> Optional[float]:
    scored = [(r[key], r["phishing"]) for r in records if r.get(key) is not None]
    positives = [score for score, label in scored if label]
    negatives = [score for score, label in scored if not label]
    if not positives or not negatives:
        return None
    wins = sum((p > n) + 0.5 * (p == n) for p in positives for n in negatives)
    return round(wins / (len(positives) * len(negatives)), 4)


def summarise(records: List[Dict]) -> Dict[str, object]:
    done = [r for r in records if r.get("level") in ("high", "elevated", "low")]
    opened = [r for r in done if r.get("fetched")]
    not_opened = [r for r in done if not r.get("fetched")]
    is_phishing = lambda r: r["level"] == "high"  # noqa: E731
    with_lists = lambda r: r["level"] == "high" or r.get("listed")  # noqa: E731
    return {
        "checked": len(done),
        "skipped": len(records) - len(done),
        "all": _rates(done, is_phishing),
        "pages_opened": _rates(opened, is_phishing),
        "pages_not_opened": _rates(not_opened, is_phishing),
        "with_known_bad_lists": _rates(done, with_lists),
        "opened_share": {"phishing": round(sum(1 for r in done if r["phishing"] and r.get("fetched")) /
                                           max(1, sum(1 for r in done if r["phishing"])), 4),
                         "genuine": round(sum(1 for r in done if not r["phishing"] and r.get("fetched")) /
                                          max(1, sum(1 for r in done if not r["phishing"])), 4)},
        "page_model_auc_on_opened_pages": _auc(opened, "page_model"),
        "address_model_auc": _auc(done, "address_model"),
        "mistakes": [{"url": r["url"], "truth": "phishing" if r["phishing"] else "genuine", "level": r["level"],
                      "score": r.get("score"), "signals": r.get("signals", [])}
                     for r in done if (r["phishing"] and r["level"] != "high") or (not r["phishing"] and r["level"] == "high")][:200],
    }


def _progress_path() -> Path:
    return history.db_path().with_name("live_eval_progress.json")


def _write_progress(data: Dict[str, object]) -> None:
    try:
        _progress_path().parent.mkdir(parents=True, exist_ok=True)
        temporary = _progress_path().with_suffix(".tmp")
        temporary.write_text(json.dumps(data))
        temporary.replace(_progress_path())
    except OSError:
        pass


def _run(size: int, jobs: int, seed: int) -> None:
    items = _sample(size, seed)
    records: List[Dict] = []
    started = time.time()
    _write_progress({"status": "running", "total": len(items), "done": 0, "started_at": started, "size": size})
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for record in pool.map(_check, items):
            records.append(record)
            _write_progress({"status": "running", "total": len(items), "done": len(records),
                             "started_at": started, "size": size})
            if len(records) % 25 == 0:
                logger.info("Live accuracy test: %d of %d links checked", len(records), len(items))
    summary = summarise(records)
    summary.update(size=size, seed=seed, seconds=round(time.time() - started),
                   finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), test_file=TEST_FILE.name)
    try:
        _results_path().parent.mkdir(parents=True, exist_ok=True)
        _results_path().write_text(json.dumps(summary, indent=2))
    except OSError:
        logger.warning("Could not save the live evaluation results")
    _write_progress({"status": "finished", "total": len(items), "done": len(records)})


_child = None  # subprocess.Popen of the running test


def child_main(size: int, jobs: int, seed: int) -> None:
    """Entry point of the separate test program (python -m live_eval SIZE JOBS SEED).

    A fresh program, not a fork of the web server: a fork copies locks that other threads hold
    (for example inside a DNS lookup) and can stall forever. It uses the lists the web server saved
    to disk and starts no background work of its own.
    """
    import link_check
    import threat_feeds

    threat_feeds.load_snapshot()
    link_check._warm_pid = os.getpid()
    try:
        _run(size, jobs, seed)
    except Exception as error:
        logger.exception("Live accuracy test failed")
        _write_progress({"status": "failed", "error": str(error)[:300]})


def _child_running() -> bool:
    global _child
    if _child is None:
        return False
    if _child.poll() is None:
        return True
    _child = None
    return False


def start(size: int, jobs: int = 2, seed: int = 2026, in_process: bool = False) -> bool:
    """Start a run unless one is already running. Returns False when busy.

    The run happens in a separate low-priority program (in_process=True runs it in a thread, for tests).
    """
    import subprocess
    import sys

    global _child
    if size not in SIZES:
        raise ValueError("unsupported sample size")
    with _lock:
        if _child_running():
            return False
        _write_progress({"status": "running", "total": size, "done": 0, "started_at": time.time(), "size": size})
        if in_process:
            threading.Thread(target=_run, args=(size, jobs, seed), name="live-eval", daemon=True).start()
            return True
        import threat_feeds
        threat_feeds.save_snapshot()
        environment = dict(os.environ, THREAT_FEEDS_NO_REFRESH="1")
        _child = subprocess.Popen(
            [sys.executable, "-m", "live_eval", str(size), str(jobs), str(seed)],
            cwd=str(Path(__file__).resolve().parent), env=environment,
            preexec_fn=(lambda: os.nice(10)) if hasattr(os, "nice") else None,
        )
    return True


def state() -> Dict[str, object]:
    with _lock:
        running = _child_running()
    try:
        progress = json.loads(_progress_path().read_text())
    except (OSError, ValueError):
        progress = {}
    if progress.get("status") == "running" and (running or time.time() - progress.get("started_at", 0) < 5):
        return progress
    if progress.get("status") == "failed":
        return progress
    try:
        return {"status": "finished", "result": json.loads(_results_path().read_text())}
    except (OSError, ValueError):
        if progress.get("status") == "running":
            return {"status": "failed", "error": "The test stopped before it finished (the server may have restarted)."}
        return {"status": "idle"}


if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s live_eval: %(message)s")
    child_main(int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]))
