"""Small in-process background jobs for long checks (bulk check, look-alike search).

Each job runs in a thread and reports progress; the page that started it shows that progress and
the result. Jobs live in memory (the last 30 are kept), so they disappear on restart, which is fine
for results that are also offered as a CSV download.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import OrderedDict
from typing import Callable, Dict, Optional

logger = logging.getLogger(__name__)
_MAX_JOBS = 30
_lock = threading.Lock()
_jobs: "OrderedDict[str, Dict[str, object]]" = OrderedDict()


def start(kind: str, owner: str, total: int, work: Callable[[Callable[[int], None]], Dict[str, object]],
          params: Optional[Dict[str, object]] = None) -> str:
    """Run work(progress) in a thread; progress(n) records how many items are done."""
    job_id = uuid.uuid4().hex
    job = {"id": job_id, "kind": kind, "owner": owner, "status": "running", "done": 0, "total": total,
           "params": params or {}, "started_at": time.time(), "result": None, "error": None}
    with _lock:
        _jobs[job_id] = job
        while len(_jobs) > _MAX_JOBS:
            _jobs.popitem(last=False)

    def progress(done: int) -> None:
        with _lock:
            job["done"] = done

    def run() -> None:
        try:
            result = work(progress)
            with _lock:
                job.update(status="finished", result=result, done=job["total"], seconds=round(time.time() - job["started_at"]))
        except Exception as error:  # report, never crash the server
            logger.exception("Background job %s failed", kind)
            with _lock:
                job.update(status="failed", error=str(error)[:300])

    threading.Thread(target=run, name="job-" + kind, daemon=True).start()
    return job_id


def get(job_id: str, kind: str) -> Optional[Dict[str, object]]:
    with _lock:
        job = _jobs.get(job_id)
        return dict(job) if job and job["kind"] == kind else None
