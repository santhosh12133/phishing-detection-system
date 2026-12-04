"""Measure the link check on a labelled list of URLs.

Input: a CSV file with a URL column and a label column. Labels such as phishing/bad/malicious/1
count as phishing; legitimate/benign/good/safe/0 count as genuine. Column names are detected
(url/URL/link and label/status/type/result).

    python evaluate_links.py urls.csv --sample 10000            # address-only, no network (fast)
    python evaluate_links.py urls.csv --sample 500 --live -j 8  # opens every site (slow)

--offline (default) judges each link from its address alone, the same as the app does when a site
cannot be opened. --live runs the full check: page, brand, logo comparison, WHOIS and the model.

A result counts as "phishing" when the verdict is Phishing; --strict also counts Suspicious.
Writes a summary to the console and every wrong answer to <input>-mistakes.csv.
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

PHISHING = {"phishing", "phish", "bad", "malicious", "malware", "defacement", "1", "-1", "true", "spam"}
GENUINE = {"legitimate", "legit", "benign", "good", "safe", "0", "false", "clean"}


def _read(path: Path):
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        columns = {name.lower().strip(): name for name in reader.fieldnames or []}
        url_column = next((columns[name] for name in ("url", "link", "domain", "website") if name in columns), None)
        label_column = next((columns[name] for name in ("label", "status", "type", "result", "class") if name in columns), None)
        if not url_column or not label_column:
            sys.exit("Could not find URL and label columns in {} (found: {}).".format(path, ", ".join(columns)))
        rows = []
        for row in reader:
            url = (row.get(url_column) or "").strip()
            label = (row.get(label_column) or "").strip().lower()
            if not url:
                continue
            if label in PHISHING:
                rows.append((url, True))
            elif label in GENUINE:
                rows.append((url, False))
        return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--sample", type=int, default=0, help="test this many rows, half phishing and half genuine")
    parser.add_argument("--live", action="store_true", help="open every website (slow; needs internet)")
    parser.add_argument("--strict", action="store_true", help="count Suspicious as a phishing prediction too")
    parser.add_argument("-j", "--jobs", type=int, default=4, help="parallel checks in --live mode")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--feeds", action="store_true", help="also use the known-bad lists (off by default)")
    parser.add_argument("--json", type=Path, help="also write the headline numbers to this JSON file")
    args = parser.parse_args()

    if not args.live:
        os.environ["URL_CHECK_WHOIS"] = "0"
    if not args.feeds:
        # The test sets come from Phishing.Database, which is also one of the known-bad lists, so a
        # fair test of the detection itself leaves the lists out.
        os.environ["THREAT_FEEDS"] = "0"
    import link_check
    import live_analysis

    if not args.live:
        def no_network(*_args, **_kwargs):
            raise live_analysis.LiveAnalysisError("Offline evaluation: the page was not opened.", 502)
        live_analysis._fetch_resource = no_network
        link_check._official_icon_bytes = lambda brand: None

    rows = _read(args.csv)
    if args.sample:
        random.seed(args.seed)
        phishing = [row for row in rows if row[1]]
        genuine = [row for row in rows if not row[1]]
        half = args.sample // 2
        rows = random.sample(phishing, min(half, len(phishing))) + random.sample(genuine, min(half, len(genuine)))
        random.shuffle(rows)
    print("Testing {} links ({} phishing, {} genuine), {} mode".format(
        len(rows), sum(1 for row in rows if row[1]), sum(1 for row in rows if not row[1]),
        "live" if args.live else "address-only"))

    def run(row):
        url, is_phishing = row
        try:
            result = link_check.check_link(url)
            return url, is_phishing, result["level"], result["score"], "; ".join(s["key"] for s in result["signals"])
        except link_check.LinkCheckError as error:
            return url, is_phishing, "invalid", None, str(error)
        except Exception as error:  # keep going; count it
            return url, is_phishing, "error", None, repr(error)[:200]

    started = time.time()
    results = []
    with ThreadPoolExecutor(max_workers=max(1, args.jobs if args.live else 1)) as pool:
        futures = [pool.submit(run, row) for row in rows]
        for done, future in enumerate(as_completed(futures), 1):
            results.append(future.result())
            if done % 500 == 0 or done == len(rows):
                print("  {}/{} checked ({:.0f} s)".format(done, len(rows), time.time() - started), flush=True)

    flagged_levels = {"high", "elevated"} if args.strict else {"high"}
    tp = fp = tn = fn = 0
    skipped = Counter()
    mistakes = []
    levels = Counter()
    for url, is_phishing, level, score, why in results:
        if level in ("invalid", "error"):
            skipped[level] += 1
            continue
        levels[(is_phishing, level)] += 1
        predicted = level in flagged_levels
        if predicted and is_phishing:
            tp += 1
        elif predicted and not is_phishing:
            fp += 1
            mistakes.append((url, "genuine", level, score, why))
        elif not predicted and is_phishing:
            fn += 1
            mistakes.append((url, "phishing", level, score, why))
        else:
            tn += 1

    total = tp + fp + tn + fn
    def pct(value, whole):
        return "{:.1f}%".format(100.0 * value / whole) if whole else "n/a"
    print()
    print("Counted as phishing: {}".format(" or ".join(sorted({"high": "Phishing", "elevated": "Suspicious"}[l]
                                                              for l in flagged_levels))))
    print("Accuracy            {}  ({} of {})".format(pct(tp + tn, total), tp + tn, total))
    print("Phishing caught     {}  ({} of {} phishing links)".format(pct(tp, tp + fn), tp, tp + fn))
    print("Precision           {}  (of links we flagged, share that were phishing)".format(pct(tp, tp + fp)))
    print("Genuine wrongly flagged {}  ({} of {} genuine links)".format(pct(fp, fp + tn), fp, fp + tn))
    print()
    print("Verdicts by true label:")
    for truth in (True, False):
        counts = {name: levels[(truth, level)] for level, name in (("high", "Phishing"), ("elevated", "Suspicious"),
                                                                   ("low", "Looks safe"))}
        print("  {:9} -> {}".format("phishing" if truth else "genuine", ", ".join(
            "{} {}".format(name, count) for name, count in counts.items())))
    if skipped:
        print("Not checked: {}".format(dict(skipped)))

    if args.json:
        import json

        genuine_total = sum(levels[(False, level)] for level in ("high", "elevated", "low"))
        phishing_total = sum(levels[(True, level)] for level in ("high", "elevated", "low"))
        args.json.write_text(json.dumps({
            "phishing_verdict": round(levels[(True, "high")] / max(1, phishing_total), 4),
            "phishing_or_suspicious": round((levels[(True, "high")] + levels[(True, "elevated")]) / max(1, phishing_total), 4),
            "genuine_called_phishing": round(levels[(False, "high")] / max(1, genuine_total), 4),
            "genuine_called_suspicious": round(levels[(False, "elevated")] / max(1, genuine_total), 4),
        }, indent=2))

    out = args.csv.with_name(args.csv.stem + "-mistakes.csv")
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["url", "true_label", "verdict", "score", "signals"])
        writer.writerows(mistakes)
    print("\nWrong answers written to {}".format(out))


if __name__ == "__main__":
    main()
