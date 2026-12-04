"""Measure the text rules and the logo model on the datasets shipped with the project.

    python evaluate_models.py --text     # rule set on model/text_bert_synthetic.csv
    python evaluate_models.py --logo     # model.h5 on Dataset/Fake and Dataset/Real (needs TensorFlow)

Results are written to model/text_rules_metrics.json and model/logo_metrics.json and shown on the
Performance page. (The URL model is evaluated by train_url_model.py.)
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent


def _per_class(truth, predicted, labels):
    report = {}
    for label in labels:
        true_positive = sum(1 for t, p in zip(truth, predicted) if t == label and p == label)
        predicted_count = sum(1 for p in predicted if p == label)
        actual_count = sum(1 for t in truth if t == label)
        report[label] = {
            "precision": round(true_positive / predicted_count, 4) if predicted_count else 0.0,
            "recall": round(true_positive / actual_count, 4) if actual_count else 0.0,
            "support": actual_count,
        }
    return report


def evaluate_text() -> dict:
    import csv

    from text_analysis import analyze_text

    path = PROJECT_ROOT / "model" / "text_bert_synthetic.csv"
    with path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    truth, predicted = [], []
    for row in rows:
        result = analyze_text(row["text"])
        names = {finding["name"] for finding in result["findings"]}
        if "threatening_language" in names:
            label = "threat"
        elif result["level"] in ("high", "elevated"):
            label = "phishing"
        else:
            label = "low"
        truth.append(row["label"])
        predicted.append(label)
    correct = sum(1 for t, p in zip(truth, predicted) if t == p)
    metrics = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "rows": len(rows),
        "accuracy": round(correct / len(rows), 4),
        "per_class": _per_class(truth, predicted, ["low", "phishing", "threat"]),
        "dataset_note": (
            "Measured on {} template-generated (synthetic) messages labelled low, phishing or threat. "
            "The rules were refined after reviewing this set's misses, and synthetic text is easier than "
            "real email, so treat this as a consistency check, not real-world accuracy.".format(len(rows))
        ),
    }
    (PROJECT_ROOT / "model" / "text_rules_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


def evaluate_logo() -> dict:
    from logo_detection import LogoAnalysisError, analyze_logo

    image_types = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"}
    truth, predicted = [], []
    for folder, label in (("Fake", "fake"), ("Real", "real")):
        for path in sorted((PROJECT_ROOT / "Dataset" / folder).iterdir()):
            if path.suffix.lower() not in image_types:
                continue
            try:
                with path.open("rb") as image_file:
                    result = analyze_logo(image_file)
            except LogoAnalysisError as error:
                if "TensorFlow" in str(error) or "model.h5" in str(error):
                    raise SystemExit("Logo evaluation needs TensorFlow and model.h5: {}".format(error))
                continue
            truth.append(label)
            predicted.append("fake" if result["fake_probability"] >= 0.5 else "real")
    correct = sum(1 for t, p in zip(truth, predicted) if t == p)
    per_class = _per_class(truth, predicted, ["fake", "real"])
    metrics = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "images": len(truth),
        "accuracy": round(correct / len(truth), 4) if truth else 0.0,
        "precision_fake": per_class["fake"]["precision"],
        "recall_fake": per_class["fake"]["recall"],
        "per_class": per_class,
        "dataset_note": (
            "Measured on the {} images in Dataset/. If model.h5 was trained on these same images, this "
            "is training-set accuracy and overstates performance on new logos.".format(len(truth))
        ),
    }
    (PROJECT_ROOT / "model" / "logo_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--text", action="store_true")
    parser.add_argument("--logo", action="store_true")
    arguments = parser.parse_args(argv)
    if not (arguments.text or arguments.logo):
        arguments.text = arguments.logo = True
    if arguments.text:
        print(json.dumps(evaluate_text(), indent=2))
    if arguments.logo:
        print(json.dumps(evaluate_logo(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
