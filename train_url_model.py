"""Train and evaluate the Gradient Boosting URL models.

    python train_url_model.py            # grid search (a few minutes), writes model.pkl + metrics
    python train_url_model.py --quick    # fixed parameters (seconds)

Evaluation is honest by construction:
- exact duplicate rows are removed first (5,205 of 11,054 rows in the original CSV), so the same
  row can never be in both the training and the test split;
- hyperparameters are chosen by 5-fold cross-validation on the training split only;
- the reported test metrics come from the untouched 20% test split.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

import numpy as np

import url_model


def evaluate(quick: bool) -> dict:
    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.metrics import (
        accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score,
    )
    from sklearn.model_selection import GridSearchCV, StratifiedKFold, cross_val_score, train_test_split

    raw, data = url_model.load_dataset()
    labels = data["class"].to_numpy()
    train_index, test_index = train_test_split(
        np.arange(len(data)), test_size=0.2, random_state=42, stratify=labels
    )
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    models, report = {}, {}
    for profile, columns in url_model.PROFILES.items():
        x_train = data.loc[train_index, list(columns)].to_numpy()
        x_test = data.loc[test_index, list(columns)].to_numpy()
        y_train, y_test = labels[train_index], labels[test_index]

        if quick:
            params = {key: value for key, value in url_model.DEFAULT_PARAMS.items() if key != "random_state"}
        else:
            search = GridSearchCV(
                GradientBoostingClassifier(random_state=42),
                {"n_estimators": [100, 300], "learning_rate": [0.05, 0.1, 0.3], "max_depth": [3, 4, 5]},
                cv=folds, scoring="accuracy", n_jobs=-1,
            )
            search.fit(x_train, y_train)
            params = search.best_params_

        model = GradientBoostingClassifier(random_state=42, **params)
        cv_scores = cross_val_score(model, x_train, y_train, cv=folds, scoring="accuracy")
        model.fit(x_train, y_train)
        predicted = model.predict(x_test)
        phishing_column = list(model.classes_).index(-1)
        phishing_scores = model.predict_proba(x_test)[:, phishing_column]
        matrix = confusion_matrix(y_test, predicted, labels=[-1, 1])

        models[profile] = model
        report[profile] = {
            "description": url_model.PROFILE_DESCRIPTIONS[profile],
            "features": list(columns),
            "params": params,
            "cv_accuracy_mean": round(float(cv_scores.mean()), 4),
            "cv_accuracy_std": round(float(cv_scores.std()), 4),
            "test_accuracy": round(float(accuracy_score(y_test, predicted)), 4),
            "test_precision_phishing": round(float(precision_score(y_test, predicted, pos_label=-1)), 4),
            "test_recall_phishing": round(float(recall_score(y_test, predicted, pos_label=-1)), 4),
            "test_f1_phishing": round(float(f1_score(y_test, predicted, pos_label=-1)), 4),
            "test_roc_auc": round(float(roc_auc_score(y_test == -1, phishing_scores)), 4),
            "confusion_matrix": {
                "labels": ["phishing", "legitimate"],
                "rows_true_columns_predicted": matrix.tolist(),
            },
        }
        print(
            "{:16s} test acc {:.4f}  phishing P {:.4f} R {:.4f}  AUC {:.4f}  params {}".format(
                profile, report[profile]["test_accuracy"], report[profile]["test_precision_phishing"],
                report[profile]["test_recall_phishing"], report[profile]["test_roc_auc"], params,
            )
        )

    bundle = {
        "format": url_model.BUNDLE_FORMAT,
        "sklearn_version": url_model._sklearn_version(),
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "profiles": {name: list(columns) for name, columns in url_model.PROFILES.items()},
        "models": models,
    }
    url_model.save_bundle(bundle)

    counts = data["class"].value_counts()
    metrics = {
        "generated_at": bundle["trained_at"],
        "algorithm": "GradientBoostingClassifier (scikit-learn {})".format(bundle["sklearn_version"]),
        "dataset": {
            "file": "model/phishing.csv",
            "rows_original": int(len(raw)),
            "rows_after_deduplication": int(len(data)),
            "duplicates_removed": int(len(raw) - len(data)),
            "phishing_rows": int(counts.get(-1, 0)),
            "legitimate_rows": int(counts.get(1, 0)),
            "train_rows": int(len(train_index)),
            "test_rows": int(len(test_index)),
            "split": "stratified 80/20, random_state=42",
        },
        "excluded_features": url_model.EXCLUDED_FEATURES,
        "profiles": report,
        "caveat": (
            "Metrics are measured on the UCI Phishing Websites dataset. Live URLs differ from that "
            "dataset, so real-world accuracy must be measured separately on recent, labelled URLs."
        ),
    }
    url_model.METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--quick", action="store_true", help="skip the grid search")
    arguments = parser.parse_args(argv)
    evaluate(arguments.quick)
    print("Saved {} and {}".format(url_model.MODEL_PATH.name, url_model.METRICS_PATH.relative_to(url_model.PROJECT_ROOT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
