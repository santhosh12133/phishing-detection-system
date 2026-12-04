"""Train the address model (address_model.py) from public link lists.

Sources used for the shipped model (all public on GitHub):
  phishing   mitchellkrogza/Phishing.Database      phishing-links-ACTIVE.txt  (reported, active phishing)
  genuine    faizann24/Using-machine-learning-to-detect-malicious-URLs  data/data.csv rows labelled good
  genuine    zer0h/top-1000000-domains             top-1000000-domains         (home pages, and sign-in /
             account pages of the top 50,000 sites, made from common path patterns)

    python train_address_model.py --phishing phishing-links-ACTIVE.txt --genuine-csv data.csv \
        --top-domains top-1000000-domains --exclude test10k.csv

--exclude removes every link whose host appears in an evaluation file, so the test stays unseen.
Writes model/address_model.npz and model/address_model_metrics.json.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from datetime import datetime, timezone
from urllib.parse import urlsplit

import numpy as np

import address_model


def _host(url: str) -> str:
    try:
        return (urlsplit("http://" + address_model.normalise(url)).hostname or "").lower()
    except ValueError:
        return ""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--phishing", required=True)
    parser.add_argument("--genuine-csv", required=True)
    parser.add_argument("--top-domains", required=True)
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--platforms", help="hosting platforms (one domain per line) to leave out of the popular list")
    parser.add_argument("--per-class", type=int, default=200_000)
    parser.add_argument("--seed", type=int, default=11)
    args = parser.parse_args()
    random.seed(args.seed)

    excluded = set()
    for path in args.exclude:
        with open(path, newline="", errors="replace") as handle:
            excluded.update(_host(row["url"]) for row in csv.DictReader(handle))

    def keep(url):
        host = _host(url)
        return bool(host) and host not in excluded

    with open(args.phishing, errors="replace") as handle:
        phishing = [line.strip() for line in handle if line.strip() and keep(line.strip())]
    with open(args.genuine_csv, newline="", errors="replace") as handle:
        genuine_paths = [row[0] for row in csv.reader(handle) if len(row) > 1 and row[1] == "good" and keep(row[0])]
    with open(args.top_domains, errors="replace") as handle:
        genuine_home = [line.strip() + "/" for line in handle if line.strip() and keep(line.strip())]

    # Genuine sign-in, account and app pages of popular sites. Without these the model learns that
    # words such as "login" or "account" mean phishing, and flags paypal.com/signin.
    platforms = set()
    if args.platforms:
        with open(args.platforms) as handle:
            platforms = {line.strip() for line in handle if line.strip()}
    with open(args.top_domains, errors="replace") as handle:
        popular = [line.strip() for index, line in enumerate(handle) if index < 50_000 and line.strip()]
    popular = [domain for domain in popular if domain not in platforms and keep(domain)]
    paths = ["login", "signin", "sign-in", "account", "account/login", "accounts/login/", "auth/login", "my-account",
             "myaccount", "user/login", "login.php", "login.htm", "signin?return=%2F", "secure/login", "dashboard",
             "settings/security", "account/verify", "verify-email", "password/reset", "checkout", "cart", "billing",
             "profile", "home", "en-us/account", "in/", "app", "web/", "portal/", "customer/account/login/",
             "auth/realms/main/protocol/openid-connect/auth?client_id=web", "oauth2/authorize?client_id=app",
             "update", "confirm?token=a1b2c3", "support/contact", "help/account"]
    subdomains = ["", "", "", "login.", "accounts.", "account.", "my.", "secure.", "auth.", "app.", "id.",
                  "signin.", "online.", "portal.", "dashboard.", "web.", "mail."]
    synthetic = ["{}{}/{}".format(random.choice(subdomains), random.choice(popular), random.choice(paths))
                 for _ in range(args.per_class // 4)]

    per_class = args.per_class
    phishing = random.sample(phishing, min(per_class, len(phishing)))
    genuine = (random.sample(genuine_paths, min(per_class * 2 // 5, len(genuine_paths)))
               + random.sample(genuine_home, min(per_class * 7 // 20, len(genuine_home)))
               + synthetic)
    texts = [address_model.normalise(url) for url in phishing + genuine]
    labels = np.array([1] * len(phishing) + [0] * len(genuine))
    print("training on {} phishing and {} genuine links".format(len(phishing), len(genuine)))

    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import accuracy_score, roc_auc_score

    vectors = address_model.vectoriser()
    features = vectors.transform(texts)
    train_x, valid_x, train_y, valid_y = train_test_split(features, labels, test_size=0.1, random_state=args.seed,
                                                          stratify=labels)
    model = LogisticRegression(C=4.0, max_iter=2000, solver="liblinear")
    model.fit(train_x, train_y)
    probabilities = model.predict_proba(valid_x)[:, 1]
    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "phishing_links": len(phishing),
        "genuine_links": len(genuine),
        "validation_accuracy": round(float(accuracy_score(valid_y, probabilities >= 0.5)), 4),
        "validation_auc": round(float(roc_auc_score(valid_y, probabilities)), 4),
    }
    print(metrics)
    np.savez_compressed(address_model.MODEL_PATH, coef=model.coef_[0].astype(np.float32),
                        intercept=np.float32(model.intercept_[0]))
    with open(address_model.MODEL_PATH.with_name("address_model_metrics.json"), "w") as handle:
        json.dump(metrics, handle, indent=2)


if __name__ == "__main__":
    main()
