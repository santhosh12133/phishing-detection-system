# A Multi-Module Phishing Detection System with Live Website Analysis

## How to use it

Sign in and paste a link into the box on the home page. That's it. The **link check** (`/`, `POST /check`):

1. opens the website once, safely (public addresses only, no scripts run, size and time limits), following redirects;
2. reads who the page says it is: title, site name, logo, tab icon, copyright line, login wording;
3. **compares that brand with its official website** (`brands.py` lists 50 banks, payment apps, delivery services and big-tech brands, including the big Indian banks and government sites), and **compares the page's logo with the official logo** downloaded from the real site (perceptual hash);
4. adds address warning signs (look-alike spellings such as `paypa1.com`, brand names on the wrong domain, risky endings such as `.xyz`, free hosting, new domains from WHOIS, hidden redirects, emails in the link, hacked-site folders), page warning signs (password or card forms, where they send data, pressure wording) and the Gradient Boosting model;
5. gives **one verdict and a 0–100 risk score**: **Looks safe 0–29 · Suspicious 30–59 · Phishing 60–100**, with every reason and its points, and good signs.

## More ways to check

| Feature | Where | What it does |
|---|---|---|
| **QR code check** | Check a QR code (`/qr`) | Reads the QR code in a photo or screenshot (OpenCV). A link gets the full link check; a **UPI payment QR** is explained in plain words (who you would pay, how much) with a warning about "scan to receive money" scams. |
| **Email check** | Check an email (`/email`) | Upload a `.eml` file or paste the original source. Checks SPF, DKIM and DMARC, Reply-To and Return-Path, brand names in the sender name, look-alike sender domains, wording, every link (including links that show one site and go to another) and attachments (HTML, scripts, double extensions). |
| **Was this right?** | Every result | Yes/No feedback stored with the scan, shown in History and exported in the CSV, ready for retraining. |
| **Bulk check** | For teams › Bulk check (`/bulk`) | Paste links or upload a CSV. Quick mode: up to 1,000 links by address in seconds. Full mode: up to 100 links with every page opened. Results as a table and a CSV download. |
| **Look-alike domains** | For teams › Look-alike domains (`/lookalikes`) | Enter your domain; about 160-900 variations (typos, swapped or look-alike letters, extra words, other endings) are looked up in DNS, and the registered ones are scored. |
| **Chrome extension** | For teams › Extension and bot | Right-click any link › *Check this link for phishing*, or check the current page from the toolbar. Uses `POST /api/v1/check` with an API key (`extension/`, downloadable as a zip). |
| **Telegram bot** | For teams › Extension and bot | Forward a message or link to the bot and get the verdict. Set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_WEBHOOK_SECRET`, then press *Connect bot*. |
| **Known-bad lists** | Every link check | Phishing.Database and OpenPhish, refreshed every 6 hours; URLhaus too when `URLHAUS_AUTH_KEY` is set (free key from auth.abuse.ch). `THREAT_FEEDS=0` switches them off. |
| **Accuracy test** | Reference › Accuracy test (`/evaluation`) | Runs the full live check on 100-600 held-out links on the server and reports the results. |

## Accuracy of the link check (10,000 real links)

`evaluate_links.py` measures the link check on a labelled list. The shipped test set
(`test_data/link_check_10k.csv`) has 5,000 currently reported phishing links from the public
Phishing.Database project and 5,000 genuine links (pages with paths and home pages of popular sites).
It is judged from the address alone, as when a site cannot be opened; the live app also reads the page.

| | Rules only | Test 1 | Test 2 (new links) |
|---|---|---|---|
| Phishing links given the verdict Phishing | 4.1% | **76.3%** | **76.6%** |
| Phishing links given Phishing or Suspicious | 9.0% | **85.6%** | **84.9%** |
| Genuine links wrongly called Phishing | 0.04% | **0.06%** | **0.02%** |

Test 2 (`test_data/link_check_10k_b.csv`) shares no website with test 1 or the training data, and half
of its genuine links are home pages of less popular sites (rank 100,000 to 1,000,000) that are not on
the popular list; none of those was called Phishing.

**Live test** (Reference › Accuracy test, on the Render server, pages opened): 300 held-out links,
73% of phishing marked Phishing (80% with the known-bad lists), 83% Phishing or Suspicious; 3 of 150
genuine sites marked Phishing. Two of those three came from a broken certificate counting as a strong
sign; that and two other bugs it exposed are fixed. Rerun on the same 300 links after the fixes:
72.7% of phishing marked Phishing (79.3% with the lists), 1 of 150 genuine sites marked Phishing (0.7%). Only 34% of the reported phishing pages still
opened (most are taken down quickly). The old UCI page-structure model scored an AUC of 0.63 on live
pages, barely better than chance.

The **address model** (`address_model.py`, trained by `train_address_model.py`) is a logistic regression
on character 3-5-grams of 400,000 real links. No host from the test set is in its training data. It is
not applied to official brand domains or the 100,000 most visited sites (`model/popular_domains.txt`),
where sign-in paths are normal; pages on hosting platforms (`model/hosting_platforms.txt`, e.g.
`github.io`, `workers.dev`) are never treated as popular. 60 well-known genuine sign-in, banking and
government pages all come out "Looks safe". Details: `model/link_check_evaluation.json`.

    python evaluate_links.py test_data/link_check_10k.csv           # about 10 seconds
    python evaluate_links.py test_data/link_check_10k_b.csv
    python evaluate_links.py your-links.csv --live --sample 500 -j 8  # opens each site (needs internet)

The **message check** (`/text-analysis`) is on its own tab: paste an email or SMS to check its wording (credential requests, urgency, threats, prizes, parcel and KYC/PAN/Aadhaar scams, generic greetings, disguised links) with the same score bands. Every link found in the message gets a "Check this link" button.

The original separate tools are kept under **Advanced tools** in the menu:

| Tool | Route | How it works |
|---|---|---|
| Combined scan | `/full-scan` | URL, message and/or logo image in one go; the overall result is the most serious module result |
| URL model only | `/index` → `/posts` | Gradient Boosting on features from the UCI *Phishing Websites* dataset, measured on the URL, the fetched page and WHOIS |
| Page inspection | `/live-analysis` | Fetches one public landing page safely and gives an explainable rule-based score |
| Logo image check | `/logo-analysis` | Two-class image classifier `model.h5` (65 × 65 RGB), needs TensorFlow |

Also included:

* **Scan history** (`/history`): every scan from the pages and the API is saved in SQLite (`data/scans.db`). You can filter, search, open a scan, print or save a **report as PDF**, download JSON, or delete. Old scans are removed after `HISTORY_RETENTION_DAYS` (default 90). Uploaded images are never stored.
* **REST API** (`/api/v1/...`, docs at `/api-docs`): JSON endpoints for the link check (`POST /api/v1/check`), the combined scan, URL, live, text and logo checks and the history, protected by API keys (`PHISHING_API_KEYS`). The API stays switched off until you set a key.

Performance (`/performance`) and Charts (`/chart`) show metrics and class counts **computed from the project's files**; nothing is typed in by hand.

## Run locally: one command

Requires Python 3.9 or newer from https://www.python.org/downloads/ (on Windows, tick **Add python.exe to PATH**).

* **Windows:** double-click `run.bat`
* **macOS / Linux:** `./run.sh`

The first run creates a `.venv` folder and installs everything (a few minutes). It tries to install TensorFlow for the logo check; if your Python version has no TensorFlow build, the logo check is switched off and everything else still works. The browser then opens **http://127.0.0.1:5000/**. Sign in with `admin` / `admin`. Later runs start in seconds.

Manual alternative:

```bash
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt -r requirements-logo.txt   # drop the second file to skip the logo check
python serve.py --open
```

If `model.pkl` was built with a different scikit-learn version, the app rebuilds it automatically on start-up (a few seconds). `python train_url_model.py` reruns the full grid search and rewrites the metrics.

## Deploy

All options read the settings described in `.env.example`. In production, the app **refuses to start** without a strong `FLASK_SECRET_KEY` and a non-demo password (`PHISHING_APP_PASSWORD_HASH`).

| Where | How |
|---|---|
| Any Docker host / VPS | Copy `.env.example` to `.env`, fill it in, then `docker compose up -d --build`. The app listens on port 8000; put it behind HTTPS (Caddy, nginx or a cloud load balancer) and set `TRUST_PROXY_HEADERS=1`. |
| Render.com | Push to GitHub → New → Blueprint (uses `render.yaml`). Set `PHISHING_APP_PASSWORD_HASH` when asked. The free plan has too little memory for TensorFlow, so the blueprint builds without the logo check (`INSTALL_LOGO=0`). |
| Railway / Heroku-style | Uses the `Procfile` (`gunicorn ... wsgi:app`). Set the same environment variables. |
| Windows server | `python serve.py --host 0.0.0.0 --port 8000` behind IIS or nginx with HTTPS. |

Scan history lives in `data/`. Docker Compose keeps it in the `scan-data` volume. On hosts with temporary disks (such as Render's free plan), history resets on each deploy unless you attach a persistent disk at `/app/data`.

The image with the logo model is about 2.5 GB and needs about 1.5 GB of RAM. Build with `--build-arg INSTALL_LOGO=0` for a small image (about 400 MB).

Generate the two secrets with:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
python -c "from werkzeug.security import generate_password_hash as g; print(g('your-strong-password'))"
```

### Security built in

* CSRF token on every form; signed, HttpOnly, SameSite and (in production) Secure session cookies
* Password hashes supported; constant-time comparison; sign-in and analysis rate limits (per worker process)
* Security headers: CSP, X-Frame-Options DENY, nosniff, Referrer-Policy no-referrer, HSTS (production)
* The URL check and the live analyzer share one fetcher. It only allows public IPs on ports 80/443, pins the DNS answer, verifies TLS, rechecks every redirect hop (maximum 4), caps responses at 1 MB and limits each request to 25 seconds in total
* Logos are fetched only from the same site, even across redirects; images over 20 megapixels are refused before decoding
* No debug mode; friendly error pages; unexpected errors are logged

## URL model: what changed and why

The original pipeline gave every website almost the same feature values: a typo meant pages were never parsed, the pinned `whois` package was the wrong library, and several checks were inverted or used dead services. The original 97.4% "test accuracy" was also inflated, because **5,205 of the CSV's 11,054 rows are exact duplicates** and ended up in both the training and test sets.

Now:

* `feature.py` measures all 30 dataset features following the published definitions and the dataset's encoding (1 legitimate, 0 suspicious, −1 phishing). If a feature can't be measured, it is marked *unavailable* instead of guessed.
* Four features need services that no longer exist or need paid APIs (Alexa rank, PageRank, Google index, backlinks), so they are never used.
* Five features are encoded *opposite* to their definition in the training data (`ShortURL`, `Redirecting//`, `DomainRegLen`, `HTTPSDomainURL`, `AbnormalURL`), so the model excludes them.
* `train_url_model.py` removes duplicates, tunes Gradient Boosting with 5-fold grid search on the training split and reports metrics on an untouched 20% test split. One model is trained per set of available features. For example, if the site is offline or WHOIS times out, the app uses the model trained without those features.

| Features available | Features | Test accuracy | Phishing precision / recall | ROC AUC |
|---|---|---|---|---|
| URL + page + WHOIS | 21 | 93.4% | 94.0% / 93.2% | 0.985 |
| URL + page | 19 | 91.8% | 93.0% / 90.9% | 0.981 |
| URL + WHOIS | 10 | 88.5% | 89.8% / 87.6% | 0.949 |
| URL only | 8 | 87.6% | 90.6% / 84.8% | 0.941 |

These numbers come from the UCI dataset. Real-world accuracy has to be measured on recent, labelled URLs.

## Warning signs next to the model

The dataset's features miss some of the most common real phishing tricks. `warning_signs.py` adds transparent checks that are listed separately, so they never change the model's probability:

* **Strong:** a brand name inside an unrelated domain (for example `paypal.com.verify-login.xyz`, `sbi-kyc-update.in`); a password form that submits to another site or uses plain HTTP; `@` in the host; an untrusted HTTPS certificate; a host on the reported list
* **Caution:** punycode (look-alike letters), a raw IP address, a URL shortener, an unusual port

The result page shows an **overall verdict**: *Potential phishing* if the model says so or any strong sign is present. The live website analysis page also runs the URL model on the page it already fetched, so you see both opinions without a second request.

Other models were tested on the same held-out split, and none was more accurate than tuned Gradient Boosting: Random Forest 93.2%, Extra Trees 93.6%, HistGB 92.8%, soft voting 93.2%, stacking 93.3%. Probability calibration also made no meaningful difference. About 94% is the ceiling of this dataset.

## Text and logo evaluation

`python evaluate_models.py --text` scores the rules on the 6,000 synthetic messages in `model/text_bert_synthetic.csv`: 99.7% accuracy. The rules were refined after reviewing that set's misses, and synthetic text is easy, so this is a consistency check, not real-world accuracy.

`python evaluate_models.py --logo` (needs TensorFlow) scores `model.h5` on `Dataset/`. If the model was trained on those images, the result is training accuracy.

`model.h5` stores no class names. The app treats output 0 as "fake", because Keras orders folders alphabetically (`Fake`, `Real`). If the model was trained differently, set `LOGO_FAKE_CLASS_INDEX=1`.

## Frontend

Server-rendered Flask/Jinja pages with no CSS framework and no external fonts, icons or scripts (the Content Security Policy only allows this app's own files).

| File | Purpose |
|---|---|
| `templates/base.html` | Page shell: sidebar navigation when signed in (a menu button on screens under 1024 px), a simple top bar for guests, skip link |
| `templates/_ui.html` | Shared macros: risk-level badge, verdict, notices (with the only icons in the app), submit button with busy state, scan summary |
| `static/css/app.css` | Design tokens (colours, type scale, 4 px spacing grid, radii) and every component; breakpoints at 768, 1024, 1200 and 1600 px |
| `static/css/report.css` | Printable scan report |
| `static/js/app.js` | Progressive enhancement only: mobile menu, busy state on submit, local-time display, print button. Every page works without it |

Conventions: near-black ink for primary actions and the current page, blue only for links and focus, and red, amber and green only ever for high, elevated and low risk (so an action never looks like a "safe" verdict); forms sit in boxes, results are plain sections divided by rules; every scan form jumps straight to its result (`#result`); text contrast is at least 4.5:1 and form-field borders at least 3:1 (WCAG 2.2 AA). Destructive actions need a confirmation step, every result says what was and was not checked, and motion is disabled under `prefers-reduced-motion`.

## Tests

```bash
python -m unittest discover -s tests -t tests -v
```

The 107 tests use mocked network responses and a stub logo model. They need no internet access, TensorFlow or WHOIS.

## Experimental: compact BERT (not used by the app)

`train_text_bert.py` and `model/text_bert/` hold a small BERT trained only on synthetic messages. The app does not load it. To experiment: `pip install torch transformers`, then `python train_text_bert.py`.
