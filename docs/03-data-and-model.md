# 03 - Data and Model

## Problem Framing

When sharing secrets, users often leave default expiries on high-risk credentials such as API keys or database URLs. VaultShare provides an advisory multi-class text classifier that predicts one of three sensitivity classes and maps each to a recommended expiry:

- `high_sensitivity` -> `10m`
- `medium_sensitivity` -> `1h`
- `low_sensitivity` -> `24h`

The classifier is strictly advisory and never blocks submission or overrides the user's chosen expiry.

## Synthetic Dataset (`ml/generate_data.py`)

- **Size:** 900 labeled rows (300 per class), generated deterministically with `seed=42` and saved to `ml/dataset.csv`.
- **Zero Real Secrets:** All keys, tokens, hosts, emails, and phone numbers are synthetically generated using non-vendor prefixes, RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), RFC 2606 domains (`example.com`, `example.org`, `example.net`), and `555-01xx` phone numbers.
- **Class Coverage:**
  - `high_sensitivity`: synthetic API keys, JWT-like tokens, private key headers, DB connection strings with passwords, AWS-style keys, `.env` secrets, bearer tokens.
  - `medium_sensitivity`: synthetic passwords, PINs, MFA recovery codes, internal hostnames/RFC 5737 IPs, personal contact info.
  - `low_sensitivity`: meeting reminders, shopping lists, general notes, benign code snippets.

## Model & Evaluation (`ml/train.py`, `ml/metrics.json`)

- **Split:** Stratified 80/20 train/test split (`720` train, `180` test, `60` per class, `random_state=42`).
- **Baseline:** Deterministic regex rule matcher targeting key headers, DB URLs, token prefixes, password/PIN keywords, RFC 5737 IPs, emails, and phone numbers.
- **ML Pipeline:** `TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=5000)` followed by `LogisticRegression(max_iter=1000, random_state=42)`, serialized via `joblib` to `ml/sensitivity_model.joblib`.

### Test Split Comparison (`n = 180`)

| Metric | Regex Baseline | TF-IDF + LogisticRegression |
| --- | ---: | ---: |
| Overall Accuracy | 0.9333 | 1.0000 |
| Macro F1 | 0.9346 | 1.0000 |

### Per-Class Breakdown

| Class (Support = 60) | Baseline Precision | Baseline Recall | Baseline F1 | ML Precision | ML Recall | ML F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `high_sensitivity` | 1.0000 | 0.9000 | 0.9474 | 1.0000 | 1.0000 | 1.0000 |
| `medium_sensitivity` | 1.0000 | 0.9000 | 0.9474 | 1.0000 | 1.0000 | 1.0000 |
| `low_sensitivity` | 0.8333 | 1.0000 | 0.9091 | 1.0000 | 1.0000 | 1.0000 |

Character n-grams capture structural cues (high-entropy prefixes, delimiters, URL schemes, key-value assignments, and natural-language phrasing) even when explicit regex keywords are absent, explaining the recall improvement on `high_sensitivity` and `medium_sensitivity` over the regex baseline.

## Caveats

Because the training and test splits come from synthetic templates, real-world inputs with unfamiliar formats will achieve lower accuracy than the 1.00 synthetic test score. Keeping the feature strictly advisory prevents false positives or false negatives from disrupting legitimate workflows.
