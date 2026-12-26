import csv
import json
import re
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ML_DIR = Path(__file__).resolve().parent
DATASET_PATH = ML_DIR / "dataset.csv"
METRICS_PATH = ML_DIR / "metrics.json"
MODEL_PATH = ML_DIR / "sensitivity_model.joblib"

LABELS = ["high_sensitivity", "medium_sensitivity", "low_sensitivity"]

HIGH_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?:postgresql(?:\+psycopg)?|postgres|mysql|mongodb(?:\+srv)?|redis)://[^\s@]*:[^\s@]+@"),
    re.compile(r"\b(?:AKIX|ASIX|AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:vsk_live_|vsk_test_|api_live_|pat_prod_|svc_key_|tok_live_|hook_sec_)[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\b(?:SECRET_KEY|MASTER_KEY|JWT_SECRET|SERVICE_API_KEY|AWS_SECRET_ACCESS_KEY|DATABASE_URL)\s*="),
]

MEDIUM_PATTERNS = [
    re.compile(r"\b(?:password|passphrase|passcode|pin|recovery\s+codes?|backup\s+verification\s+codes?)\b", re.IGNORECASE),
    re.compile(r"\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}\b"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"\+?1[-.\s]?555[-.\s]?01\d{2}\b"),
]


def predict_regex_baseline(text: str) -> str:
    for pattern in HIGH_PATTERNS:
        if pattern.search(text):
            return "high_sensitivity"
    for pattern in MEDIUM_PATTERNS:
        if pattern.search(text):
            return "medium_sensitivity"
    return "low_sensitivity"


def evaluate_predictions(y_true: list[str], y_pred: list[str]) -> dict[str, object]:
    accuracy = float(accuracy_score(y_true, y_pred))
    macro_f1 = float(f1_score(y_true, y_pred, labels=LABELS, average="macro", zero_division=0))
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true,
        y_pred,
        labels=LABELS,
        average=None,
        zero_division=0,
    )
    per_class = {
        label: {
            "precision": round(float(precision[index]), 4),
            "recall": round(float(recall[index]), 4),
            "f1": round(float(f1[index]), 4),
            "support": int(support[index]),
        }
        for index, label in enumerate(LABELS)
    }
    return {
        "accuracy": round(accuracy, 4),
        "macro_f1": round(macro_f1, 4),
        "per_class": per_class,
    }


def load_dataset(dataset_path: Path = DATASET_PATH) -> tuple[list[str], list[str]]:
    texts: list[str] = []
    labels: list[str] = []
    with dataset_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            texts.append(row["text"])
            labels.append(row["label"])
    return texts, labels


def train_and_evaluate() -> dict[str, object]:
    texts, labels = load_dataset()
    x_train, x_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=0.2,
        random_state=42,
        stratify=labels,
    )

    baseline_preds = [predict_regex_baseline(sample) for sample in x_test]
    baseline_metrics = evaluate_predictions(y_test, baseline_preds)

    pipeline = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=5000,
                ),
            ),
            ("clf", LogisticRegression(max_iter=1000, random_state=42)),
        ]
    )
    pipeline.fit(x_train, y_train)

    ml_preds = list(pipeline.predict(x_test))
    ml_metrics = evaluate_predictions(y_test, ml_preds)

    metrics = {
        "dataset_size": len(texts),
        "train_size": len(x_train),
        "test_size": len(x_test),
        "random_state": 42,
        "regex_baseline": baseline_metrics,
        "ml_pipeline": ml_metrics,
    }

    METRICS_PATH.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    joblib.dump(pipeline, MODEL_PATH)
    return metrics


if __name__ == "__main__":
    results = train_and_evaluate()
    print(json.dumps(results, indent=2))
