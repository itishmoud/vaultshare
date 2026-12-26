from pathlib import Path
import threading
from typing import Any

import joblib

MODEL_PATH = Path(__file__).resolve().parent.parent / "ml" / "sensitivity_model.joblib"

SUGGESTED_EXPIRY: dict[str, str] = {
    "high_sensitivity": "10m",
    "medium_sensitivity": "1h",
    "low_sensitivity": "24h",
}

ADVISORY_MESSAGES: dict[str, str] = {
    "high_sensitivity": "Looks like a high-sensitivity secret or credential. Consider a 10-minute expiry.",
    "medium_sensitivity": "Looks like a moderately sensitive credential or private detail. Consider a 1-hour expiry.",
    "low_sensitivity": "Looks like a general note with low sensitivity. A 24-hour expiry is usually fine.",
}

_model: Any = None
_model_lock = threading.Lock()


def get_model() -> Any:
    global _model
    if _model is None:
        with _model_lock:
            if _model is None:
                _model = joblib.load(MODEL_PATH)
    return _model


def classify_text(text: str) -> dict[str, object]:
    if not text or not text.strip():
        return {
            "label": "low_sensitivity",
            "confidence": 1.0,
            "suggested_expiry": SUGGESTED_EXPIRY["low_sensitivity"],
            "advisory_message": ADVISORY_MESSAGES["low_sensitivity"],
        }

    model = get_model()
    probabilities = model.predict_proba([text])[0]
    best_index = max(range(len(probabilities)), key=lambda idx: float(probabilities[idx]))
    label = str(model.classes_[best_index])
    confidence = round(float(probabilities[best_index]), 4)

    return {
        "label": label,
        "confidence": confidence,
        "suggested_expiry": SUGGESTED_EXPIRY.get(label, "1h"),
        "advisory_message": ADVISORY_MESSAGES.get(
            label,
            ADVISORY_MESSAGES["medium_sensitivity"],
        ),
    }
