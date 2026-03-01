import numpy as np
import joblib
from backend.config import MODEL_PATH, ENCODER_PATH, FEATURE_COLS

_clf = None
_enc = None

def load_model():
    global _clf, _enc
    if not MODEL_PATH.exists() or not ENCODER_PATH.exists():
        raise FileNotFoundError(
            f"No model found at {MODEL_PATH.parent}. Train first."
        )
    _clf = joblib.load(MODEL_PATH)
    _enc = joblib.load(ENCODER_PATH)

def predict(feat_dict):
    global _clf, _enc
    if _clf is None:
        load_model()

    vals = []
    for col in FEATURE_COLS:
        vals.append(feat_dict.get(col, 0.0))
    X = np.array(vals).reshape(1, -1)

    probs = _clf.predict_proba(X)[0]
    idx = np.argmax(probs)
    label = _enc.inverse_transform([idx])[0]
    conf = float(probs[idx])
    return label, conf
