import sys
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from backend.config import (
    FEATURE_COLS, MODEL_PATH, ENCODER_PATH, SAMPLE_DATA_PATH,
    TEST_SIZE, RAND_STATE, N_SAMPLES, AUTH_PORTS,
)

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

CICIDS_PATH = Path(__file__).parent / "data" / "processed" / "cicids2017_clean.csv"


def make_synthetic(n=N_SAMPLES):
    rng = np.random.RandomState(RAND_STATE)
    rows = []
    chunk = n // 5

    for _ in range(chunk):
        rows.append(dict(
            protocol_encoded=rng.choice([0,1,2]), packet_size=rng.uniform(64,1500),
            packets_per_second=rng.uniform(1,100), bytes_per_second=rng.uniform(500,50000),
            avg_packet_size=rng.uniform(64,1500), flow_duration=rng.uniform(0.5,120),
            dst_port=rng.choice([80,443,8080,3000,5432,27017]),
            syn_flag_rate=rng.uniform(0,0.3), label="NORMAL"))

    for _ in range(chunk):
        rows.append(dict(
            protocol_encoded=2, packet_size=rng.uniform(40,100),
            packets_per_second=rng.uniform(200,2000), bytes_per_second=rng.uniform(8000,80000),
            avg_packet_size=rng.uniform(40,100), flow_duration=rng.uniform(0.01,5),
            dst_port=rng.randint(1,65535),
            syn_flag_rate=rng.uniform(0.6,1.0), label="PORT_SCAN"))

    for _ in range(chunk):
        rows.append(dict(
            protocol_encoded=rng.choice([1,2]), packet_size=rng.uniform(500,1500),
            packets_per_second=rng.uniform(5000,100000), bytes_per_second=rng.uniform(500000,10000000),
            avg_packet_size=rng.uniform(500,1500), flow_duration=rng.uniform(0.1,30),
            dst_port=rng.choice([80,443]),
            syn_flag_rate=rng.uniform(0.3,0.8), label="DOS"))

    for _ in range(chunk):
        rows.append(dict(
            protocol_encoded=2, packet_size=rng.uniform(100,500),
            packets_per_second=rng.uniform(50,500), bytes_per_second=rng.uniform(5000,100000),
            avg_packet_size=rng.uniform(100,500), flow_duration=rng.uniform(1,60),
            dst_port=rng.choice(AUTH_PORTS),
            syn_flag_rate=rng.uniform(0.2,0.5), label="BRUTE_FORCE"))

    for _ in range(chunk):
        rows.append(dict(
            protocol_encoded=2, packet_size=rng.uniform(60,300),
            packets_per_second=rng.uniform(5,50), bytes_per_second=rng.uniform(1000,15000),
            avg_packet_size=rng.uniform(60,300), flow_duration=rng.uniform(30,120),
            dst_port=rng.choice([80,443,8443,8080]),
            syn_flag_rate=rng.uniform(0.05,0.3), label="BOTNET"))

    return pd.DataFrame(rows)


def load_data(path=None):
    if path:
        print(f"Loading: {path}")
        df = pd.read_csv(path)
        if "syn_flag_rate" not in df.columns:
            df["syn_flag_rate"] = 0.0
        return df

    if CICIDS_PATH.exists():
        print(f"Found CICIDS dataset at {CICIDS_PATH}")
        df = pd.read_csv(CICIDS_PATH)
        if "syn_flag_rate" not in df.columns:
            df["syn_flag_rate"] = 0.0
        return df

    print("No dataset found, generating synthetic data...")
    df = make_synthetic()
    SAMPLE_DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(SAMPLE_DATA_PATH, index=False)
    return df


def train(dataset_path=None):
    df = load_data(dataset_path)

    print(f"\nShape: {df.shape}")
    print(df["label"].value_counts().to_string())
    print()

    feats = [c for c in FEATURE_COLS if c in df.columns]
    X = df[feats].values
    y_raw = df["label"].values

    enc = LabelEncoder()
    y = enc.fit_transform(y_raw)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=TEST_SIZE, random_state=RAND_STATE, stratify=y
    )

    print(f"Train: {len(X_train)}  Test: {len(X_test)}")
    print("Fitting model...\n")

    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=None,
        min_samples_split=4,
        class_weight="balanced",
        random_state=RAND_STATE,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    preds = model.predict(X_test)
    report = classification_report(y_test, preds, target_names=enc.classes_)
    print(report)

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump(enc, ENCODER_PATH)
    print(f"Saved model -> {MODEL_PATH}")
    print(f"Saved encoder -> {ENCODER_PATH}")

    return model, enc


if __name__ == "__main__":
    train()
