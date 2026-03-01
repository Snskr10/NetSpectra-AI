import json
import sys
from pathlib import Path
import numpy as np
import pandas as pd

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

RAW_DIR = Path(__file__).parent / "data" / "cicids2017"
OUT_DIR = Path(__file__).parent / "data" / "processed"

LABEL_MAP = {
    "BENIGN": "NORMAL",
    "PortScan": "PORT_SCAN",
    "DDoS": "DOS", "DoS Hulk": "DOS", "DoS GoldenEye": "DOS",
    "DoS slowloris": "DOS", "DoS Slowhttptest": "DOS",
    "FTP-Patator": "BRUTE_FORCE", "SSH-Patator": "BRUTE_FORCE",
    "Bot": "BOTNET",
}

COL_RENAME = {
    "Destination Port": "dst_port",
    "Flow Duration": "flow_duration",
    "Flow Packets/s": "packets_per_second",
    "Flow Bytes/s": "bytes_per_second",
    "Average Packet Size": "avg_packet_size",
}

OUT_COLS = [
    "protocol_encoded", "packet_size", "packets_per_second",
    "bytes_per_second", "avg_packet_size", "flow_duration",
    "dst_port", "label",
]

CLIP_PCT = 0.005


def load_csvs(src_dir):
    dfs = []
    for f in sorted(src_dir.glob("*.csv")):
        tmp = pd.read_csv(f, low_memory=False)
        tmp["source_file"] = f.name
        print(f"  {f.name}: {len(tmp):,} rows")
        dfs.append(tmp)
    result = pd.concat(dfs, ignore_index=True)
    print(f"  Total: {len(result):,}")
    return result


def fix_columns(df):
    df.columns = df.columns.str.strip().str.replace(r"\s+", " ", regex=True)
    return df


def to_numeric_safe(df, cols):
    for c in cols:
        if c not in df.columns:
            continue
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    return df


def apply_labels(df):
    df["Label"] = df["Label"].str.strip()
    df["label"] = df["Label"].map(LABEL_MAP)

    bad = df[df["label"].isna()]["Label"].value_counts()
    if len(bad) > 0:
        print("  Dropping unmapped:")
        for name, cnt in bad.items():
            print(f"    {name}: {cnt:,}")

    df = df.dropna(subset=["label"])
    return df


def build_features(df):
    df = df.rename(columns=COL_RENAME)
    dur_us = df["flow_duration"]
    df["flow_duration"] = dur_us / 1_000_000
    df["protocol_encoded"] = 2
    df["packet_size"] = df["avg_packet_size"]
    return df


def clip_extremes(df, cols):
    info = {}
    for c in cols:
        if c not in df.columns:
            continue
        lo = df[c].quantile(CLIP_PCT)
        hi = df[c].quantile(1 - CLIP_PCT)
        n_clipped = int(((df[c] < lo) | (df[c] > hi)).sum())
        df[c] = df[c].clip(lo, hi)
        info[c] = {"low": float(lo), "high": float(hi), "n": n_clipped}
    return info


def run():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lines = ["# CIC-IDS2017 Preprocessing Report\n"]

    print("\n[1/6] Loading CSVs...")
    df = load_csvs(RAW_DIR)
    lines.append(f"## Raw Data\n- Total rows loaded: {len(df):,}\n")

    print("\n[2/6] Fixing columns...")
    df = fix_columns(df)
    num_cols = ["Destination Port", "Flow Duration",
                "Flow Packets/s", "Flow Bytes/s", "Average Packet Size"]
    df = to_numeric_safe(df, num_cols)

    print("\n[3/6] Mapping labels...")
    n_before = len(df)
    df = apply_labels(df)
    n_dropped = n_before - len(df)
    lines.append(f"## Label Mapping\n- Rows dropped (unmapped labels): {n_dropped:,}\n")

    print("\n[4/6] Building features...")
    df = build_features(df)

    required = ["packets_per_second", "bytes_per_second",
                "avg_packet_size", "flow_duration", "dst_port", "label"]
    n_before = len(df)
    df = df.dropna(subset=required)
    nan_dropped = n_before - len(df)
    print(f"  Dropped {nan_dropped:,} NaN rows")
    lines.append(f"- Rows dropped (NaN in features): {nan_dropped:,}\n")

    print("\n[5/6] Clipping outliers...")
    clip_info = clip_extremes(df, ["packets_per_second", "bytes_per_second"])
    lines.append("## Outlier Clipping (0.5%-99.5% percentile)\n")
    for col, v in clip_info.items():
        lines.append(f"- **{col}**: clipped {v['n']:,} values to [{v['low']:.2f}, {v['high']:.2f}]\n")

    df["dst_port"] = df["dst_port"].astype(int)
    df["protocol_encoded"] = df["protocol_encoded"].astype(int)
    final = df[OUT_COLS].copy()

    print("\n[6/6] Sanity checks...")
    assert final.isna().sum().sum() == 0
    nums = final.select_dtypes(include=[np.number])
    assert not np.isinf(nums.values).any()
    got_labels = set(final["label"].unique())
    ok_labels = {"NORMAL", "PORT_SCAN", "DOS", "BRUTE_FORCE", "BOTNET"}
    assert got_labels.issubset(ok_labels)
    print(f"  Labels: {sorted(got_labels)}")

    counts = final["label"].value_counts().to_dict()
    print("\n  Distribution:")
    for k in sorted(counts):
        print(f"    {k}: {counts[k]:,}")

    lines.append(f"\n## Final Dataset\n- Rows: {len(final):,}\n")
    lines.append("### Class Distribution\n")
    for k in sorted(counts):
        lines.append(f"- {k}: {counts[k]:,}\n")

    feat_cols = [c for c in OUT_COLS if c != "label"]
    summary = {}
    for c in feat_cols:
        summary[c] = {
            "min": float(final[c].min()),
            "max": float(final[c].max()),
            "mean": float(final[c].mean()),
        }

    print(f"\n  Writing to {OUT_DIR}...")
    final.to_csv(OUT_DIR / "cicids2017_clean.csv", index=False)

    with open(OUT_DIR / "class_counts.json", "w") as fh:
        json.dump(counts, fh, indent=2)
    with open(OUT_DIR / "feature_summary.json", "w") as fh:
        json.dump(summary, fh, indent=2)
    with open(OUT_DIR / "preprocess_report.md", "w") as fh:
        fh.writelines(lines)

    print("\n  Done!")


if __name__ == "__main__":
    run()
