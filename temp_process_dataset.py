import os, pandas as pd, numpy as np, joblib
from pathlib import Path

repo = Path(r"C:\Users\ASUS\OneDrive\Desktop\RANZR\data\CSU-Ransomware-Data\dataset")
out_path = Path(r"C:\Users\ASUS\OneDrive\Desktop\RANZR\data\supervised_training.csv")

csv_files = list(repo.rglob("*.csv"))
if not csv_files:
    raise FileNotFoundError("No CSV found in dataset folder")

# Take the first CSV (usually the main features file)
df = pd.read_csv(csv_files[0])

# Expected columns (adjust if needed)
required = ["file_modification_rate","rename_count","cpu_usage_percent",
            "memory_usage_percent","process_spike","label"]
missing = [c for c in required if c not in df.columns]
if missing:
    raise KeyError(f"Missing columns: {missing}")

df = df[required].rename(columns={"label":"is_ransomware"})

df.to_csv(out_path, index=False)
print(f"Created {out_path} with {len(df)} rows")

# Retrain supervised model
from ai_engine.supervised_model import train_supervised_model
acc = train_supervised_model(str(out_path))
print(f"Supervised model retrained – validation accuracy: {acc:.2%}")
