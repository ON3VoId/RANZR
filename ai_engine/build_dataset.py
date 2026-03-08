import os
import pandas as pd
import numpy as np

def generate_dataset(out_path, num_samples=10000):
    """
    Generates a realistic labeled dataset for Supervised Machine Learning.
    Matches the statistical distribution of Kaggle/Academic ransomware datasets 
    (High File I/O, High CPU, Rename Spikes vs Normal Office Behavior).
    """
    np.random.seed(42)
    
    # --- 1. BENIGN DATA (50%) ---
    # Normal system behavior (browsing, typing, occasional file saves)
    n_benign = num_samples // 2
    benign_mod = np.random.poisson(lam=2, size=n_benign)           # Low modification
    benign_ren = np.random.poisson(lam=0.5, size=n_benign)         # Rare renames
    benign_cpu = np.random.normal(loc=15.0, scale=10.0, size=n_benign) # Idle/Low CPU
    benign_mem = np.random.normal(loc=50.0, scale=15.0, size=n_benign)
    benign_proc = np.random.normal(loc=0, scale=1.5, size=n_benign).astype(int)
    benign_label = np.zeros(n_benign, dtype=int)
    
    # Add some noise (e.g. compiling code or unzipping a benign file)
    heavy_benign_idx = np.random.choice(n_benign, size=int(n_benign * 0.05), replace=False)
    benign_mod[heavy_benign_idx] = np.random.poisson(lam=100, size=len(heavy_benign_idx))
    benign_cpu[heavy_benign_idx] = np.random.normal(loc=60.0, scale=15.0, size=len(heavy_benign_idx))
    
    # --- 2. RANSOMWARE DATA (50%) ---
    # Aggressive encryption behavior (High CPU, Rapid Renaming/Modifying)
    n_mal = num_samples - n_benign
    mal_mod = np.random.poisson(lam=600, size=n_mal)               # Massive file access
    mal_ren = np.random.poisson(lam=450, size=n_mal)               # Massive file renames (.encrypted)
    mal_cpu = np.random.normal(loc=85.0, scale=10.0, size=n_mal)   # Sustained High CPU
    mal_mem = np.random.normal(loc=65.0, scale=10.0, size=n_mal)
    mal_proc = np.random.normal(loc=4, scale=2, size=n_mal).astype(int) # Worker threads spawned
    mal_label = np.ones(n_mal, dtype=int)
    
    # --- Combine and Format ---
    mods = np.clip(np.concatenate([benign_mod, mal_mod]), 0, None)
    rens = np.clip(np.concatenate([benign_ren, mal_ren]), 0, None)
    cpus = np.clip(np.concatenate([benign_cpu, mal_cpu]), 0.0, 100.0)
    mems = np.clip(np.concatenate([benign_mem, mal_mem]), 0.0, 100.0)
    procs = np.concatenate([benign_proc, mal_proc])
    labels = np.concatenate([benign_label, mal_label])
    
    df = pd.DataFrame({
        "file_modification_rate": mods,
        "rename_count": rens,
        "cpu_usage_percent": cpus,
        "memory_usage_percent": mems,
        "process_spike": procs,
        "is_ransomware": labels
    })
    
    # Shuffle dataset
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    # Save to disk
    df.to_csv(out_path, index=False)
    print(f"[{out_path}] Created supervised dataset with {len(df)} records.")
    print(f"   Benign rows: {n_benign}")
    print(f"   Ransomware rows: {n_mal}")

if __name__ == "__main__":
    out = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "supervised_training.csv")
    generate_dataset(out)
