import os
import pandas as pd
import numpy as np
from pathlib import Path

# Paths
csu_path = Path(r"C:\Users\ASUS\OneDrive\Desktop\RANZR\data\CSU-Ransomware-Data\dataset\Ransomware_Data.csv")
out_path = Path(r"C:\Users\ASUS\OneDrive\Desktop\RANZR\data\supervised_training.csv")

if not csu_path.exists():
    print(f"Error: {csu_path} not found.")
    exit(1)

# Load CSU dataset
df = pd.read_csv(csu_path)

# Map columns to our expanded feature set
# High-fidelity ransomware triggers:
# 1. file_modification_rate -> File_created + File_Delete_archived + Registry_value_set
#    (Using Registry as a 'modification' proxy for ransom notes / settings change)
# 2. rename_count -> suspicious_path (as proxy for mass renames to weird paths)
# 3. cpu_usage_percent -> process-related count normalized (ransomware is CPU intensive)
# 4. memory_usage_percent -> network-related (many ransomware families communicate out)
# 5. process_spike -> Process_Create + Pipe_Created
# 6. is_ransomware -> 1 if Ware Type == 'ransom' else 0

file_mod = df['File_created'] + df['File_Delete_archived'] + df['Registry_value_set']
rename = df['suspicious_path']
cpu = df['process-related']
mem = df['network-related']
proc_spike = df['Process_Create'] + df['Pipe_Created']

# Scale cpu and mem to 0-100 logic (max normalization)
cpu_norm = (cpu / cpu.max() * 100) if cpu.max() > 0 else cpu
mem_norm = (mem / mem.max() * 100) if mem.max() > 0 else mem

# Build new dataframe
supervised_df = pd.DataFrame({
    'file_modification_rate': file_mod,
    'rename_count': rename,
    'cpu_usage_percent': cpu_norm,
    'memory_usage_percent': mem_norm,
    'process_spike': proc_spike,
    'is_ransomware': (df['Ware Type'] == 'ransom').astype(int)
})

# Save to CSV
supervised_df.to_csv(out_path, index=False)
print(f"Refined CSU dataset conversion complete. {len(supervised_df)} rows saved to {out_path}")
