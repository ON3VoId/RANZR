import os
import time
import random
from pathlib import Path

# Paths to simulate in
TEST_DIR = Path("c:/Users/ASUS/OneDrive/Desktop/RANZR/test_folder")

# Cleanup before starting
if TEST_DIR.exists():
    for f in TEST_DIR.glob("*"):
        try: f.unlink()
        except: pass
else:
    TEST_DIR.mkdir(parents=True, exist_ok=True)

def simulate_activity(duration_seconds=30):
    print(f"=== CRITICAL Ransomware Simulation Started ===")
    
    start_time = time.time()
    file_count = 0
    
    try:
        while time.time() - start_time < duration_seconds:
            # Burst of 200 files
            for _ in range(200): 
                file_count += 1
                fname = TEST_DIR / f"critical_file_{file_count}.tmp"
                
                # High Entropy Data
                with open(fname, "wb") as f:
                    # 10KB of random data is enough for high entropy
                    f.write(os.urandom(10240)) 
                
                # Wait tiny bit
                time.sleep(0.001)
                
                # Rename 
                try:
                    new_name = fname.with_suffix(".locked")
                    os.rename(fname, new_name)
                except PermissionError:
                    pass
                
            print(f" -> Simulated {file_count} critical activities")
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\nSimulation aborted.")

if __name__ == "__main__":
    simulate_activity()
