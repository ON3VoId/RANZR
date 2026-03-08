import subprocess
import time
import sys
import os
from pathlib import Path

def run_all():
    print("=== Starting RANZR Real-Time Ransomware Detection System ===")
    print("[1/2] Launching Windows System Monitor (Background)...")
    
    monitor_proc = subprocess.Popen(
        [sys.executable, "-m", "monitoring.process_monitor"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )
    
    # Wait for monitor to initialize and create logs/system_metrics.json
    print("  -> Waiting for monitor to initialize...")
    time.sleep(3)
    
    print("[2/2] Launching AI Detection Pipeline (Foreground)...")
    try:
        # Run the live pipeline
        # We use subprocess.run for the foreground task so it keeps the console
        pipeline_proc = subprocess.Popen(
            [sys.executable, "live_ai_pipeline.py"],
            stdout=sys.stdout,
            stderr=sys.stderr
        )
        
        print("\n" + "="*60)
        print("SYSTEM LIVE. Monitoring 'test_folder' and system metrics.")
        print("To test detection, run: python tests/simulate_ransomware.py")
        print("Press Ctrl+C to stop the entire system.")
        print("="*60 + "\n")
        
        # Wait for pipeline to finish (it won't unless interrupted or a critical threat found)
        pipeline_proc.wait()
        
    except KeyboardInterrupt:
        print("\n[Shutdown] Stopping RANZR system...")
    finally:
        pipeline_proc.terminate()
        monitor_proc.terminate()
        print("[Shutdown] All processes stopped.")

if __name__ == "__main__":
    run_all()
