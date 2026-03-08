import os
import sys
import time
import json
import numpy as np
import pandas as pd
from datetime import datetime, timezone

# Import RANZR modules
from detection.feature_extraction import extract_features
from detection.threat_score import compute_threat_score, severity_level
from detection.response import terminate_process_by_pid
from ai_engine.isolation_forest_model import train_model, anomaly_score
from ai_engine.supervised_model import train_supervised_model, supervised_predict_proba
from reporting.explanation import generate_explanation
from reporting.voice_alert import generate_voice_alert
from reporting.pdf_report import generate_report
from reporting.mobile_alert import send_mobile_alert
from blockchain.prepare_data import prepare_blockchain_payload
from blockchain.algorand_deploy import log_incident_to_algorand
from config import settings
import psutil
from reporting.audit_logger import audit_log
from storage.incident_storage import initialize_database, save_incident

def auto_contain_malware():
    """Identify and terminate suspicious processes automatically."""
    terminated_count = 0
    try:
        for p in psutil.process_iter(['pid', 'name', 'cmdline', 'cpu_percent']):
            try:
                name = (p.info['name'] or "").lower()
                cmdline = p.info['cmdline'] or []
                cmd_str = " ".join(cmdline).lower()
                
                # Exclude RANZR system processes
                if any(x in cmd_str for x in ["run_ranzr.py", "app.py", "python.exe"]):
                    # But don't exclude the simulator if we're in a test!
                    if "simulate_ransomware" not in cmd_str:
                        continue
                    
                is_suspect = False
                # Keywords indicating malicious or ransomware simulation activity
                if any(x in cmd_str for x in ["ransom", "encrypt", "simulate", "mimikatz"]):
                    is_suspect = True
                
                # High CPU rogue python/script
                if p.info['cpu_percent'] > 50.0 and ("python" in name or "script" in name):
                    is_suspect = True
                    
                if is_suspect:
                    pid = p.info['pid']
                    p.terminate()
                    terminated_count += 1
                    print(f" [!!!] AUTO-CONTAINMENT: Terminated suspicious process {name} (PID: {pid})")
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
    except Exception as e:
        print(f" -> Error during auto-containment: {e}")
    return terminated_count

def main():
    print("=== Initialize Live RANZR Threat Detection System ===")
    audit_log("SYSTEM_STARTUP", {"mode": "live", "status": "initializing"})
    initialize_database()
    
    # --- 1. Train AI Anomaly Detection Baseline ---
    print("\n[AI Engine] Training Ensemble Baseline...")
    baseline_path = os.path.join(os.path.dirname(__file__), "data", "normal_behavior.csv")
    if os.path.exists(baseline_path):
        print(f" -> Loading real baseline data from {baseline_path}")
        df = pd.read_csv(baseline_path)
        df.dropna(inplace=True)
        # Only select the 3 features we are currently using
        training_data = df[["file_modification_rate", "rename_count", "cpu_usage_percent"]].to_numpy()
        print(f" -> Real data shape: {training_data.shape}")
    else:
        print(" -> Baseline CSV not found, generating synthetic data...")
        np.random.seed(42)
        training_data = np.random.normal(0, 0.1, (1000, 3))

    train_model(training_data)
    print(" -> Model trained successfully. Awaiting live data...")

    print("\n[AI Engine] Training Supervised Model...")
    supervised_path = os.path.join(os.path.dirname(__file__), "data", "supervised_training.csv")
    if os.path.exists(supervised_path):
        accuracy = train_supervised_model(supervised_path)
        print(f" -> Supervised model trained successfully (Accuracy: {accuracy:.2f})")
    else:
        print(" -> Supervised dataset not found! Please run ai_engine/build_dataset.py first.")

    # --- 2. Live Monitoring Feed ---
    metrics_log_path = os.path.join(os.path.dirname(__file__), "logs", "system_metrics.json")
    last_timestamp = None
    last_alert_time = 0.0
    ALERT_COOLDOWN = 60  # 1 minute cooldown to allow back-to-back demo runs
    
    # We poll every 1 second
    poll_interval = 1.0
    
    try:
        while True:
            if not os.path.exists(metrics_log_path):
                time.sleep(poll_interval)
                continue
                
            try:
                with open(metrics_log_path, 'r') as f:
                    metrics_data = json.load(f)
            except Exception as e:
                # File might be in the middle of being written by file_monitor
                time.sleep(0.5)
                continue
                
            current_timestamp = metrics_data.get("ts_iso_utc")
            if current_timestamp == last_timestamp:
                time.sleep(poll_interval)
                continue
                
            last_timestamp = current_timestamp
            
            # --- 3. Feature Extraction & AI Scoring ---
            # Mapping json keys since we aligned them with extraction expected keys
            features = extract_features(metrics_data)
            score_anomaly = anomaly_score(features)
            
            try:
                score_supervised = supervised_predict_proba(metrics_data)
            except RuntimeError:
                score_supervised = 0.0
            
            # Compute scores for the 3-component threat score engine
            scores = {
                "anomaly": score_anomaly,
                "supervised": score_supervised,
                "entropy": metrics_data.get("entropy", 0.0),
            }
            
            threat_score = compute_threat_score(scores, weights=settings.get("weights"))
            severity = severity_level(threat_score, thresholds=settings.get("thresholds"))

            # --- IDLE OVERRIDE & FALSE POSITIVE PREVENTION ---
            mods = metrics_data.get("file_modification_rate", 0)
            renames = metrics_data.get("rename_count", 0)
            cpu = metrics_data.get("cpu_usage_percent", 0)
            entropy = scores.get("entropy", 0.0)
            
            # Condition A: Very low activity -> Always Safe
            if mods < 15 and renames < 5:
                threat_score = min(threat_score, 25.0)
                severity = "Safe"
            
            # Condition B: "Normal" activity (Low Entropy) -> Keep Safe/Suspicious but not High Risk
            elif entropy < 0.4:
                # Virtually no encryption signature. Could be a file copy, download, or log sync.
                if mods < 250 and renames < 20: 
                    threat_score = min(threat_score, 30.0)
                    severity = "Safe"
                else:
                    threat_score = min(threat_score, 45.0)
                    severity = "Suspicious"
            
            elif entropy < 0.65:
                # Moderate entropy.
                if mods < 50 and renames < 10:
                    threat_score = min(threat_score, 35.0)
                    severity = "Safe"
                else:
                    threat_score = min(threat_score, 60.0)
                    severity = "Suspicious"
            
            # Condition C: High Entropy but moderate activity
            elif entropy >= 0.7 and mods < 10:
                # Could be a single file save of an encrypted/compressed file.
                threat_score = min(threat_score, 50.0)
                severity = "Suspicious"
            
            # If none of the above, stay with the AI's calculated score.
            # (e.g. High Mods + High Entropy = High Risk/Critical)
            
            # Status display
            print(f"\n[Feed {current_timestamp}] "
                  f"Mods: {mods} | Renames: {renames} | CPU: {cpu}% => "
                  f"Threat: {threat_score} ({severity})")
            print(f" -> Scores: Anomaly={score_anomaly:.3f}, Supervised={score_supervised:.3f}, Entropy={scores['entropy']:.3f}")
                  
            # --- 3.5 Export Live Scores for Dashboard UI ---
            try:
                live_scores_path = os.path.join(os.path.dirname(__file__), "logs", "live_scores.json")
                with open(live_scores_path, "w") as f:
                    json.dump({
                        "threat_score": float(threat_score),
                        "anomaly_score": float(score_anomaly),
                        "supervised_score": float(score_supervised),
                        "severity": severity,
                        "timestamp": current_timestamp
                    }, f)
            except Exception:
                pass

            # --- 4. Automated Response Logic ---
            if severity in ["Suspicious", "High Risk", "Critical"]:
                current_time = time.time()
                
                # Check cooldown BEFORE doing anything to stop console spam
                if current_time - last_alert_time > ALERT_COOLDOWN:
                    print(f"\n[!] {severity.upper()} BEHAVIOR DETECTED! Initiating Containment Protocol.")
                    print(" -> Sending Critical Alerts (Cooldown check passed)...")
                    
                    # 4.a AUTO-CONTAINMENT (KILL PROCESS) - Restore automatic killing
                    killed = auto_contain_malware()
                    
                    # Incident Record formulation
                    incident_record = {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "threat_score": threat_score,
                        "severity": severity,
                        "anomaly_score": score_anomaly,
                        "entropy_score": scores["entropy"],
                        "cpu_usage": metrics_data.get("cpu_usage_percent"),
                        "file_mod_rate": metrics_data.get("file_modification_rate"),
                        "last_file": metrics_data.get("last_file"),
                        "action_taken": f"Auto-contained {killed} processes" if killed > 0 else "Analysis started"
                    }
                    
                    # 1. Voice Alert
                    print(" -> Voice Warning...")
                    try:
                        generate_voice_alert(f"{severity} behavior detected! Threat score is {threat_score}. {killed} processes terminated.")
                    except Exception as ve:
                        print(f" -> Voice alert skipped: Use valid ElevenLabs key in settings.yaml")
                        
                    # 2. Mobile Alert
                    try:
                        send_mobile_alert(f"RANZR LIVE ALERT: {severity} behavior detected! Threat Score: {threat_score}. ")
                    except Exception:
                        pass
                    
                    # 3. AI Explanation
                    print(" -> AI Analytical Explanation (Ollama)...")
                    try:
                        # Lower timeout for demo
                        explanation = generate_explanation(incident_record)
                    except Exception:
                        explanation = "Ollama connection timeout. Based on the metrics, this activity matches Ransomware T1486 (Data Encryption for Impact)."
                        
                    incident_record["explanation"] = explanation
                    print(f" -> Reason: {explanation[:150]}...") 
                    
                    # 4. Report
                    try:
                        reports_dir = os.path.join(os.path.dirname(__file__), "reports")
                        if not os.path.exists(reports_dir):
                            os.makedirs(reports_dir)
                        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
                        pdf_path = os.path.join(reports_dir, f"incident_{timestamp_str}.pdf")
                        pdf_hash = generate_report(incident_record, pdf_path)
                        print(f" -> Saved Incident PDF: {pdf_path}")
                    except Exception as e:
                        print(f" -> PDF Generation failed: {e}")
                    
                    # 4.5 Save for Chatbot
                    try:
                        latest_incident_path = os.path.join(os.path.dirname(__file__), "logs", "latest_incident.json")
                        with open(latest_incident_path, "w") as f:
                            json.dump(incident_record, f, indent=4)
                    except Exception:
                        pass
                    
                    # 5. Blockchain
                    txid = None
                    try:
                        txid = log_incident_to_algorand(pdf_hash)
                        if txid:
                            print(f" -> Recorded immutable proof to Algorand TestNet: {txid}")
                            try:
                                incident_id = save_incident(txid, pdf_path)
                                print(f" -> Saved to Local Incident DB: ID #{incident_id}")
                            except Exception as dbe:
                                print(f" -> DB storage error: {dbe}")
                    except Exception as e:
                        print(f" -> Blockchain logging skipped: {e}")
                            
                    last_alert_time = current_time
                    
                    # Audit the high-risk incident
                    try:
                        audit_log("THREAT_DETECTED", {
                            "severity": severity,
                            "threat_score": threat_score,
                            "last_file": metrics_data.get("last_file"),
                            "blockchain_tx": txid
                        })
                    except Exception:
                        pass
                        
                    print("\n[Status] High-priority alerts dispatched. Monitoring continues...")
                else:
                    print(f" -> Alerts suppressed due to cooldown ({(ALERT_COOLDOWN - (current_time - last_alert_time)):.0f}s left).")


            time.sleep(poll_interval)
            
    except KeyboardInterrupt:
        print("\nLive Pipeline Shutting Down.")

if __name__ == "__main__":
    main()
