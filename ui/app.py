import os
import json
import time
import subprocess
import psutil
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from pathlib import Path
from datetime import datetime

# Import local modules from project root
import sys
from pathlib import Path
project_root = Path(__file__).resolve().parent.parent
sys.path.append(str(project_root))

from reporting.explanation import generate_explanation
from reporting.pdf_report import generate_report
from detection.response import terminate_process_by_pid
from config import settings

app = Flask(__name__, static_folder="../reference", static_url_path="")
CORS(app)

LOGS_DIR = Path(project_root) / "logs"
REPORTS_DIR = Path(project_root) / "reports"

@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")

@app.route("/dashboard")
def dashboard():
    return send_from_directory(app.static_folder, "dashboard.html")

@app.route("/api/status")
def get_status():
    return jsonify({"status": "SYSTEM ACTIVE", "backend": "Python/Flask"})

def get_suspect_processes():
    suspects = []
    try:
        for p in psutil.process_iter(['pid', 'name', 'cmdline', 'cpu_percent']):
            try:
                name = (p.info['name'] or "").lower()
                cmdline = p.info['cmdline'] or []
                cmd_str = " ".join(cmdline).lower()
                
                # Exclude RANZR system processes
                if "run_ranzr.py" in cmd_str or "app.py" in cmd_str:
                    continue
                    
                is_suspect = False
                # Keywords indicating malicious or ransomware simulation activity
                if any(x in cmd_str for x in ["ransom", "encrypt", "simulate", "mimikatz"]):
                    is_suspect = True
                
                # If there's a rogue python process that is completely maxing out a core (often the case with local ransomware testing)
                if p.info['cpu_percent'] > 40.0 and "python" in name:
                    is_suspect = True
                    
                if is_suspect:
                    suspects.append({"pid": p.info['pid'], "name": name if not cmdline else os.path.basename(cmdline[0]) + " (Script)"})
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
        
        # FALLBACK: If severity is high but no keywords matched, return top 3 CPU users (excluding system apps)
        if not suspects:
            all_procs = []
            for p in psutil.process_iter(['pid', 'name', 'cpu_percent']):
                try:
                    name = p.info['name'].lower()
                    if any(x in name for x in ["python", "app.py", "explorer", "taskmgr", "system", "idle"]):
                        continue
                    all_procs.append(p.info)
                except: pass
            
            top_cpu = sorted(all_procs, key=lambda x: x['cpu_percent'], reverse=True)[:3]
            for p in top_cpu:
                suspects.append({"pid": p['pid'], "name": p['name'] + " (High CPU Candidate)"})

    except Exception:
        pass
    return suspects

@app.route("/api/live")
def get_live_metrics():
    metrics_path = LOGS_DIR / "system_metrics.json"
    latest_incident_path = LOGS_DIR / "latest_incident.json"
    
    data = {
        "threat_score": 0.0,
        "severity": "Safe",
        "cpu_usage": 0.0,
        "memory_usage": 0.0,
        "file_mod_count": 0,
        "rename_count": 0,
        "entropy_score": 0.0,
        "anomaly_score": 0.0,
        "supervised_score": 0.0,
        "incident_count": 0,
        "suspicious_processes": [],
        "watch_paths": [str(Path(project_root))]
    }

    if metrics_path.exists():
        try:
            with open(metrics_path, "r") as f:
                m = json.load(f)
                data.update({
                    "cpu_usage": m.get("cpu_usage_percent", 0.0),
                    "memory_usage": m.get("memory_usage_percent", 0.0),
                    "file_mod_count": m.get("file_modification_rate", 0),
                    "rename_count": m.get("rename_count", 0),
                    "entropy_score": m.get("entropy", 0.0),
                    "ts_iso_utc": m.get("ts_iso_utc")
                })
        except: pass

    # Read continuous Live AI Scores
    live_scores_path = LOGS_DIR / "live_scores.json"
    if live_scores_path.exists():
        try:
            with open(live_scores_path, "r") as f:
                ls = json.load(f)
                data.update({
                    "threat_score": ls.get("threat_score", 0.0),
                    "severity": ls.get("severity", "Safe"),
                    "anomaly_score": ls.get("anomaly_score", 0.0),
                    "supervised_score": ls.get("supervised_score", 0.0)
                })
        except: pass

    # Get total incident count
    if (project_root / "database" / "incidents.db").exists():
         try:
             import sqlite3
             conn = sqlite3.connect(str(project_root / "database" / "incidents.db"))
             cur = conn.cursor()
             cur.execute("SELECT COUNT(*) FROM incidents")
             data["incident_count"] = cur.fetchone()[0]
             conn.close()
         except: pass

    # If we have a recent high threat score, override
    if latest_incident_path.exists():
        try:
            with open(latest_incident_path, "r") as f:
                inc = json.load(f)
                # Check if incident is recent (last 30s)
                ts_str = inc.get("timestamp")
                if ts_str:
                    ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    if (datetime.now(ts.tzinfo) - ts).total_seconds() < 10:
                        data.update({
                            "threat_score": inc.get("threat_score", data.get("threat_score", 0.0)),
                            "severity": inc.get("severity", data.get("severity", "Safe")),
                            "anomaly_score": inc.get("anomaly_score", data.get("anomaly_score", 0.0)),
                            "supervised_score": inc.get("supervised_score", data.get("supervised_score", 0.0)),
                            "entropy_score": inc.get("entropy_score", data.get("entropy_score", 0.0))
                        })
        except: pass

    # If the system identifies a severe threat, attempt to locate the malicious processes
    if data["severity"] in ["High Risk", "Critical"]:
        data["suspicious_processes"] = get_suspect_processes()

    return jsonify(data)

@app.route("/api/incidents")
def get_incidents():
    audit_path = LOGS_DIR / "system_audit.log"
    logs = []
    if audit_path.exists():
        try:
            with open(audit_path, "r") as f:
                logs = f.readlines()[-100:] # Latest 100 lines
        except: pass
    return jsonify({"logs": [l.strip() for l in logs]})

@app.route("/api/explain", methods=["POST"])
def explain_incident():
    data = request.json
    try:
        explanation = generate_explanation(data)
        return jsonify({"explanation": explanation})
    except Exception as e:
        return jsonify({"explanation": f"AI Explanation unavailable: {str(e)}"}), 500

@app.route("/api/report", methods=["POST"])
def create_report():
    data = request.json
    try:
        if not REPORTS_DIR.exists():
            REPORTS_DIR.mkdir(parents=True)
            
        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        pdf_filename = f"incident_{timestamp_str}.pdf"
        pdf_path = REPORTS_DIR / pdf_filename
        
        pdf_hash = generate_report(data, str(pdf_path))
        
        # Prepare mock blockchain hash if Algorand not configured
        blockchain_hash = "ANCHORED_" + pdf_hash[:32]
        
        return jsonify({
            "pdf_hash": pdf_hash,
            "blockchain_hash": blockchain_hash,
            "pdf_filename": pdf_filename,
            "payload_json": json.dumps(data)
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/reports")
def list_reports():
    if not REPORTS_DIR.exists():
        return jsonify({"reports": []})
    reports = [f.name for f in REPORTS_DIR.glob("*.pdf")]
    return jsonify({"reports": sorted(reports, reverse=True)})

@app.route("/reports/<path:filename>")
def download_report(filename):
    return send_from_directory(REPORTS_DIR, filename)

@app.route("/api/terminate", methods=["POST"])
def terminate_process():
    pid = request.json.get("pid")
    if not pid:
        return jsonify({"success": False, "error": "No PID provided"})
    
    success = terminate_process_by_pid(pid)
    return jsonify({"success": success})

@app.route("/api/open_reports_folder")
def open_reports_folder():
    try:
        if sys.platform == "win32":
            os.startfile(REPORTS_DIR)
        return jsonify({"success": True, "path": str(REPORTS_DIR)})
    except:
        return jsonify({"success": False, "path": str(REPORTS_DIR)})

@app.route("/api/ollama_status")
def ollama_status():
    api_key = settings.get("gemini_api_key")
    configured = bool(api_key and api_key != "YOUR_GEMINI_API_KEY_HERE")
    return jsonify({
        "running": configured, 
        "models": ["gemini-2.5-flash"] if configured else []
    })

@app.route("/api/start_sim", methods=["POST"])
def start_sim():
    try:
        sim_path = project_root / "tests" / "simulate_ransomware.py"
        # Run in a new shell to avoid blocking
        subprocess.Popen([sys.executable, str(sim_path)])
        return jsonify({"success": True, "message": "Simulation started."})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})

@app.route("/api/scan", methods=["POST"])
def receive_scan_data():
    # Placeholder for the frontend simulator to not 404
    return jsonify({"success": True})

if __name__ == "__main__":
    app.run(port=5000, debug=True)
