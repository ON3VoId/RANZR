# reporting/chatbot.py
"""Interactive Security Analyst Chatbot for RANZR.

Supports both "offline" (Local Ollama) and "online" (Cloud API like Groq/OpenAI) modes.
Allows the SOC team to interrogate the system about the latest ransomware incident.
"""

import sys
import json
import requests
import os

# Add parent directory to path so we can import config
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ai_engine.supervised_model import get_model_metadata
from config import settings

def load_latest_incident_data():
    """Load the latest incident and live system metrics for AI context."""
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    incident_path = os.path.join(project_root, "logs", "latest_incident.json")
    metrics_path = os.path.join(project_root, "logs", "system_metrics.json")
    
    data = {
        "latest_incident": {},
        "current_live_metrics": {}
    }
    
    if os.path.exists(incident_path):
        try:
            with open(incident_path, 'r') as f:
                data["latest_incident"] = json.load(f)
        except Exception: 
            pass
            
    if os.path.exists(metrics_path):
        try:
            with open(metrics_path, 'r') as f:
                data["current_live_metrics"] = json.load(f)
        except Exception:
            pass
            
    return data

def load_audit_data():
    """Read the system audit log."""
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    audit_path = os.path.join(project_root, "logs", "system_audit.log")
    history = []
    if os.path.exists(audit_path):
        with open(audit_path, "r") as f:
            for line in f:
                try: history.append(json.loads(line))
                except: continue
    return history[-5:] # Return last 5 events

def chat_gemini(messages):
    """Query the Google Gemini API."""
    try:
        import google.generativeai as genai
        
        api_key = settings.get("gemini_api_key")
        if not api_key or api_key == "YOUR_GEMINI_API_KEY_HERE":
            return "Gemini API Error: Please set your 'gemini_api_key' in config/settings.yaml."
            
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel('gemini-2.5-flash')
        
        # Convert messages from dict format to Gemini format
        gemini_history = []
        for msg in messages[:-1]:  # Exclude the latest user message for history
            role = "user" if msg["role"] == "user" else "model"
            gemini_history.append({"role": role, "parts": [msg["content"]]})
            
        chat = model.start_chat(history=gemini_history)
        
        latest_message = messages[-1]["content"]
        response = chat.send_message(latest_message)
        return response.text.strip()
            
    except Exception as e:
        return f"Gemini API Error: {e}"

def start_chatbot():
    print("=====================================================")
    print("🛡️ RANZR Chatbot Initialized")
    print("=====================================================")
    
    mode = settings.get("chatbot_mode", "offline").lower()
    print(f"[*] Mode: {mode.upper()}")
    
    data = load_latest_incident_data()
    model_info = get_model_metadata()
    audit_history = load_audit_data()
    
    system_prompt = (
        "You are RANZR, an elite security analyst chatbot. "
        "Use the following real-time system context to answer queries:\n"
        f"LATEST INCIDENT: {json.dumps(data['latest_incident'])}\n"
        f"CURRENT METRICS: {json.dumps(data['current_live_metrics'])}\n"
        f"MODEL INFO: {json.dumps(model_info)}\n"
        f"RECENT AUDIT LOGS: {json.dumps(audit_history)}\n\n"
        "If no incident is recorded, state that the system is currently safe. "
        "Always be concise and provide MITRE ATT&CK tags in your reasoning."
    )
    
    # Message history
    messages = [{"role": "system", "content": system_prompt}]

    print("[*] Type 'exit' or 'quit' to end the session.\n")

    while True:
        try:
            user_input = input("Analyst > ")
            if user_input.lower() in ("exit", "quit"):
                print("Ending session. Stay secure.")
                break
            if not user_input.strip():
                continue

            messages.append({"role": "user", "content": user_input})
            
            print("RANZR is thinking...\n")
            reply = chat_gemini(messages)
                
            print(f"RANZR > {reply}\n")
            
            # Save the assistant reply to history
            messages.append({"role": "assistant", "content": reply})

        except KeyboardInterrupt:
            print("\nEnding session. Stay secure.")
            break

if __name__ == "__main__":
    start_chatbot()
