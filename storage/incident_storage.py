import sqlite3
import hashlib
import os
from datetime import datetime, timezone

# Define base project path and paths to database folder
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_DIR = os.path.join(PROJECT_ROOT, "database")
DB_PATH = os.path.join(DB_DIR, "incidents.db")

def initialize_database():
    """
    Creates the SQLite database and incidents table if they do not already exist.
    The database will be created at database/incidents.db.
    """
    if not os.path.exists(DB_DIR):
        os.makedirs(DB_DIR, exist_ok=True)
        
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Create the incidents table with required schema
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id TEXT,
            timestamp TEXT,
            pdf_path TEXT,
            pdf_hash TEXT
        )
    ''')
    
    conn.commit()
    conn.close()
    # print(f"Database initialized at {DB_PATH}")

def calculate_pdf_hash(pdf_path: str) -> str:
    """
    Reads the PDF file and returns its SHA-256 hash.
    
    Args:
        pdf_path: Path to the generated incident report PDF.
        
    Returns:
        str: Hexadecimal SHA-256 hash of the file content.
    """
    if not os.path.exists(pdf_path):
        raise FileNotFoundError(f"PDF file not found at {pdf_path}")
        
    sha256 = hashlib.sha256()
    with open(pdf_path, "rb") as f:
        # Read the file in chunks to manage memory efficiently
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
            
    return sha256.hexdigest()

def save_incident(transaction_id: str, pdf_path: str):
    """
    Calculates hash, records timestamp, and stores incident metadata in SQLite.
    
    Args:
        transaction_id: Algorand blockchain transaction ID.
        pdf_path: Path to the generated incident report PDF.
        
    Returns:
        int: The automatically generated incident ID.
    """
    # 1. Calculate the PDF hash
    pdf_hash = calculate_pdf_hash(pdf_path)
    
    # 2. Record the current UTC timestamp
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    
    # Relative path storing logic to match the requirement that pdf_path is relative
    # Try to make sure we're storing a relative path if it's absolute, else leave it as is.
    try:
        rel_pdf_path = os.path.relpath(pdf_path, PROJECT_ROOT)
    except ValueError:
        rel_pdf_path = pdf_path
    
    # 3. Store the metadata into the SQLite database
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        INSERT INTO incidents (transaction_id, timestamp, pdf_path, pdf_hash)
        VALUES (?, ?, ?, ?)
    ''', (transaction_id, timestamp, rel_pdf_path, pdf_hash))
    
    incident_id = cursor.lastrowid
    
    conn.commit()
    conn.close()
    
    return incident_id

def get_all_incidents():
    """
    Returns all incidents for later display in the UI dashboard.
    
    Returns:
        list of dicts containing incident metadata.
    """
    if not os.path.exists(DB_PATH):
        return []
        
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # Returns rows as dictionary-like objects
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM incidents ORDER BY id DESC')
    rows = cursor.fetchall()
    
    incidents = []
    for row in rows:
        incidents.append({
            "id": row["id"],
            "transaction_id": row["transaction_id"],
            "timestamp": row["timestamp"],
            "pdf_path": row["pdf_path"],
            "pdf_hash": row["pdf_hash"]
        })
        
    conn.close()
    return incidents

if __name__ == "__main__":
    # Provides script execution directly testing creation
    initialize_database()
    print("Incident storage database ready.")
