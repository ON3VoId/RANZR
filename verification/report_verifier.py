import os
import hashlib
import json
import base64
from algosdk.v2client import indexer

# Configured to use AlgoNode indexer for TestNet
# The Indexer is better for fetching historical data compared to AlgodClient
INDEXER_ADDRESS = "https://testnet-idx.algonode.cloud"
INDEXER_TOKEN = ""

def get_indexer_client():
    headers = {"X-Algo-API-Token": INDEXER_TOKEN}
    return indexer.IndexerClient(INDEXER_TOKEN, INDEXER_ADDRESS, headers)

def calculate_pdf_hash(pdf_path: str) -> str:
    """
    Reads the PDF file in binary mode and computes its SHA-256 hash.
    
    Args:
        pdf_path: Path to the PDF report.
    Returns:
        Hexadecimal hash string.
    """
    if not os.path.exists(pdf_path):
        raise FileNotFoundError(f"Report file not found at {pdf_path}")
        
    sha256 = hashlib.sha256()
    with open(pdf_path, "rb") as f:
        # Stream chunks to prevent memory overload on large files
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
            
    return sha256.hexdigest()

def get_blockchain_hash(transaction_id: str) -> str:
    """
    Fetches the transaction data from Algorand TestNet and extracts 
    the stored evidence hash from the transaction note field.
    
    Args:
        transaction_id: Algorand transaction ID.
    Returns:
        Hash string stored on the blockchain, or None if not found.
    """
    try:
        client = get_indexer_client()
        response = client.transaction(transaction_id)
        
        # The note field is base64 encoded on the blockchain
        note_b64 = response.get('transaction', {}).get('note')
        
        if not note_b64:
            return None
            
        # Decode base64 to bytes, then to string
        decoded_note = base64.b64decode(note_b64).decode('utf-8')
        return decoded_note
        
    except Exception as e:
        print(f"Error fetching blockchain data for TXID {transaction_id}: {e}")
        return None

def verify_report(pdf_path: str, transaction_id: str) -> dict:
    """
    Computes local PDF hash, retrieves blockchain hash, and compares both.
    
    Returns:
        Dict with local_hash, blockchain_hash, and verification boolean.
    """
    # 1. Compute Local Hash
    try:
        local_hash = calculate_pdf_hash(pdf_path)
    except FileNotFoundError:
        return {
            "local_hash": None,
            "blockchain_hash": None,
            "verified": False,
            "error": f"File missing at {pdf_path}"
        }

    # 2. Extract Blockchain Hash
    blockchain_hash = get_blockchain_hash(transaction_id)

    if not blockchain_hash:
        return {
            "local_hash": local_hash,
            "blockchain_hash": None,
            "verified": False,
            "error": "Transaction not found or contained no note field."
        }
        
    # 3. Validation
    is_verified = (local_hash == blockchain_hash)

    return {
        "local_hash": local_hash,
        "blockchain_hash": blockchain_hash,
        "verified": is_verified
    }
