import streamlit as st
import os
import sys

# Append project root to path so we can import internal modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from storage.incident_storage import get_all_incidents
from verification.report_verifier import verify_report

# Page Config
st.set_page_config(
    page_title="RANZR Forensic Verification Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# Header
st.title("RANZR Forensic Verification System")
st.markdown("""
This dashboard verifies the integrity of ransomware incident reports. It guarantees a forensic report has not 
been tampered with post-attack by comparing the local SHA-256 PDF hash with the immutable hash stored on the **Algorand TestNet**.
""")

st.divider()

# Load Incidents from SQLite
incidents = get_all_incidents()

if not incidents:
    st.info("No recorded incidents found in the SQLite database yet.")
    st.stop()

# Build the layout for selection
st.subheader("Select Incident to Verify")
incident_options = {f"Incident #{inc['id']} ({inc['timestamp']})": inc for inc in incidents}
selected_option = st.selectbox("Choose an Incident ID:", incident_options.keys())
selected_inc = incident_options[selected_option]

st.divider()

# Detailed Incident Panel
col1, col2 = st.columns([2, 1])

with col1:
    st.markdown("### Incident Details Panel")
    st.markdown(f"**Incident ID:** `{selected_inc['id']}`")
    st.markdown(f"**Timestamp:** `{selected_inc['timestamp']} UTC`")
    st.markdown(f"**Algorand TX ID:** `{selected_inc['transaction_id']}`")
    st.markdown(f"**PDF Report Path:** `{selected_inc['pdf_path']}`")
    
    st.markdown("#### Stored PDF Hash:")
    st.code(selected_inc['pdf_hash'])
    
    # Download Button logic (reads the file and allows browser to download)
    abs_pdf_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), selected_inc['pdf_path'])
    if os.path.exists(abs_pdf_path):
        with open(abs_pdf_path, "rb") as file:
            btn = st.download_button(
                    label="Download Incident Report",
                    data=file,
                    file_name=os.path.basename(selected_inc['pdf_path']),
                    mime="application/pdf"
                )
    else:
        st.warning(f"File not found locally at {abs_pdf_path}. Was it deleted?")

with col2:
    st.markdown("### Verification Status")
    
    if st.button("Verify Report Integrity", type="primary", use_container_width=True):
        with st.spinner("Querying Algorand TestNet..."):
            # Execute Verification Workflow Module
            results = verify_report(abs_pdf_path, selected_inc['transaction_id'])
            
            if results.get('error'):
                st.error("❌ Integrity Failure")
                st.write(f"**Error:** {results['error']}")
            elif results.get('verified') is True:
                st.success("✔ Report Integrity Verified")
                st.markdown("### **Blockchain verification successful**")
                st.markdown("The underlying report exactly matches the hash deployed to the immutable ledger.")
            else:
                st.error("❌ Hash Mismatch Detected")
                st.markdown("### **Integrity Failure – Report May Have Been Tampered**")
                st.markdown("The local report hash differs from the original evidence stored securely on Algorand.")
                st.write(f"**Local Hash:** `{results['local_hash']}`")
                st.write(f"**Blockchain Hash:** `{results['blockchain_hash']}`")
    else:
        st.info("Click the Verify button to validate integrity against the ALGORAND TestNet.")
